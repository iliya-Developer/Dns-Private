"""Pure-Python async DNS wire-format probe, live lookup, and gaming upstream benchmarker."""

from __future__ import annotations

import asyncio
import ipaddress
import random
import socket
import statistics
import struct
import time
from typing import Any

QTYPE_MAP: dict[str, int] = {
    "A": 1,
    "NS": 2,
    "CNAME": 5,
    "SOA": 6,
    "PTR": 12,
    "MX": 15,
    "TXT": 16,
    "AAAA": 28,
    "SRV": 33,
    "HTTPS": 65,
    "ANY": 255,
}

RCODE_NAMES: dict[int, str] = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}


def encode_qname(domain: str) -> bytes:
    """Encode a domain name into DNS wire-format labels."""
    cleaned = domain.strip().rstrip(".")
    if not cleaned:
        return b"\x00"
    parts = []
    for label in cleaned.split("."):
        raw = label.encode("idna")
        if not 1 <= len(raw) <= 63:
            raise ValueError(f"Invalid DNS label length: {label!r}")
        parts.append(bytes([len(raw)]) + raw)
    return b"".join(parts) + b"\x00"


def decode_name(packet: bytes, offset: int) -> tuple[str, int]:
    """Decode a DNS wire-format name with compression pointer support and loop guard."""
    labels: list[str] = []
    jumped = False
    orig_next = offset
    seen: set[int] = set()
    pos = offset

    while pos < len(packet):
        if pos in seen:
            raise ValueError("DNS compression pointer loop")
        seen.add(pos)
        length = packet[pos]
        if length == 0:
            if not jumped:
                orig_next = pos + 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= len(packet):
                raise ValueError("Truncated DNS compression pointer")
            ptr = ((length & 0x3F) << 8) | packet[pos + 1]
            if not jumped:
                orig_next = pos + 2
            jumped = True
            pos = ptr
            continue
        pos += 1
        if pos + length > len(packet):
            raise ValueError("Truncated DNS label")
        labels.append(packet[pos : pos + length].decode("utf-8", errors="replace"))
        pos += length

    return ".".join(labels), orig_next


def build_dns_query(domain: str, qtype: str | int = "A", txid: int | None = None) -> tuple[int, bytes]:
    """Build a standard recursive DNS query packet with EDNS0 (1232B)."""
    qid = txid if txid is not None else random.randint(1, 65535)
    qtype_num = QTYPE_MAP[qtype.upper()] if isinstance(qtype, str) else int(qtype)
    # Header: ID, Flags (RD=1 -> 0x0100), QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=1 (OPT)
    header = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 1)
    question = encode_qname(domain) + struct.pack("!HH", qtype_num, 1)
    # EDNS0 OPT record: root(0), type=41, udp_payload=1232, ext_rcode=0, edns_ver=0, flags=0, rdlen=0
    opt = b"\x00" + struct.pack("!HHIH", 41, 1232, 0, 0)
    return qid, header + question + opt


def parse_dns_response(packet: bytes, expected_txid: int | None = None) -> dict[str, Any]:
    """Parse a DNS wire-format response packet."""
    if len(packet) < 12:
        raise ValueError("DNS packet shorter than 12 bytes")
    txid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", packet[:12])
    if expected_txid is not None and txid != expected_txid:
        raise ValueError(f"Transaction ID mismatch: got {txid}, expected {expected_txid}")

    rcode = flags & 0x0F
    rcode_name = RCODE_NAMES.get(rcode, f"RCODE_{rcode}")
    offset = 12

    for _ in range(qdcount):
        _, offset = decode_name(packet, offset)
        offset += 4

    answers: list[dict[str, Any]] = []
    for _ in range(ancount):
        if offset >= len(packet):
            break
        name, offset = decode_name(packet, offset)
        if offset + 10 > len(packet):
            break
        rtype, _rclass, ttl, rdlength = struct.unpack("!HHIH", packet[offset : offset + 10])
        offset += 10
        rdata = packet[offset : offset + rdlength]
        rdata_start = offset
        offset += rdlength

        value = ""
        rtype_name = next((k for k, v in QTYPE_MAP.items() if v == rtype), str(rtype))
        if rtype == 1 and len(rdata) == 4:
            value = str(ipaddress.IPv4Address(rdata))
        elif rtype == 28 and len(rdata) == 16:
            value = str(ipaddress.IPv6Address(rdata))
        elif rtype in (2, 5, 12):
            value, _ = decode_name(packet, rdata_start)
        elif rtype == 16 and rdata:
            chunks = []
            idx = 0
            while idx < len(rdata):
                ln = rdata[idx]
                idx += 1
                chunks.append(rdata[idx : idx + ln].decode("utf-8", errors="replace"))
                idx += ln
            value = "".join(chunks)
        else:
            value = rdata.hex()

        answers.append({"name": name, "type": rtype_name, "ttl": ttl, "value": value})

    return {
        "txid": txid,
        "rcode": rcode,
        "rcode_name": rcode_name,
        "answers": answers,
    }


class _UdpDnsClientProtocol(asyncio.DatagramProtocol):
    def __init__(self, future: asyncio.Future[bytes]) -> None:
        self.future = future
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if not self.future.done():
            self.future.set_result(data)

    def error_received(self, exc: Exception) -> None:
        if not self.future.done():
            self.future.set_exception(exc)


async def probe_udp_dns(
    server_ip: str,
    port: int = 53,
    domain: str = "google.com",
    qtype: str = "A",
    timeout: float = 2.0,
) -> dict[str, Any]:
    """Send a single UDP DNS query and measure exact round-trip latency."""
    txid, packet = build_dns_query(domain, qtype=qtype)
    loop = asyncio.get_running_loop()
    fut: asyncio.Future[bytes] = loop.create_future()
    family = socket.AF_INET6 if ":" in server_ip else socket.AF_INET

    t0 = time.perf_counter()
    transport = None
    try:
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _UdpDnsClientProtocol(fut),
            remote_addr=(server_ip, int(port)),
            family=family,
        )
        transport.sendto(packet)
        raw_resp = await asyncio.wait_for(fut, timeout=timeout)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        parsed = parse_dns_response(raw_resp, expected_txid=txid)
        return {
            "ok": parsed["rcode"] in (0, 3),
            "latency_ms": elapsed_ms,
            "rcode": parsed["rcode_name"],
            "answers": parsed["answers"],
            "error": "",
        }
    except Exception as exc:
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {
            "ok": False,
            "latency_ms": elapsed_ms,
            "rcode": "TIMEOUT" if isinstance(exc, asyncio.TimeoutError) else "ERROR",
            "answers": [],
            "error": str(exc) or type(exc).__name__,
        }
    finally:
        if transport is not None:
            transport.close()


async def benchmark_single_upstream(
    upstream: dict[str, Any],
    domains: list[str] | None = None,
    rounds: int = 3,
    timeout: float = 2.0,
) -> dict[str, Any]:
    """Benchmark one upstream across multiple gaming/general domains and rounds."""
    test_domains = domains or ["google.com", "riotgames.com", "steampowered.com"]
    latencies: list[float] = []
    failures = 0
    total = 0
    last_error = ""

    addr = upstream["address"]
    port = int(upstream.get("port", 53))

    for r in range(rounds):
        dom = test_domains[r % len(test_domains)]
        total += 1
        res = await probe_udp_dns(addr, port=port, domain=dom, qtype="A", timeout=timeout)
        if res["ok"]:
            latencies.append(res["latency_ms"])
        else:
            failures += 1
            last_error = res["error"] or res["rcode"]

    loss_pct = round((failures / total) * 100.0, 1) if total else 100.0
    if latencies:
        avg_ms = round(statistics.mean(latencies), 2)
        min_ms = round(min(latencies), 2)
        max_ms = round(max(latencies), 2)
        jitter_ms = round(statistics.pstdev(latencies), 2) if len(latencies) > 1 else 0.0
        score = round(avg_ms + jitter_ms * 0.5 + loss_pct * 5.0, 2)
        reachable = True
    else:
        avg_ms = 9999.0
        min_ms = 9999.0
        max_ms = 9999.0
        jitter_ms = 0.0
        score = 99999.0
        reachable = False

    return {
        "id": upstream["id"],
        "name": upstream["name"],
        "address": addr,
        "port": port,
        "pool": upstream.get("pool", "fast"),
        "category": upstream.get("category", "global"),
        "enabled": bool(upstream.get("enabled", True)),
        "reachable": reachable,
        "min_ms": min_ms,
        "avg_ms": avg_ms,
        "max_ms": max_ms,
        "jitter_ms": jitter_ms,
        "loss_pct": loss_pct,
        "score": score,
        "error": last_error if not reachable else "",
    }


async def benchmark_upstreams(
    upstreams: list[dict[str, Any]],
    domains: list[str] | None = None,
    rounds: int = 3,
    timeout: float = 2.0,
) -> list[dict[str, Any]]:
    """Benchmark all upstreams concurrently and sort fastest/lowest-jitter first."""
    tasks = [
        benchmark_single_upstream(u, domains=domains, rounds=rounds, timeout=timeout)
        for u in upstreams
    ]
    results = await asyncio.gather(*tasks)
    results.sort(key=lambda item: (not item["reachable"], item["score"]))
    return results
