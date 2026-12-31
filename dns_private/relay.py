"""Reverse-initiated multiplexed TLS 1.3 DNS tunnel (Relay <-> Exit).

Designed for filtered/asymmetric networks where the relay node cannot initiate
outbound connections to the foreign exit node, or where raw UDP/WireGuard
handshakes are dropped by DPI. The exit node initiates a pool of persistent
TLS 1.3 connections to the relay, authenticated with both an exact SHA-256
certificate pin and a pre-shared key digest, multiplexing raw DNS wire-format
packets (preserving EDNS0 and ECS /24 options) without head-of-line blocking.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import logging
import signal
import socket
import ssl
import struct
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path

HDR = struct.Struct("!IHH")  # req_id (u32), msg_type (u16), payload_len (u16)
MSG_AUTH = 0
MSG_QUERY = 1
MSG_RESP = 2
MSG_PING = 3
MSG_PONG = 4

_INFLIGHT_PENALTY_MS = 12.0
_TIMEOUT_PENALTY_MS = 200.0
_MAX_CONSECUTIVE_TIMEOUTS = 3

log = logging.getLogger("dns_private.relay")


def psk_digest(psk: str) -> bytes:
    """Derive the 32-byte SHA-256 authentication digest for a pre-shared key."""
    cleaned = psk.strip()
    if not cleaned:
        raise ValueError("Pre-shared key cannot be empty")
    return hashlib.sha256(cleaned.encode("utf-8")).digest()


def normalize_pin(pin: str) -> str:
    """Normalize a colon-separated or hex SHA-256 certificate fingerprint."""
    cleaned = "".join(ch for ch in pin.strip().lower() if ch != ":")
    if len(cleaned) != 64 or any(ch not in "0123456789abcdef" for ch in cleaned):
        raise ValueError("Certificate SHA-256 pin must be 64 hexadecimal characters")
    return cleaned


def cert_sha256_hex(cert_path: str | Path) -> str:
    """Return the lowercase 64-hex SHA-256 fingerprint of a PEM certificate."""
    out = subprocess.check_output(
        ["openssl", "x509", "-in", str(cert_path), "-noout", "-fingerprint", "-sha256"],
        text=True,
    )
    _, _, fp = out.strip().partition("=")
    return normalize_pin(fp)


def tune_tcp_socket(writer: asyncio.StreamWriter) -> None:
    """Apply TCP_NODELAY and aggressive keepalive for low-jitter DNS tunneling."""
    sock = writer.get_extra_info("socket")
    if sock is None:
        return
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        if hasattr(socket, "TCP_KEEPIDLE"):
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 15)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 5)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3)
    except OSError:
        pass


@dataclass
class _Lane:
    writer: asyncio.StreamWriter
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    inflight: int = 0
    ewma_rtt_ms: float = 0.0
    samples: int = 0
    consecutive_timeouts: int = 0

    def score(self) -> float:
        """Lower score is better. Unsampled lanes get 0 so they are probed immediately."""
        if self.samples == 0 and self.consecutive_timeouts == 0:
            return float(self.inflight) * _INFLIGHT_PENALTY_MS
        return (
            self.ewma_rtt_ms
            + float(self.inflight) * _INFLIGHT_PENALTY_MS
            + float(self.consecutive_timeouts) * _TIMEOUT_PENALTY_MS
        )

    def record_rtt(self, elapsed_ms: float) -> None:
        self.consecutive_timeouts = 0
        if self.samples == 0:
            self.ewma_rtt_ms = elapsed_ms
        else:
            self.ewma_rtt_ms = 0.25 * elapsed_ms + 0.75 * self.ewma_rtt_ms
        self.samples += 1


class _RelayState:
    def __init__(self) -> None:
        self.lanes: list[_Lane] = []
        self._by_writer: dict[asyncio.StreamWriter, _Lane] = {}
        self.next_id = 1
        self.pending: dict[int, tuple[asyncio.Future[bytes], _Lane, float]] = {}

    @property
    def conns(self) -> list[asyncio.StreamWriter]:
        return [lane.writer for lane in self.lanes]

    def add_conn(self, writer: asyncio.StreamWriter) -> _Lane:
        lane = _Lane(writer=writer)
        self.lanes.append(lane)
        self._by_writer[writer] = lane
        log.info("Tunnel lane connected (active=%d)", len(self.lanes))
        return lane

    def remove_conn(self, writer: asyncio.StreamWriter) -> None:
        lane = self._by_writer.pop(writer, None)
        if lane is not None and lane in self.lanes:
            self.lanes.remove(lane)
        dead = [rid for rid, (_, ln, _) in self.pending.items() if ln.writer is writer]
        for rid in dead:
            fut, _, _ = self.pending.pop(rid)
            if not fut.done():
                fut.set_exception(ConnectionError("tunnel closed"))
        log.info("Tunnel lane disconnected (active=%d, dropped=%d)", len(self.lanes), len(dead))

    def pick_lane(self) -> _Lane | None:
        if not self.lanes:
            return None
        return min(self.lanes, key=lambda ln: ln.score())

    def resolve(self, rid: int, payload: bytes) -> None:
        entry = self.pending.get(rid)
        if entry is None:
            return
        fut, lane, sent_at = entry
        lane.record_rtt((time.monotonic() - sent_at) * 1000.0)
        if not fut.done():
            fut.set_result(payload)

    async def query(self, packet: bytes, timeout: float = 2.5) -> bytes:
        lane = self.pick_lane()
        if lane is None:
            raise ConnectionError("no active exit tunnel")
        rid = self.next_id
        self.next_id = (self.next_id + 1) & 0xFFFFFFFF
        if self.next_id == 0:
            self.next_id = 1
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[bytes] = loop.create_future()
        sent_at = time.monotonic()
        self.pending[rid] = (fut, lane, sent_at)
        lane.inflight += 1
        try:
            async with lane.lock:
                lane.writer.write(HDR.pack(rid, MSG_QUERY, len(packet)) + packet)
                await lane.writer.drain()
            return await asyncio.wait_for(fut, timeout=timeout)
        except asyncio.TimeoutError:
            lane.consecutive_timeouts += 1
            if (
                lane.consecutive_timeouts >= _MAX_CONSECUTIVE_TIMEOUTS
                and len(self.lanes) > 1
            ):
                log.warning(
                    "Recycling stalled tunnel lane (timeouts=%d, ewma=%.1fms)",
                    lane.consecutive_timeouts,
                    lane.ewma_rtt_ms,
                )
                lane.writer.close()
            raise
        finally:
            lane.inflight = max(0, lane.inflight - 1)
            self.pending.pop(rid, None)


class _UdpDnsRelayProtocol(asyncio.DatagramProtocol):
    def __init__(self, state: _RelayState) -> None:
        self.state = state
        self.transport: asyncio.DatagramTransport | None = None
        self._tasks: set[asyncio.Task[None]] = set()

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if len(data) < 12 or len(data) > 4096:
            return
        task = asyncio.create_task(self._forward(data, addr))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _forward(self, data: bytes, addr: tuple[str, int]) -> None:
        try:
            resp = await self.state.query(data, timeout=2.5)
            if resp and self.transport is not None:
                self.transport.sendto(resp, addr)
        except Exception:
            pass


class RelayServer:
    """TLS 1.3 reverse-tunnel listener exposing a local UDP/TCP DNS upstream."""

    def __init__(
        self,
        *,
        listen_host: str = "0.0.0.0",
        listen_port: int = 8443,
        dns_host: str = "127.0.0.1",
        dns_port: int = 5354,
        cert_path: str | Path,
        key_path: str | Path,
        psk: str,
        allowed_peers: set[str] | None = None,
    ) -> None:
        self.listen_host = listen_host
        self.listen_port = int(listen_port)
        self.dns_host = dns_host
        self.dns_port = int(dns_port)
        self.cert_path = str(cert_path)
        self.key_path = str(key_path)
        self.digest = psk_digest(psk)
        self.allowed_peers = set(allowed_peers) if allowed_peers else None
        self.state = _RelayState()
        self._tunnel_srv: asyncio.AbstractServer | None = None
        self._tcp_srv: asyncio.AbstractServer | None = None
        self._udp_transport: asyncio.DatagramTransport | None = None

    @property
    def active_lanes(self) -> int:
        return len(self.state.lanes)

    async def _handle_tunnel(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        peer = writer.get_extra_info("peername")
        peer_ip = peer[0] if peer else ""
        if self.allowed_peers is not None and peer_ip not in self.allowed_peers:
            log.warning("Rejected unauthorized peer %s", peer_ip)
            writer.close()
            return
        tune_tcp_socket(writer)
        lane: _Lane | None = None
        try:
            hdr_b = await asyncio.wait_for(reader.readexactly(HDR.size), timeout=5.0)
            rid, mtype, length = HDR.unpack(hdr_b)
            if mtype != MSG_AUTH or length != 32:
                writer.close()
                return
            token = await asyncio.wait_for(reader.readexactly(length), timeout=5.0)
            if not hmac.compare_digest(token, self.digest):
                log.warning("Rejected tunnel auth mismatch from %s", peer_ip)
                writer.close()
                return
            writer.write(HDR.pack(rid, MSG_AUTH, 2) + b"OK")
            await writer.drain()
            lane = self.state.add_conn(writer)

            while True:
                hdr_b = await asyncio.wait_for(reader.readexactly(HDR.size), timeout=35.0)
                rid, mtype, length = HDR.unpack(hdr_b)
                payload = await reader.readexactly(length) if length else b""
                if mtype == MSG_RESP:
                    self.state.resolve(rid, payload)
                elif mtype == MSG_PING:
                    async with lane.lock:
                        writer.write(HDR.pack(rid, MSG_PONG, 0))
                        await writer.drain()
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError, OSError):
            pass
        finally:
            if lane is not None:
                self.state.remove_conn(writer)
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def _handle_tcp_dns(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            while True:
                len_b = await asyncio.wait_for(reader.readexactly(2), timeout=10.0)
                qlen = struct.unpack("!H", len_b)[0]
                if qlen < 12 or qlen > 65535:
                    break
                query = await asyncio.wait_for(reader.readexactly(qlen), timeout=5.0)
                resp = await self.state.query(query, timeout=3.0)
                writer.write(struct.pack("!H", len(resp)) + resp)
                await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    async def start(self) -> None:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(self.cert_path, self.key_path)

        loop = asyncio.get_running_loop()
        self._tunnel_srv = await asyncio.start_server(
            self._handle_tunnel, self.listen_host, self.listen_port, ssl=ctx, backlog=64
        )
        self._udp_transport, _ = await loop.create_datagram_endpoint(
            lambda: _UdpDnsRelayProtocol(self.state),
            local_addr=(self.dns_host, self.dns_port),
        )
        self._tcp_srv = await asyncio.start_server(
            self._handle_tcp_dns, self.dns_host, self.dns_port, backlog=128
        )
        log.info(
            "Relay listening TLS 1.3 on %s:%d, DNS UDP/TCP on %s:%d",
            self.listen_host,
            self.listen_port,
            self.dns_host,
            self.dns_port,
        )

    async def close(self) -> None:
        for writer in list(self.state.conns):
            writer.close()
        if self._tunnel_srv is not None:
            self._tunnel_srv.close()
            await self._tunnel_srv.wait_closed()
        if self._tcp_srv is not None:
            self._tcp_srv.close()
            await self._tcp_srv.wait_closed()
        if self._udp_transport is not None:
            self._udp_transport.close()


class _UdpQueryProto(asyncio.DatagramProtocol):
    def __init__(self, fut: asyncio.Future[bytes]) -> None:
        self.fut = fut

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if not self.fut.done():
            self.fut.set_result(data)

    def error_received(self, exc: Exception) -> None:
        if not self.fut.done():
            self.fut.set_exception(exc)


class _UdpMuxProto(asyncio.DatagramProtocol):
    def __init__(self, mux: _UdpMultiplexer) -> None:
        self._mux = mux

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        if len(data) < 2:
            return
        txid = struct.unpack_from("!H", data, 0)[0]
        entry = self._mux._pending.pop(txid, None)
        if entry is None:
            return
        fut, orig_id = entry
        if not fut.done():
            fut.set_result(orig_id + data[2:])

    def connection_lost(self, exc: Exception | None) -> None:
        self._mux._transport = None
        for fut, _ in list(self._mux._pending.values()):
            if not fut.done():
                fut.set_exception(exc or ConnectionError("UDP upstream closed"))
        self._mux._pending.clear()


class _UdpMultiplexer:
    """Reusable connected UDP socket remapping 16-bit DNS TXIDs to avoid socket churn."""

    def __init__(self, host: str, port: int) -> None:
        self.host = host
        self.port = int(port)
        self._transport: asyncio.DatagramTransport | None = None
        self._lock = asyncio.Lock()
        self._next_txid = 1
        self._pending: dict[int, tuple[asyncio.Future[bytes], bytes]] = {}

    async def _ensure_transport(self) -> asyncio.DatagramTransport:
        if self._transport is not None and not self._transport.is_closing():
            return self._transport
        async with self._lock:
            if self._transport is not None and not self._transport.is_closing():
                return self._transport
            loop = asyncio.get_running_loop()
            transport, _ = await loop.create_datagram_endpoint(
                lambda: _UdpMuxProto(self),
                remote_addr=(self.host, self.port),
            )
            self._transport = transport
            return transport

    def _alloc_txid(self) -> int:
        for _ in range(65535):
            cand = self._next_txid
            self._next_txid = (self._next_txid + 1) & 0xFFFF
            if cand not in self._pending:
                return cand
        raise RuntimeError("No free DNS TXID slots")

    async def query(self, packet: bytes, timeout: float = 2.5) -> bytes:
        if len(packet) < 12:
            return b""
        try:
            transport = await self._ensure_transport()
            txid = self._alloc_txid()
            loop = asyncio.get_running_loop()
            fut: asyncio.Future[bytes] = loop.create_future()
            orig_id = packet[:2]
            self._pending[txid] = (fut, orig_id)
            try:
                transport.sendto(struct.pack("!H", txid) + packet[2:])
                resp = await asyncio.wait_for(fut, timeout=timeout)
            finally:
                self._pending.pop(txid, None)

            if len(resp) >= 4 and (resp[2] & 0x02):
                return await _query_tcp_dns(packet, self.host, self.port, timeout=timeout)
            return resp
        except Exception:
            return b""

    def close(self) -> None:
        if self._transport is not None:
            self._transport.close()
            self._transport = None


async def _query_tcp_dns(packet: bytes, host: str, port: int, timeout: float = 2.5) -> bytes:
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(host, int(port)), timeout=timeout
    )
    try:
        writer.write(struct.pack("!H", len(packet)) + packet)
        await writer.drain()
        ln = struct.unpack(
            "!H", await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
        )[0]
        return await asyncio.wait_for(reader.readexactly(ln), timeout=timeout)
    finally:
        writer.close()


async def query_local_dns(
    packet: bytes, host: str = "127.0.0.1", port: int = 53, timeout: float = 2.5
) -> bytes:
    """Forward raw DNS wire-format query via UDP, falling back to TCP if TC=1."""
    loop = asyncio.get_running_loop()
    fut: asyncio.Future[bytes] = loop.create_future()
    transport = None
    try:
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _UdpQueryProto(fut),
            remote_addr=(host, int(port)),
        )
        transport.sendto(packet)
        resp = await asyncio.wait_for(fut, timeout=timeout)
        if len(resp) >= 4 and (resp[2] & 0x02):
            return await _query_tcp_dns(packet, host, port, timeout=timeout)
        return resp
    except Exception:
        return b""
    finally:
        if transport is not None:
            transport.close()


class ExitClient:
    """Reverse-initiated TLS 1.3 tunnel pool running on the foreign DNS exit node."""

    def __init__(
        self,
        *,
        remote_host: str,
        remote_port: int = 8443,
        local_dns_host: str = "127.0.0.1",
        local_dns_port: int = 53,
        psk: str,
        pin_sha256: str,
        lanes: int = 4,
        ping_interval: float = 10.0,
    ) -> None:
        self.remote_host = remote_host
        self.remote_port = int(remote_port)
        self.local_dns_host = local_dns_host
        self.local_dns_port = int(local_dns_port)
        self.digest = psk_digest(psk)
        self.pin_hex = normalize_pin(pin_sha256)
        self.lanes = max(1, min(16, int(lanes)))
        self.ping_interval = max(1.0, float(ping_interval))
        self.stop_event = asyncio.Event()
        self._udp_mux = _UdpMultiplexer(self.local_dns_host, self.local_dns_port)

    async def _run_lane(self, idx: int, ctx: ssl.SSLContext) -> None:
        backoff = 0.5
        while not self.stop_event.is_set():
            writer: asyncio.StreamWriter | None = None
            ping_task: asyncio.Task[None] | None = None
            query_tasks: set[asyncio.Task[None]] = set()
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(self.remote_host, self.remote_port, ssl=ctx),
                    timeout=8.0,
                )
                tune_tcp_socket(writer)
                ssl_obj = writer.get_extra_info("ssl_object")
                der = ssl_obj.getpeercert(binary_form=True)
                actual = hashlib.sha256(der).hexdigest().lower()
                if not hmac.compare_digest(actual, self.pin_hex):
                    raise ConnectionError(f"certificate pin mismatch: {actual}")

                writer.write(HDR.pack(1, MSG_AUTH, len(self.digest)) + self.digest)
                await writer.drain()
                hdr_b = await asyncio.wait_for(reader.readexactly(HDR.size), timeout=5.0)
                _, mtype, length = HDR.unpack(hdr_b)
                body = await asyncio.wait_for(reader.readexactly(length), timeout=5.0)
                if mtype != MSG_AUTH or body != b"OK":
                    raise ConnectionError("relay authentication rejected")

                log.info("Lane %d connected to %s:%d", idx, self.remote_host, self.remote_port)
                backoff = 0.5
                write_lock = asyncio.Lock()
                active_writer = writer

                async def pinger() -> None:
                    seq = 1
                    while not self.stop_event.is_set():
                        await asyncio.sleep(self.ping_interval)
                        async with write_lock:
                            active_writer.write(HDR.pack(seq, MSG_PING, 0))
                            await active_writer.drain()
                        seq = (seq + 1) & 0xFFFFFFFF

                async def handle_query(rid: int, payload: bytes) -> None:
                    resp = await self._udp_mux.query(payload)
                    if not resp or active_writer.is_closing():
                        return
                    try:
                        async with write_lock:
                            active_writer.write(HDR.pack(rid, MSG_RESP, len(resp)) + resp)
                            await active_writer.drain()
                    except (ConnectionError, OSError):
                        pass

                ping_task = asyncio.create_task(pinger())
                while not self.stop_event.is_set():
                    hdr_b = await asyncio.wait_for(reader.readexactly(HDR.size), timeout=35.0)
                    rid, mtype, length = HDR.unpack(hdr_b)
                    payload = await reader.readexactly(length) if length else b""
                    if mtype == MSG_QUERY:
                        task = asyncio.create_task(handle_query(rid, payload))
                        query_tasks.add(task)
                        task.add_done_callback(query_tasks.discard)
                    elif mtype == MSG_PONG:
                        pass
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                log.warning("Lane %d error: %s (retry in %.1fs)", idx, exc, backoff)
            finally:
                if ping_task is not None:
                    ping_task.cancel()
                for task in list(query_tasks):
                    task.cancel()
                if writer is not None:
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except Exception:
                        pass
            if not self.stop_event.is_set():
                await asyncio.sleep(backoff)
                backoff = min(backoff * 1.5, 5.0)

    async def run(self) -> None:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # Manually verified via exact SHA-256 cert pin
        tasks = [asyncio.create_task(self._run_lane(i, ctx)) for i in range(self.lanes)]
        await self.stop_event.wait()
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        self._udp_mux.close()

    def stop(self) -> None:
        self.stop_event.set()


def run_relay_blocking(
    *,
    listen_host: str,
    listen_port: int,
    dns_host: str,
    dns_port: int,
    cert_path: str | Path,
    key_path: str | Path,
    psk: str,
    allowed_peers: set[str] | None = None,
) -> None:
    """Run the relay listener until SIGINT/SIGTERM."""
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    async def _main() -> None:
        server = RelayServer(
            listen_host=listen_host,
            listen_port=listen_port,
            dns_host=dns_host,
            dns_port=dns_port,
            cert_path=cert_path,
            key_path=key_path,
            psk=psk,
            allowed_peers=allowed_peers,
        )
        await server.start()
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(sig, stop.set)
        await stop.wait()
        await server.close()

    asyncio.run(_main())


def run_exit_blocking(
    *,
    remote_host: str,
    remote_port: int,
    local_dns_host: str,
    local_dns_port: int,
    psk: str,
    pin_sha256: str,
    lanes: int = 4,
) -> None:
    """Run the exit tunnel pool until SIGINT/SIGTERM."""
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    async def _main() -> None:
        client = ExitClient(
            remote_host=remote_host,
            remote_port=remote_port,
            local_dns_host=local_dns_host,
            local_dns_port=local_dns_port,
            psk=psk,
            pin_sha256=pin_sha256,
            lanes=lanes,
        )
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGTERM, signal.SIGINT):
            loop.add_signal_handler(sig, client.stop)
        await client.run()

    asyncio.run(_main())
