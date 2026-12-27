import asyncio
import ipaddress
import socket
import struct
import threading
import unittest

from dns_private.benchmark import (
    benchmark_upstreams,
    build_dns_query,
    parse_dns_response,
    probe_udp_dns,
)


class _MockDnsServer:
    """Minimal local UDP DNS responder for deterministic unit tests."""

    def __init__(self, answer_ip: str = "203.0.113.42") -> None:
        self.answer_ip = answer_ip
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self.sock.close()
        self._thread.join(timeout=2)

    def _serve(self) -> None:
        self.sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                data, addr = self.sock.recvfrom(4096)
            except OSError:
                break
            if len(data) < 12:
                continue
            txid = data[:2]
            # Find end of QNAME
            idx = 12
            while idx < len(data) and data[idx] != 0:
                idx += 1 + data[idx]
            q_end = idx + 5  # null + qtype(2) + qclass(2)
            question = data[12:q_end]
            header = txid + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
            # Answer: pointer to offset 12 (0xC00C), type A(1), class IN(1), ttl 120, rdlen 4
            rdata = ipaddress.IPv4Address(self.answer_ip).packed
            answer = struct.pack("!HHHIH", 0xC00C, 1, 1, 120, 4) + rdata
            self.sock.sendto(header + question + answer, addr)


class TestBenchmark(unittest.TestCase):
    def test_build_and_parse_dns_packet(self) -> None:
        txid, pkt = build_dns_query("play.valorant.com", qtype="A", txid=0x4242)
        self.assertEqual(txid, 0x4242)
        self.assertIn(b"\x04play\x08valorant\x03com\x00", pkt)

        # Build synthetic response
        q_end = pkt.index(b"\x00", 12) + 5
        question = pkt[12:q_end]
        resp = (
            struct.pack("!HHHHHH", 0x4242, 0x8180, 1, 1, 0, 0)
            + question
            + struct.pack("!HHHIH", 0xC00C, 1, 1, 60, 4)
            + ipaddress.IPv4Address("198.51.100.77").packed
        )
        parsed = parse_dns_response(resp, expected_txid=0x4242)
        self.assertEqual(parsed["rcode_name"], "NOERROR")
        self.assertEqual(len(parsed["answers"]), 1)
        self.assertEqual(parsed["answers"][0]["value"], "198.51.100.77")
        self.assertEqual(parsed["answers"][0]["ttl"], 60)

    def test_probe_and_benchmark_against_mock_server(self) -> None:
        srv = _MockDnsServer("198.51.100.99")
        srv.start()
        try:
            res = asyncio.run(probe_udp_dns("127.0.0.1", port=srv.port, domain="riotgames.com", timeout=1.5))
            self.assertTrue(res["ok"])
            self.assertEqual(res["rcode"], "NOERROR")
            self.assertEqual(res["answers"][0]["value"], "198.51.100.99")
            self.assertLess(res["latency_ms"], 500.0)

            upstreams = [
                {"id": "dead", "name": "Dead", "address": "127.0.0.1", "port": 59998, "enabled": True},
                {"id": "local-mock", "name": "Local Mock", "address": "127.0.0.1", "port": srv.port, "enabled": True},
            ]
            ranked = asyncio.run(benchmark_upstreams(upstreams, rounds=2, timeout=0.4))
            self.assertEqual(ranked[0]["id"], "local-mock")
            self.assertTrue(ranked[0]["reachable"])
            self.assertFalse(ranked[1]["reachable"])
        finally:
            srv.stop()


if __name__ == "__main__":
    unittest.main()
