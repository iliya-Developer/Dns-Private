import asyncio
import socket
import struct
import tempfile
import unittest
from pathlib import Path

from dns_private.benchmark import build_dns_query, parse_dns_response
from dns_private.relay import (
    ExitClient,
    RelayServer,
    _RelayState,
    cert_sha256_hex,
    normalize_pin,
    psk_digest,
)
from dns_private.system import ensure_self_signed_cert


def _free_udp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _free_tcp_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class _MockDnsServer(asyncio.DatagramProtocol):
    transport: asyncio.DatagramTransport

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        # Echo minimal NOERROR A=198.51.100.42 answer for any single-question packet
        txid = data[:2]
        idx = 12
        while idx < len(data) and data[idx] != 0:
            idx += 1 + data[idx]
        q_end = idx + 5  # null + qtype(2) + qclass(2)
        header = txid + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
        question = data[12:q_end]
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("198.51.100.42")
        self.transport.sendto(header + question + answer, addr)


class TestRelay(unittest.TestCase):
    def test_helpers_validate_inputs(self) -> None:
        self.assertEqual(len(psk_digest("secret-psk")), 32)
        with self.assertRaises(ValueError):
            psk_digest("   ")
        self.assertEqual(normalize_pin("AA:" * 31 + "BB"), "aa" * 31 + "bb")
        with self.assertRaises(ValueError):
            normalize_pin("not-a-pin")

    def test_smart_lane_selection_prefers_faster_healthy_lane(self) -> None:
        state = _RelayState()
        fast = state.add_conn(object())  # type: ignore[arg-type]
        slow = state.add_conn(object())  # type: ignore[arg-type]
        fast.record_rtt(85.0)
        slow.record_rtt(125.0)
        self.assertIs(state.pick_lane(), fast)

        # Heavy inflight load shifts traffic to the slower lane smoothly
        fast.inflight = 5
        self.assertIs(state.pick_lane(), slow)

        # Timeout penalty steers traffic away from a stalled lane
        fast.inflight = 0
        fast.consecutive_timeouts = 1
        self.assertIs(state.pick_lane(), slow)

        # Unsampled newly connected lane is probed immediately
        fresh = state.add_conn(object())  # type: ignore[arg-type]
        self.assertIs(state.pick_lane(), fresh)

    def test_end_to_end_tls13_multiplexed_burst_and_auth_rejection(self) -> None:
        async def scenario() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                cert = Path(tmp) / "tunnel.crt"
                key = Path(tmp) / "tunnel.key"
                ensure_self_signed_cert(cert, key, domain="localhost", server_ip="127.0.0.1")
                pin = cert_sha256_hex(cert)

                tunnel_port = _free_tcp_port()
                relay_dns_port = _free_udp_port()
                backend_dns_port = _free_udp_port()

                loop = asyncio.get_running_loop()
                backend_tr, _ = await loop.create_datagram_endpoint(
                    _MockDnsServer, local_addr=("127.0.0.1", backend_dns_port)
                )

                relay = RelayServer(
                    listen_host="127.0.0.1",
                    listen_port=tunnel_port,
                    dns_host="127.0.0.1",
                    dns_port=relay_dns_port,
                    cert_path=cert,
                    key_path=key,
                    psk="unit-test-psk-123",
                    allowed_peers={"127.0.0.1"},
                )
                await relay.start()

                # Bad PSK client must be rejected (0 active lanes)
                bad_exit = ExitClient(
                    remote_host="127.0.0.1",
                    remote_port=tunnel_port,
                    local_dns_host="127.0.0.1",
                    local_dns_port=backend_dns_port,
                    psk="wrong-psk",
                    pin_sha256=pin,
                    lanes=1,
                )
                bad_task = asyncio.create_task(bad_exit.run())
                await asyncio.sleep(0.25)
                self.assertEqual(relay.active_lanes, 0)
                bad_exit.stop()
                await bad_task

                # Bad cert pin client must be rejected (0 active lanes)
                bad_pin = ExitClient(
                    remote_host="127.0.0.1",
                    remote_port=tunnel_port,
                    local_dns_host="127.0.0.1",
                    local_dns_port=backend_dns_port,
                    psk="unit-test-psk-123",
                    pin_sha256="00" * 32,
                    lanes=1,
                )
                bad_pin_task = asyncio.create_task(bad_pin.run())
                await asyncio.sleep(0.25)
                self.assertEqual(relay.active_lanes, 0)
                bad_pin.stop()
                await bad_pin_task

                # Valid 2-lane client passes 50 concurrent queries
                good_exit = ExitClient(
                    remote_host="127.0.0.1",
                    remote_port=tunnel_port,
                    local_dns_host="127.0.0.1",
                    local_dns_port=backend_dns_port,
                    psk="unit-test-psk-123",
                    pin_sha256=pin,
                    lanes=2,
                    ping_interval=1.0,
                )
                good_task = asyncio.create_task(good_exit.run())
                for _ in range(30):
                    if relay.active_lanes == 2:
                        break
                    await asyncio.sleep(0.05)
                self.assertEqual(relay.active_lanes, 2)

                async def one_query(i: int) -> bool:
                    txid, pkt = build_dns_query(f"q{i}.example.com", qtype="A")
                    fut: asyncio.Future[bytes] = loop.create_future()

                    class _P(asyncio.DatagramProtocol):
                        def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
                            if not fut.done():
                                fut.set_result(data)

                    tr, _ = await loop.create_datagram_endpoint(
                        _P, remote_addr=("127.0.0.1", relay_dns_port)
                    )
                    try:
                        tr.sendto(pkt)
                        resp = await asyncio.wait_for(fut, timeout=2.0)
                        parsed = parse_dns_response(resp, expected_txid=txid)
                        return parsed["rcode"] == 0 and parsed["answers"][0]["value"] == "198.51.100.42"
                    finally:
                        tr.close()

                results = await asyncio.gather(*(one_query(i) for i in range(50)))
                self.assertEqual(sum(results), 50)

                good_exit.stop()
                await good_task
                await relay.close()
                backend_tr.close()

        asyncio.run(scenario())


if __name__ == "__main__":
    unittest.main()
