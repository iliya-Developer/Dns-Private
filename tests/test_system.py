import tempfile
import unittest
from pathlib import Path

from dns_private.system import (
    CommandError,
    check_port_available,
    detect_os,
    ensure_self_signed_cert,
    get_system_metrics,
    run_cmd,
)


class TestSystem(unittest.TestCase):
    def test_run_cmd_success_and_failure(self) -> None:
        ok = run_cmd(["echo", "hello"], check=True)
        self.assertTrue(ok.ok)
        self.assertEqual(ok.stdout, "hello")

        fail = run_cmd(["false"], check=False)
        self.assertFalse(fail.ok)
        self.assertNotEqual(fail.returncode, 0)

        with self.assertRaises(CommandError):
            run_cmd(["false"], check=True)

    def test_detect_os_and_metrics(self) -> None:
        os_info = detect_os()
        self.assertIn("name", os_info)
        metrics = get_system_metrics()
        self.assertGreaterEqual(metrics["cpu_cores"], 1)
        self.assertGreater(metrics["ram_total_mb"], 0)

    def test_port_available_probe(self) -> None:
        import socket

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("127.0.0.1", 0))
            bound_port = sock.getsockname()[1]
            self.assertFalse(check_port_available(bound_port, proto="udp", host="0.0.0.0"))
            self.assertFalse(check_port_available(bound_port, proto="udp", host="127.0.0.1"))

    def test_self_signed_cert_generation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cert = Path(tmp) / "certs" / "fullchain.pem"
            key = Path(tmp) / "certs" / "privkey.pem"
            out = ensure_self_signed_cert(cert, key, domain="dns.gamingnode.net", server_ip="198.51.100.10")
            self.assertTrue(out["created"])
            self.assertTrue(cert.exists())
            self.assertTrue(key.exists())
            # Second call should reuse existing cert
            out2 = ensure_self_signed_cert(cert, key)
            self.assertFalse(out2["created"])


if __name__ == "__main__":
    unittest.main()
