import tempfile
import unittest
from pathlib import Path

from dns_private.config import (
    ConfigStore,
    build_default_config,
    hash_password,
    validate_domain,
    validate_ip,
    validate_ip_or_cidr,
    validate_port,
    verify_password,
)


class TestConfig(unittest.TestCase):
    def test_validate_domain(self) -> None:
        self.assertEqual(validate_domain("Play.MyDNS.net."), "play.mydns.net")
        self.assertEqual(validate_domain("localhost", allow_single_label=True), "localhost")
        with self.assertRaises(ValueError):
            validate_domain("")
        with self.assertRaises(ValueError):
            validate_domain("bad;rm -rf /")
        with self.assertRaises(ValueError):
            validate_domain("singlelabel", allow_single_label=False)

    def test_validate_ip_and_cidr(self) -> None:
        self.assertEqual(validate_ip("1.1.1.1"), "1.1.1.1")
        self.assertEqual(validate_ip_or_cidr("192.168.1.5"), "192.168.1.5/32")
        self.assertEqual(validate_ip_or_cidr("10.0.0.5/24"), "10.0.0.0/24")
        with self.assertRaises(ValueError):
            validate_ip("999.999.1.1")
        with self.assertRaises(ValueError):
            validate_ip_or_cidr("not-an-ip")

    def test_validate_port(self) -> None:
        self.assertEqual(validate_port("53"), 53)
        self.assertEqual(validate_port(8080), 8080)
        with self.assertRaises(ValueError):
            validate_port(0)
        with self.assertRaises(ValueError):
            validate_port(70000)

    def test_password_hashing(self) -> None:
        hashed = hash_password("secret-pass-123", iterations=10_000)
        self.assertTrue(verify_password("secret-pass-123", hashed))
        self.assertFalse(verify_password("wrong-pass", hashed))
        self.assertFalse(verify_password("secret-pass-123", "invalid-format"))

    def test_config_store_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.json"
            store = ConfigStore(cfg_path)
            self.assertFalse(store.exists())
            cfg = store.load()
            self.assertTrue(store.exists())
            self.assertEqual(cfg["dns_port"], 53)
            self.assertTrue(len(cfg["upstreams"]) >= 8)
            self.assertTrue(len(cfg["game_packs"]) >= 8)

            cfg["domain"] = "dns.gamingnode.net"
            store.save(cfg)
            reloaded = store.load()
            self.assertEqual(reloaded["domain"], "dns.gamingnode.net")
            self.assertEqual(reloaded["doh_secret_path"], cfg["doh_secret_path"])

    def test_default_config_custom_password(self) -> None:
        cfg = build_default_config(initial_password="my-custom-password")
        self.assertEqual(cfg["panel"]["initial_password_hint"], "")
        self.assertTrue(verify_password("my-custom-password", cfg["panel"]["password_hash"]))


if __name__ == "__main__":
    unittest.main()
