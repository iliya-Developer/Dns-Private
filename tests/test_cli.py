import tempfile
import unittest
from pathlib import Path

from dns_private.cli import build_parser, main, render_banner
from dns_private.config import ConfigStore, build_default_config, verify_password


class TestCli(unittest.TestCase):
    def test_banner_alignment_with_long_values(self) -> None:
        info = {
            "ip": "198.51.100.123",
            "country": "Germany",
            "isp": "Hetzner Online GmbH Very Long ISP Name",
            "os": "Ubuntu 22.04.5 LTS",
        }
        status = {"overall_running": True, "panel": {"active": True}}
        cfg = build_default_config("testpass123")
        banner = render_banner(info, status, cfg)
        lines = banner.splitlines()
        widths = {len(line) for line in lines}
        self.assertEqual(len(widths), 1, f"Banner lines have inconsistent widths: {widths}")

    def test_cli_flags_allow_ip_and_set_password(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg_path = Path(tmp) / "config.json"
            rc1 = main(["--config", str(cfg_path), "--allow-ip", "203.0.113.77"])
            self.assertEqual(rc1, 0)
            cfg = ConfigStore(cfg_path).load()
            self.assertIn("203.0.113.77/32", cfg["whitelist"])

            rc2 = main(["--config", str(cfg_path), "--set-password", "new-strong-pass"])
            self.assertEqual(rc2, 0)
            cfg2 = ConfigStore(cfg_path).load()
            self.assertTrue(verify_password("new-strong-pass", cfg2["panel"]["password_hash"]))

    def test_parser_flags(self) -> None:
        parser = build_parser()
        args = parser.parse_args(["--panel", "--panel-port", "9090"])
        self.assertTrue(args.panel)
        self.assertEqual(args.panel_port, 9090)


if __name__ == "__main__":
    unittest.main()
