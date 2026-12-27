import unittest
import xml.etree.ElementTree as ET

from dns_private.client_profiles import (
    build_endpoints,
    generate_apple_mobileconfig,
    generate_client_guides,
    generate_windows_ps1,
)
from dns_private.config import build_default_config
from dns_private.telemetry import parse_grepq_output, parse_top_list


class TestClientProfilesAndTelemetry(unittest.TestCase):
    def test_endpoints_and_mobileconfig_xml(self) -> None:
        cfg = build_default_config("testpass123")
        cfg["server_ip"] = "198.51.100.10"
        cfg["domain"] = "dns.gamingnode.net"
        cfg["doh_secret_path"] = "mysecret99"

        ep = build_endpoints(cfg)
        self.assertEqual(ep["doh_url"], "https://dns.gamingnode.net/mysecret99/dns-query")
        self.assertEqual(ep["dot_hostname"], "dns.gamingnode.net")

        xml_doh = generate_apple_mobileconfig(cfg, mode="doh")
        root = ET.fromstring(xml_doh)
        self.assertEqual(root.tag, "plist")
        self.assertIn("https://dns.gamingnode.net/mysecret99/dns-query", xml_doh)

        xml_dot = generate_apple_mobileconfig(cfg, mode="dot")
        ET.fromstring(xml_dot)
        self.assertIn("<string>TLS</string>", xml_dot)

        ps1 = generate_windows_ps1(cfg)
        self.assertIn("198.51.100.10", ps1)
        self.assertIn("Add-DnsClientDohServerAddress", ps1)

        guides = generate_client_guides(cfg)
        self.assertEqual(len(guides["platforms"]), 4)

    def test_parse_dnsdist_console_outputs(self) -> None:
        top_raw = """
   1  riotgames.com.                              42 52.5%
   2  steampowered.com.                           18 22.5%
   3  Rest                                        20 25.0%
"""
        top = parse_top_list(top_raw)
        self.assertEqual(len(top), 2)
        self.assertEqual(top[0]["label"], "riotgames.com")
        self.assertEqual(top[0]["count"], 42)

        grepq_raw = """
Time    Client                                          Server       ID    Name                      Type  Lat.   TC RD AA Rcode
-0.2    203.0.113.5:51305                                            4660  riotgames.com.            A               RD    Question
-0.2    203.0.113.5:51305                               1.1.1.1:53   4660  riotgames.com.            A     1.6       RD    No Error. 1 answers
-0.1    203.0.113.5:51306                                            4661  bad.domain.               A               RD    Question
-0.1    203.0.113.5:51306                               1.1.1.1:53   4661  bad.domain.               A     2.1       RD    Non-Existent domain
"""
        events = parse_grepq_output(grepq_raw)
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0]["domain"], "bad.domain")
        self.assertEqual(events[0]["rcode"], "NXDOMAIN")
        self.assertEqual(events[1]["domain"], "riotgames.com")
        self.assertEqual(events[1]["latency_ms"], 1.6)
        self.assertEqual(events[1]["client"], "203.0.113.5")


if __name__ == "__main__":
    unittest.main()
