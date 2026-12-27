import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from dns_private.config import ConfigStore, build_default_config
from dns_private.web.app import create_app


class TestWebApi(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg_path = Path(self.tmp.name) / "config.json"
        cfg = build_default_config(initial_password="panel-secret-pass")
        cfg["server_ip"] = "198.51.100.10"
        cfg["domain"] = "dns.gamingnode.net"
        ConfigStore(self.cfg_path).save(cfg)
        self.app = create_app(config_path=self.cfg_path, enable_background_tasks=False)
        self.client = TestClient(self.app)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _login(self) -> None:
        resp = self.client.post(
            "/api/auth/login",
            json={"username": "admin", "password": "panel-secret-pass"},
        )
        self.assertEqual(resp.status_code, 200)
        self.assertTrue(resp.json()["ok"])

    def test_auth_guard_and_login(self) -> None:
        unauth = self.client.get("/api/overview")
        self.assertEqual(unauth.status_code, 401)

        bad = self.client.post("/api/auth/login", json={"username": "admin", "password": "wrong"})
        self.assertEqual(bad.status_code, 401)

        self._login()
        me = self.client.get("/api/auth/me")
        self.assertEqual(me.status_code, 200)
        self.assertTrue(me.json()["authenticated"])

    def test_overview_routing_whitelist_and_profiles(self) -> None:
        self._login()

        ov = self.client.get("/api/overview")
        self.assertEqual(ov.status_code, 200)
        data = ov.json()
        self.assertIn("telemetry", data)
        self.assertIn("endpoints", data)

        # Whitelist add & delete
        wl_add = self.client.post("/api/access/whitelist", json={"cidr": "203.0.113.44"})
        self.assertEqual(wl_add.status_code, 200)
        self.assertIn("203.0.113.44/32", wl_add.json()["whitelist"])

        wl_del = self.client.delete("/api/access/whitelist", params={"cidr": "203.0.113.44"})
        self.assertEqual(wl_del.status_code, 200)
        self.assertNotIn("203.0.113.44/32", wl_del.json()["whitelist"])

        # Local DNS record add & delete
        rec_add = self.client.post(
            "/api/routing/records",
            json={"name": "lobby.gamingnode.net", "rtype": "A", "value": "198.51.100.50", "ttl": 300},
        )
        self.assertEqual(rec_add.status_code, 200)
        rid = rec_add.json()["record"]["id"]

        # Custom split-DNS route
        rt_add = self.client.post(
            "/api/routing/custom",
            json={"domain": "matchmaking.net", "action": "pool", "target": "gaming"},
        )
        self.assertEqual(rt_add.status_code, 200)

        # Game pack toggle
        pk = self.client.patch("/api/routing/packs/riot", json={"enabled": True, "target_pool": "gaming"})
        self.assertEqual(pk.status_code, 200)
        self.assertEqual(pk.json()["pack"]["target_pool"], "gaming")

        # Download Apple mobileconfig & Windows ps1
        mc = self.client.get("/api/clients/mobileconfig", params={"mode": "doh"})
        self.assertEqual(mc.status_code, 200)
        self.assertIn("com.apple.dnsSettings.managed", mc.text)

        ps1 = self.client.get("/api/clients/windows.ps1")
        self.assertEqual(ps1.status_code, 200)
        self.assertIn("198.51.100.10", ps1.text)

        # Delete local record
        rec_del = self.client.delete(f"/api/routing/records/{rid}")
        self.assertEqual(rec_del.status_code, 200)

    def test_settings_and_validation(self) -> None:
        self._login()
        res = self.client.patch(
            "/api/settings",
            json={"language": "fa", "domain": "play.gamingnode.net"},
        )
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.json()["config"]["panel"]["language"], "fa")
        self.assertEqual(res.json()["config"]["domain"], "play.gamingnode.net")

        val = self.client.post("/api/system/service/validate")
        self.assertEqual(val.status_code, 200)
        self.assertTrue(val.json()["validation"]["ok"])

    def test_static_ui_assets_served(self) -> None:
        for path, needle in [
            ("/", "Dns-Private Control Panel"),
            ("/static/styles.css", "--ground: #171719"),
            ("/static/charts.js", "window.Charts"),
            ("/static/app.js", "/api/stream"),
        ]:
            res = self.client.get(path)
            self.assertEqual(res.status_code, 200, f"Failed serving {path}")
            self.assertIn(needle, res.text)


if __name__ == "__main__":
    unittest.main()
