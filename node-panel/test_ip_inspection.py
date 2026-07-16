#!/usr/bin/env python3
"""Regression tests for the node panel's multi-channel IP inspection."""

import importlib.util
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


TEST_DATA = tempfile.TemporaryDirectory()
os.environ.setdefault("NODEPANEL_DATA_DIR", TEST_DATA.name)
SERVER_SOURCE = Path("/opt/node-panel/nodepanel.py")
SOURCE = os.environ.get(
    "NODEPANEL_SOURCE",
    str(SERVER_SOURCE if SERVER_SOURCE.exists() else Path(__file__).with_name("nodepanel.py")),
)
SPEC = importlib.util.spec_from_file_location("nodepanel_under_test", SOURCE)
assert SPEC and SPEC.loader
panel = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(panel)


PING_FIXTURE = r'''
<img src="/static/flags/jp.png">
<div class="line asn"><div class="content"><a href="https://example.invalid/as/AS202736">AS202736</a></div></div>
<div class="line asnname"><div class="content">WISDOM CLOUD INTERNET TECHNOLOGY</div></div>
<div class="line orgname"><div class="content">Skyquantum Telecom ltd</div></div>
<div class="line line-iptype"><div class="content"><span>家庭宽带 IP</span></div></div>
<div class="riskitem riskcurrent"><span class="value">15%</span><span class="lab">纯净</span></div>
<div class="line line-nativeip"><div class="content"><span>原生 IP</span></div></div>
<div class="usecountbar" usecount="1 - 10 (极好)"></div>
<span class="scene-name">AI 应用</span><div class="advice level-5">✅ 非常适合</div>
<script>
window.longitude = '139.6917';
window.latitude = '35.6895';
window.loc = `日本 东京都 东京`;
</script>
'''


class InspectionTests(unittest.TestCase):
    def test_health_output_ip(self):
        self.assertEqual(
            panel.observed_ip_from_health({"message": "OK JP-1: exit 203.0.113.10 (expected)"}),
            "203.0.113.10",
        )
        with self.assertRaises(panel.PanelError):
            panel.observed_ip_from_health({"message": "OK without an address"})

    def test_source_a_parses_requested_fields(self):
        with patch.object(panel, "_fetch_url", return_value=PING_FIXTURE):
            result = panel._source_a("203.0.113.10")
        self.assertEqual(result["location"], "日本 东京都 东京")
        self.assertEqual(result["channel"], "Ping0")
        self.assertEqual(result["country_code"], "JP")
        self.assertEqual(result["asn"], "AS202736")
        self.assertEqual(result["asn_owner"], "WISDOM CLOUD INTERNET TECHNOLOGY")
        self.assertEqual(result["company"], "Skyquantum Telecom ltd")
        self.assertEqual(result["ip_type"], "家庭宽带 IP")
        self.assertEqual(result["risk"], "15% 纯净")
        self.assertEqual(result["native"], "原生 IP")
        self.assertEqual(result["shared"], "1 - 10 (极好)")
        self.assertEqual(result["scenarios"][0]["name"], "AI 应用")

    def test_source_a_falls_back_to_free_geo_endpoint(self):
        result = panel._source_a(
            "203.0.113.10",
            "<html>verification required</html>",
            {"ip": "203.0.113.10", "location": "日本 东京都 东京", "asn": "AS202736", "company": "Example Telecom"},
        )
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["location"], "日本 东京都 东京")
        self.assertEqual(result["asn"], "AS202736")
        self.assertIn("免费接口", result["signals"][0])

    def test_source_b_normalizes_risk_signals(self):
        payload = {
            "location": {"country": "Japan", "country_code": "JP", "state": "Tokyo", "city": "Tokyo", "latitude": 35.6, "longitude": 139.6},
            "asn": {"asn": 202736, "org": "WISDOM CLOUD", "type": "isp"},
            "company": {"name": "Skyquantum", "type": "isp"},
            "is_datacenter": False,
            "is_proxy": False,
            "is_vpn": False,
            "is_tor": False,
            "is_abuser": False,
        }
        with patch.object(panel, "_fetch_url", return_value=payload):
            result = panel._source_b("203.0.113.10")
        self.assertEqual(result["channel"], "IPAPI")
        self.assertEqual(result["asn"], "AS202736")
        self.assertIn("未发现明显风险", result["risk"])
        self.assertIn("代理：否", result["signals"])

    def test_source_c_normalizes_location(self):
        payload = {
            "success": True,
            "country": "Japan",
            "country_code": "JP",
            "region": "Tokyo",
            "city": "Toshima City",
            "latitude": 35.7,
            "longitude": 139.7,
            "connection": {"asn": 202736, "org": "Skyquantum", "isp": "WISDOM CLOUD"},
        }
        with patch.object(panel, "_fetch_url", return_value=payload):
            result = panel._source_c("203.0.113.10")
        self.assertEqual(result["location"], "Japan · Tokyo · Toshima City")
        self.assertEqual(result["channel"], "IPWhois")
        self.assertEqual(result["asn"], "AS202736")

    def test_result_page_escapes_values_and_links_named_providers(self):
        sources = [{
            "channel": "Ping0",
            "status": "ok",
            "location": "<script>alert(1)</script>",
            "country_code": "JP",
            "asn": "AS202736",
            "signals": [],
            "scenarios": [],
        }] + [{"channel": label, "status": "error"} for label in ("IPAPI", "IPWhois")]
        rendered = panel.inspection_page({"name": "JP-1", "expected_exit_ip": "203.0.113.10"}, "203.0.113.10", sources, "csrf")
        for brand in ("Ping0", "IPAPI", "IPWhois"):
            self.assertIn(brand, rendered)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", rendered)
        self.assertNotIn("<script>alert(1)</script>", rendered)
        for provider in ("ping0.cc", "ipapi.is", "ipwho.is"):
            self.assertIn(provider, rendered.lower())
        self.assertNotIn("Whoer", rendered)


if __name__ == "__main__":
    unittest.main(verbosity=2)
