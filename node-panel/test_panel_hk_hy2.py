"""HK panel route tests; helper work is replaced at the process boundary only."""

import contextlib
import base64
import hashlib
import http.client
import importlib.util
import io
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from unittest import mock


ROOT = Path(__file__).resolve().parent
PANEL = ROOT / "nodepanel.py"
TOKEN = "a" * 40
HY2_TOKEN = TOKEN
NODE = {
    "name": "HK-DIRECT", "remark": "", "listen_port": 20004,
    "upstream_type": "direct", "upstream_host": "127.0.0.1", "upstream_port": 1,
    "expected_exit_ip": "192.0.2.1", "udp": False, "lifecycle_status": "active",
}


class HkHy2PanelTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        with mock.patch.dict(os.environ, {"NODEPANEL_DATA_DIR": cls.temp.name}):
            spec = importlib.util.spec_from_file_location("hk_hy2_panel_test", PANEL)
            cls.panel = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(cls.panel)
        cls.panel.atomic_json(cls.panel.AUTH_FILE, {"test_auth_file": True})

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def setUp(self):
        self.calls = []
        self.speed_gate = threading.Event()
        self.speed_gate.set()
        self.hy2_uri = "hysteria2://test-only@example.invalid:443/?sni=example.invalid"
        self.session = self.panel.issue_session()
        self.helper_patch = mock.patch.object(self.panel, "call_helper", self.fake_helper)
        self.helper_patch.start()
        self.server = self.panel.PanelServer(("127.0.0.1", 0), self.panel.Handler)
        self.server_thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.server_thread.start()

    def tearDown(self):
        self.speed_gate.set()
        self.server.shutdown()
        self.server.server_close()
        self.server_thread.join(timeout=2)
        self.helper_patch.stop()

    def fake_helper(self, action, payload=None, *, binary=False, timeout=60):
        self.calls.append((action, payload, binary))
        if action == "list":
            return {"nodes": [dict(NODE)]}
        if action == "status":
            return {"active": True, "memory": "1M", "node_count": 1}
        if action == "uri":
            return {"uri": "ss://test-only@example.invalid:20004", "stable_uri": "trojan://test-only@example.invalid:443", "clash_token": TOKEN, "hy2_uri": self.hy2_uri, "hy2_clash_token": HY2_TOKEN}
        if action in {"qr", "stable_qr", "hy2_qr"}:
            if payload != {"name": "HK-DIRECT"} or not binary:
                raise AssertionError("QR helper payload must contain only the validated node")
            return b"\x89PNG\r\n\x1a\nTEST"
        if action in {"clash", "hy2_clash"}:
            expected = TOKEN if action == "clash" else HY2_TOKEN
            if payload != {"name": "HK-DIRECT", "token": expected}:
                raise self.panel.PanelError("invalid subscription")
            return {"content": "mixed-port: 7890\nproxies: []\n"}
        if action == "speed":
            if payload != {"name": "HK-DIRECT"}:
                raise AssertionError("Speed helper must not receive a user-controlled URL")
            self.speed_gate.wait(2)
            return {"ok": True, "result": {"status": "completed", "verified": True, "actual_bytes": 1024, "expected_exit_ip": "192.0.2.1"}}
        raise AssertionError("unexpected helper action " + action)

    def request(self, method, path, *, form=None, session=True, origin=True, extra_headers=None):
        headers = {}
        if session:
            value = self.session if session is True else session
            headers["Cookie"] = self.panel.SESSION_COOKIE + "=" + value
        if origin:
            headers.update({"Origin": self.panel.PUBLIC_ORIGIN, "X-Panel-Public": "1"})
        headers.update(extra_headers or {})
        body = None
        if form is not None:
            body = urllib.parse.urlencode(form)
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
        try:
            conn.request(method, path, body=body, headers=headers)
            response = conn.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            conn.close()

    def start_form(self, **changes):
        form = {"csrf": self.panel.csrf_token(self.session), "name": "HK-DIRECT", "server_id": "hk"}
        form.update(changes)
        return form

    def test_qr_page_includes_optional_hy2_and_preserves_legacy_links(self):
        status, _, body = self.request("GET", "/qr/HK-DIRECT?server_id=hk")
        self.assertEqual(status, 200)
        text = body.decode()
        self.assertIn("/hy2-qr/HK-DIRECT.png?server_id=hk", text)
        self.assertIn("/clash-hy2/HK-DIRECT/" + HY2_TOKEN + ".yaml?server_id=hk", text)
        self.assertIn("/stable-qr/HK-DIRECT.png", text)
        self.assertIn("/qr/HK-DIRECT.png", text)
        self.assertIn("/clash/HK-DIRECT/" + TOKEN + ".yaml", text)

    def test_optional_hy2_missing_does_not_break_old_qr_page(self):
        self.hy2_uri = ""
        status, _, body = self.request("GET", "/qr/HK-DIRECT")
        self.assertEqual(status, 200)
        self.assertNotIn(b"/hy2-qr/", body)
        self.assertIn(b"/stable-qr/HK-DIRECT.png", body)

    def test_dashboard_exposes_speed_link_per_node(self):
        status, _, body = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b'/speed/HK-DIRECT?server_id=hk', body)
        self.assertFalse(any(call[0] == "speed" for call in self.calls))

    def test_hy2_qr_requires_session_then_returns_helper_png(self):
        status, _, _ = self.request("GET", "/hy2-qr/HK-DIRECT.png?server_id=hk", session=False)
        self.assertEqual(status, 303)
        self.assertEqual(self.calls, [])
        status, headers, body = self.request("GET", "/hy2-qr/HK-DIRECT.png?server_id=hk")
        self.assertEqual(status, 200)
        self.assertEqual(headers["Content-Type"], "image/png")
        self.assertTrue(body.startswith(b"\x89PNG"))

    def test_hy2_subscription_validates_token_without_session(self):
        path = "/clash-hy2/HK-DIRECT/" + HY2_TOKEN + ".yaml?server_id=hk"
        status, headers, body = self.request("GET", path, session=False)
        self.assertEqual(status, 200)
        self.assertEqual(headers["Content-Type"], "application/yaml; charset=utf-8")
        self.assertTrue(body.startswith(b"mixed-port:"))
        bad = path.replace(HY2_TOKEN, "b" * 40)
        self.assertEqual(self.request("GET", bad, session=False)[0], 404)

    def test_hy2_routes_reject_wrong_server_and_invalid_node(self):
        for path in ["/hy2-qr/HK-DIRECT.png?server_id=us", "/clash-hy2/HK-DIRECT/" + HY2_TOKEN + ".yaml?server_id=us", "/hy2-qr/%3Bbad.png?server_id=hk"]:
            status, _, _ = self.request("GET", path)
            self.assertIn(status, (400, 404))
        self.assertFalse(any(call[0] in {"hy2_qr", "hy2_clash"} for call in self.calls))

    def test_speed_get_only_displays_page_and_keeps_script_csp_usable(self):
        status, headers, body = self.request("GET", "/speed/HK-DIRECT?server_id=hk")
        self.assertEqual(status, 200)
        self.assertIn(b"/speed/start", body)
        self.assertIn(b"server_id", body)
        self.assertFalse(any(call[0] == "speed" for call in self.calls))
        self.assertIn("connect-src 'self'", headers["Content-Security-Policy"])
        self.assertIn("script-src", headers["Content-Security-Policy"])
        script = re.search(r"<script>(.*?)</script>", body.decode(), re.S).group(1)
        digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
        self.assertIn("'sha256-" + digest + "'", headers["Content-Security-Policy"])
        self.assertNotIn("script-src 'unsafe-inline'", headers["Content-Security-Policy"])
        _, old_headers, _ = self.request("GET", "/qr/HK-DIRECT")
        self.assertNotIn("script-src", old_headers["Content-Security-Policy"])

    def test_speed_post_requires_session_csrf_and_same_origin(self):
        self.assertEqual(self.request("POST", "/speed/start", form=self.start_form(), session=False)[0], 303)
        self.assertEqual(self.request("POST", "/speed/start", form=self.start_form(csrf="bad"))[0], 403)
        self.assertEqual(self.request("POST", "/speed/start", form=self.start_form(), extra_headers={"Origin": "https://cross-site.invalid"})[0], 403)
        self.assertFalse(any(call[0] == "speed" for call in self.calls))

    def test_speed_start_is_async_and_result_is_session_owned(self):
        self.speed_gate.clear()
        started = time.monotonic()
        status, _, body = self.request("POST", "/speed/start", form=self.start_form())
        self.assertEqual(status, 202)
        self.assertLess(time.monotonic() - started, 1)
        job = json.loads(body)
        self.assertIn("id", job)
        list_status, _, _ = self.request("GET", "/")
        self.assertEqual(list_status, 200)
        other = self.panel.issue_session()
        self.assertEqual(self.request("GET", "/speed/status/" + job["id"] + "?server_id=hk", session=other)[0], 404)
        self.speed_gate.set()
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            status, _, data = self.request("GET", "/speed/status/" + job["id"] + "?server_id=hk")
            self.assertEqual(status, 200)
            observed = json.loads(data)
            if observed.get("result"):
                break
            time.sleep(0.01)
        self.assertEqual(observed["result"]["actual_bytes"], 1024)

    def test_speed_rejects_non_hk_and_invalid_names(self):
        for changes in [{"server_id": "us"}, {"name": "bad;name"}]:
            status, _, _ = self.request("POST", "/speed/start", form=self.start_form(**changes))
            self.assertEqual(status, 400)
        self.assertFalse(any(call[0] == "speed" for call in self.calls))

    def test_speed_rejects_conflicting_query_scope(self):
        status, _, _ = self.request("POST", "/speed/start?server_id=us", form=self.start_form())
        self.assertEqual(status, 400)
        self.assertFalse(any(call[0] == "speed" for call in self.calls))

    def test_speed_second_start_is_rejected_while_first_is_running(self):
        self.speed_gate.clear()
        status, _, _ = self.request("POST", "/speed/start", form=self.start_form())
        self.assertEqual(status, 202)
        other = self.panel.issue_session()
        form = self.start_form(csrf=self.panel.csrf_token(other))
        status, _, _ = self.request("POST", "/speed/start", form=form, session=other)
        self.assertEqual(status, 400)
        self.assertEqual(sum(call[0] == "speed" for call in self.calls), 1)

    def test_new_subscription_access_log_redacts_token(self):
        stream = io.StringIO()
        with contextlib.redirect_stdout(stream):
            self.request("GET", "/clash-hy2/HK-DIRECT/" + HY2_TOKEN + ".yaml?server_id=hk", session=False)
        self.assertNotIn(HY2_TOKEN, stream.getvalue())
        self.assertIn("<redacted>", stream.getvalue())

    def test_legacy_subscription_is_unchanged(self):
        status, _, body = self.request("GET", "/clash/HK-DIRECT/" + TOKEN + ".yaml", session=False)
        self.assertEqual(status, 200)
        self.assertEqual(body, b"mixed-port: 7890\nproxies: []\n")

    def test_isolated_service_import_loads_sibling_common_module(self):
        with tempfile.TemporaryDirectory() as staging:
            stage = Path(staging)
            shutil.copyfile(PANEL, stage / "nodepanel.py")
            shutil.copyfile(ROOT / "nodepanel_hy2.py", stage / "nodepanel_hy2.py")
            env = dict(os.environ, NODEPANEL_DATA_DIR=str(stage / "data"))
            command = "import runpy; runpy.run_path(" + repr(str(stage / "nodepanel.py")) + ", run_name='isolated_import_test')"
            result = subprocess.run([sys.executable, "-I", "-c", command], env=env, capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
