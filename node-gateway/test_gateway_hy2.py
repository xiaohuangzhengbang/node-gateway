"""HK optional H2 contracts, tested against immutable deployment baselines."""
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import types
import unittest
import urllib.parse
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
# Config generation and the mocked transaction tests do not acquire OS locks.
if os.name == "nt":
    sys.modules.setdefault("fcntl", types.ModuleType("fcntl"))


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


gw = load("hy2_gateway_candidate", HERE / "nodegw.py")
helper = load("hy2_helper_candidate", HERE.parent / "node-panel" / "nodepanel_helper.py")
SETTINGS = {"public_host": "hk.example.test", "stable_ws_path": "/test-fixture-only", "hysteria2_enabled": True, "hysteria2_port": 443}
# Frozen hashes of synthetic-only outputs from before the opt-in Hysteria2 release.
LEGACY_ROUTE_FIXTURE = "4835eb00640dec21123cc2c581b78ce3e2120de087fdb76b8ef705a9bf13a7ae"
LEGACY_CLASH_FIXTURE = "bde8782362c951de28ac47a27f333e4182d7bcf97ff58bdfd804e65a281b1a78"
LEGACY_TOKEN_FIXTURE = "630dc39245227cf7163de45166eb569b58bfe3aadb8446f18a5656aaf2c90c9e"


def node(name="HK-1", **changes):
    result = {"name": name, "remark": "节点中文", "listen_port": 20001,
              "upstream_type": "socks", "upstream_host": "proxy.example.test", "upstream_port": 5001,
              "upstream_username": "fixture-user", "upstream_password": "fixture-upstream-secret",
              "expected_exit_ip": "203.0.113.10", "ss_method": "aes-256-gcm", "ss_password": "fixture/secret?@+",
              "udp": False, "lifecycle_status": "active"}
    result.update(changes)
    return result


class H2ConfigTests(unittest.TestCase):
    def render(self, state, settings=None):
        self.assertTrue(hasattr(gw, "render_hy2_config"), "missing isolated H2 renderer")
        with patch.object(gw, "settings", return_value=SETTINGS if settings is None else settings):
            return gw.render_hy2_config(state)

    def test_existing_main_config_is_deeply_unchanged_when_h2_enabled(self):
        state = {"nodes": [node(), node("HK-2", ss_password="second-fixture-secret", listen_port=20002)]}
        untouched = copy.deepcopy(state)
        with patch.object(gw, "settings", return_value=SETTINGS):
            config = gw.render_config(state)
        encoded = json.dumps(config, sort_keys=True, separators=(",", ":")).encode()
        self.assertEqual(hashlib.sha256(encoded).hexdigest(), LEGACY_ROUTE_FIXTURE)
        self.assertEqual(state, untouched)

    def test_h2_is_disabled_without_explicit_true_setting(self):
        for value in (None, False, "true", 1):
            with self.subTest(value=value):
                self.assertIsNone(self.render({"nodes": [node()]}, {**SETTINGS, "hysteria2_enabled": value}))

    def test_h2_users_route_only_to_original_named_outbound(self):
        state = {"nodes": [node(), node("HK-2", ss_password="second-fixture-secret", listen_port=20002, upstream_type="http")]}
        before = copy.deepcopy(state)
        config = self.render(state)
        inbound = config["inbounds"][0]
        self.assertEqual(inbound["type"], "hysteria2")
        self.assertEqual(inbound["tag"], "hysteria2-in")
        self.assertEqual(inbound["listen_port"], 443)
        self.assertEqual(inbound["users"], [{"name": "HK-1", "password": "fixture/secret?@+"}, {"name": "HK-2", "password": "second-fixture-secret"}])
        self.assertEqual(inbound["tls"], {"enabled": True, "server_name": "hk.example.test", "certificate_path": "/etc/sing-box/tls/fullchain.pem", "key_path": "/etc/sing-box/tls/privkey.pem"})
        self.assertEqual(config["route"], {"rules": [
            {"inbound": ["hysteria2-in"], "auth_user": ["HK-1"], "action": "route", "outbound": "out-HK-1"},
            {"inbound": ["hysteria2-in"], "auth_user": ["HK-2"], "action": "route", "outbound": "out-HK-2"},
            {"action": "reject", "method": "default"}], "final": "fail-closed"})
        with patch.object(gw, "settings", return_value={**SETTINGS, "hysteria2_enabled": False}):
            self.assertEqual(config["outbounds"], gw.render_config(state)["outbounds"])
        self.assertEqual(state, before)

    def test_h2_ignores_client_bandwidth_without_fixed_server_bandwidth(self):
        inbound = self.render({"nodes": [node()]})["inbounds"][0]
        self.assertIs(inbound.get("ignore_client_bandwidth"), True)
        self.assertNotIn("up_mbps", inbound)
        self.assertNotIn("down_mbps", inbound)

    def test_quarantined_and_missing_exit_nodes_do_not_get_h2_identity(self):
        state = {"nodes": [node(), node("expired", lifecycle_status="suspected_expired"), node("unbound", expected_exit_ip=""), node("unknown", lifecycle_status="unknown_expiry", ss_password="unknown-fixture")]}
        config = self.render(state)
        self.assertEqual([user["name"] for user in config["inbounds"][0]["users"]], ["HK-1", "unknown"])
        self.assertEqual([item["tag"] for item in config["outbounds"]], ["out-HK-1", "out-unknown", "fail-closed"])

    def test_duplicate_h2_identity_or_credential_fails_closed(self):
        for other in (node("HK-1", ss_password="second"), node("HK-2")):
            with self.subTest(name=other["name"]), self.assertRaises(gw.NodegwError):
                self.render({"nodes": [node(), other]})

    def test_invalid_h2_port_is_rejected(self):
        for value in (0, 65536, True, "443", None):
            with self.subTest(port=value), self.assertRaises(gw.NodegwError):
                self.render({"nodes": [node()]}, {**SETTINGS, "hysteria2_port": value})


class LifecycleTests(unittest.TestCase):
    def test_rollback_write_failure_still_attempts_all_restores_and_restarts(self):
        old = {"nodes": [node()]}
        new = {"nodes": [node(upstream_host="replacement.example.test")]}
        for failing_stage in ("state", "main", "h2"):
            events = []
            counts = {stage: 0 for stage in ("state", "main", "h2", "restart-main", "restart-h2")}
            def perform(stage):
                counts[stage] += 1
                events.append(stage)
                if stage == failing_stage and counts[stage] == 2:
                    raise OSError("fixture-private-rollback-error")
                if stage == "restart-h2" and counts[stage] == 1:
                    raise gw.NodegwError("injected application failure")
            with self.subTest(stage=failing_stage), patch.object(gw, "settings", return_value=SETTINGS), patch.object(gw, "validate_config"), patch.object(gw, "validate_hy2_config"), patch.object(gw, "atomic_json", side_effect=lambda *a, **kw: perform("state")), patch.object(gw, "atomic_config", side_effect=lambda *a, **kw: perform("main")), patch.object(gw, "atomic_hy2_config", side_effect=lambda *a, **kw: perform("h2")), patch.object(gw, "service_restart", side_effect=lambda: perform("restart-main")), patch.object(gw, "hy2_service_restart", side_effect=lambda: perform("restart-h2")):
                with self.assertRaises(Exception) as error:
                    gw.commit_state(old, new)
                self.assertEqual(events, ["state", "main", "h2", "restart-main", "restart-h2"] * 2)
                self.assertIsInstance(error.exception, gw.NodegwError)
                self.assertEqual(str(error.exception), "deployment failed and rollback incomplete")
                self.assertNotIn("fixture-private", str(error.exception))

    def test_h2_disabled_does_not_touch_auxiliary_config_or_service(self):
        old, new = {"nodes": [node()]}, {"nodes": []}
        writes = {}
        with patch.object(gw, "settings", return_value={**SETTINGS, "hysteria2_enabled": False}), patch.object(gw, "validate_config"), patch.object(gw, "atomic_json", side_effect=lambda path, data: writes.update(state=copy.deepcopy(data))), patch.object(gw, "atomic_config", side_effect=lambda data: writes.update(main=copy.deepcopy(data))), patch.object(gw, "atomic_hy2_config", side_effect=AssertionError("disabled H2 config write")), patch.object(gw, "hy2_service_restart", side_effect=AssertionError("disabled H2 service restart")), patch.object(gw, "service_restart"):
            gw.commit_state(old, new)
        self.assertEqual(writes["state"], new)
        self.assertEqual(writes["main"]["inbounds"], [{"type": "trojan", "tag": "stable-trojan-in", "listen": "127.0.0.1", "listen_port": 17900, "users": [], "transport": {"type": "ws", "path": "/test-fixture-only"}}])

    def test_failure_after_h2_write_restores_both_configs_and_state(self):
        self.assertTrue(hasattr(gw, "HY2_CONFIG_FILE"), "missing H2 transaction integration")
        old = {"nodes": [node()]}
        new = {"nodes": [node(upstream_host="replacement.example.test")]}
        with tempfile.TemporaryDirectory() as tmp:
            state_path, main_path, h2_path = (Path(tmp) / name for name in ("state.json", "main.json", "h2.json"))
            with patch.object(gw, "settings", return_value=SETTINGS):
                old_main, old_h2 = gw.render_config(old), gw.render_hy2_config(old)
            for path, content in ((state_path, old), (main_path, old_main), (h2_path, old_h2)):
                path.write_text(json.dumps(content), encoding="utf-8")
            events = []
            def restart_h2():
                events.append("h2")
                if events.count("h2") == 1:
                    self.assertEqual(json.loads(h2_path.read_text(encoding="utf-8"))["outbounds"][0]["server"], "replacement.example.test")
                    raise gw.NodegwError("injected restart failure")
            with patch.object(gw, "STATE_FILE", state_path), patch.object(gw, "CONFIG_FILE", main_path), patch.object(gw, "HY2_CONFIG_FILE", h2_path), patch.object(gw, "settings", return_value=SETTINGS), patch.object(gw, "validate_config"), patch.object(gw, "validate_hy2_config"), patch.object(gw.shutil, "chown"), patch.object(gw, "service_restart", side_effect=lambda: events.append("main")), patch.object(gw, "hy2_service_restart", side_effect=restart_h2):
                with self.assertRaisesRegex(gw.NodegwError, "injected restart failure"):
                    gw.commit_state(old, new)
            self.assertEqual(json.loads(state_path.read_text(encoding="utf-8")), old)
            self.assertEqual(json.loads(main_path.read_text(encoding="utf-8")), old_main)
            self.assertEqual(json.loads(h2_path.read_text(encoding="utf-8")), old_h2)
            self.assertEqual(events, ["main", "h2", "main", "h2"])

    def test_h2_validation_failure_never_mutates_existing_files(self):
        self.assertTrue(hasattr(gw, "validate_hy2_config"), "missing H2 preflight validator")
        with tempfile.TemporaryDirectory() as tmp:
            state_path = Path(tmp) / "state.json"
            state_path.write_text("original-state", encoding="utf-8")
            with patch.object(gw, "STATE_FILE", state_path), patch.object(gw, "settings", return_value=SETTINGS), patch.object(gw, "validate_config"), patch.object(gw, "validate_hy2_config", side_effect=gw.NodegwError("invalid h2")):
                with self.assertRaisesRegex(gw.NodegwError, "invalid h2"):
                    gw.commit_state({"nodes": [node()]}, {"nodes": []})
            self.assertEqual(state_path.read_text(encoding="utf-8"), "original-state")


class HelperTests(unittest.TestCase):
    def test_speed_completed_and_isolated_contracts_are_returned_unchanged(self):
        for status in ("completed", "isolated"):
            result = {"status": status, "actual_bytes": 5000000 if status == "completed" else 0,
                      "verified": status == "completed", "errors": []}
            capture = io.StringIO()
            with self.subTest(status=status), patch.object(helper, "read_payload", return_value={"name": "HK-1"}), patch.object(helper, "find_node", return_value=node()), patch.object(helper, "gateway_settings", return_value=SETTINGS), patch.object(helper, "run_nodegw", return_value=json.dumps(result)), contextlib.redirect_stdout(capture):
                try:
                    helper.command_speed()
                except helper.HelperError as error:
                    self.fail("valid final speed status rejected: " + str(error))
                self.assertEqual(json.loads(capture.getvalue()), {"ok": True, "result": result})

    def test_h2_qr_encoder_failure_has_safe_explicit_error(self):
        response = types.SimpleNamespace(returncode=1, stdout=b"", stderr=b"fixture/secret?@+")
        with patch.object(helper, "read_payload", return_value={"name": "HK-1"}), patch.object(helper, "find_node", return_value=node()), patch.object(helper, "gateway_settings", return_value=SETTINGS), patch.object(helper.subprocess, "run", return_value=response):
            with self.assertRaises(helper.HelperError) as error:
                helper.command_hy2_qr()
        self.assertNotIn("fixture", str(error.exception))

    def test_h2_subscription_rejects_extra_fields(self):
        with patch.object(helper, "read_payload", return_value={"name": "HK-1", "token": helper.clash_token(node()), "url": "https://not-allowed.test/"}), self.assertRaises(helper.HelperError):
            helper.command_hy2_clash()

    def test_speed_disabled_and_malformed_results_are_rejected(self):
        with patch.object(helper, "read_payload", return_value={"name": "HK-1"}), patch.object(helper, "find_node", return_value=node()), patch.object(helper, "gateway_settings", return_value={**SETTINGS, "hysteria2_enabled": False}), self.assertRaises(helper.HelperError):
            helper.command_speed()
        for output in ("not-json", "[]", '{"status":"success","mbps":NaN}', '{"status":"unknown"}'):
            with self.subTest(output=output), patch.object(helper, "read_payload", return_value={"name": "HK-1"}), patch.object(helper, "find_node", return_value=node()), patch.object(helper, "gateway_settings", return_value=SETTINGS), patch.object(helper, "run_nodegw", return_value=output), self.assertRaises(helper.HelperError):
                helper.command_speed()

    def test_original_clash_and_token_stay_byte_identical(self):
        with patch.object(helper, "gateway_settings", return_value=SETTINGS):
            self.assertEqual(hashlib.sha256(helper.clash_config(node()).encode()).hexdigest(), LEGACY_CLASH_FIXTURE)
            self.assertEqual(hashlib.sha256(helper.clash_token(node()).encode()).hexdigest(), LEGACY_TOKEN_FIXTURE)

    def test_h2_uri_escapes_password_and_uses_validated_tls(self):
        self.assertTrue(hasattr(helper, "hy2_uri"), "missing optional H2 URI")
        with patch.object(helper, "gateway_settings", return_value=SETTINGS):
            value = helper.hy2_uri(node())
        uri = urllib.parse.urlsplit(value)
        self.assertEqual(uri.scheme, "hysteria2")
        self.assertEqual(urllib.parse.unquote(uri.username), "fixture/secret?@+")
        self.assertEqual(uri.hostname, "hk.example.test")
        self.assertEqual(uri.port, 443)
        self.assertEqual(urllib.parse.parse_qs(uri.query), {"sni": ["hk.example.test"]})
        self.assertEqual(uri.fragment, "HK-1")
        self.assertNotIn("insecure", value)

    def test_disabled_or_quarantined_nodes_cannot_export_h2(self):
        self.assertTrue(hasattr(helper, "hy2_uri"), "missing optional H2 URI")
        with patch.object(helper, "gateway_settings", return_value={**SETTINGS, "hysteria2_enabled": False}), self.assertRaises(helper.HelperError):
            helper.hy2_uri(node())
        with patch.object(helper, "gateway_settings", return_value=SETTINGS):
            for data in (node(lifecycle_status="suspected_expired"), node(expected_exit_ip="")):
                with self.assertRaises(helper.HelperError):
                    helper.hy2_uri(data)

    def test_opt_in_subscription_is_manual_and_stable_first(self):
        self.assertTrue(hasattr(helper, "hy2_clash_config"), "missing opt-in H2 subscription")
        with patch.object(helper, "gateway_settings", return_value=SETTINGS):
            output = helper.hy2_clash_config(node())
        self.assertIn("type: hysteria2", output)
        self.assertIn("skip-cert-verify: false", output)
        self.assertIn("type: select", output)
        self.assertNotIn("url-test", output)
        self.assertNotIn("fallback", output)
        self.assertNotIn("DIRECT", output)
        group = output.split("proxy-groups:", 1)[1]
        self.assertLess(group.index("稳定入口"), group.index("Hysteria2"))

    def test_uri_command_adds_h2_only_when_enabled(self):
        for enabled in (True, False):
            capture = io.StringIO()
            with patch.object(helper, "read_payload", return_value={"name": "HK-1"}), patch.object(helper, "find_node", return_value=node()), patch.object(helper, "run_nodegw", return_value="ss://fixture"), patch.object(helper, "gateway_settings", return_value={**SETTINGS, "hysteria2_enabled": enabled}), contextlib.redirect_stdout(capture):
                self.assertEqual(helper.command_uri(), 0)
            output = json.loads(capture.getvalue())
            self.assertEqual(output["uri"], "ss://fixture")
            self.assertEqual("hy2_uri" in output, enabled)

    def test_h2_subscription_requires_existing_exact_token(self):
        self.assertTrue(hasattr(helper, "command_hy2_clash"), "missing H2 subscription action")
        with patch.object(helper, "read_payload", return_value={"name": "HK-1", "token": "0" * 40}), patch.object(helper, "find_node", return_value=node()), self.assertRaises(helper.HelperError):
            helper.command_hy2_clash()
        capture = io.StringIO()
        with patch.object(helper, "read_payload", return_value={"name": "HK-1", "token": helper.clash_token(node())}), patch.object(helper, "find_node", return_value=node()), patch.object(helper, "gateway_settings", return_value=SETTINGS), contextlib.redirect_stdout(capture):
            helper.command_hy2_clash()
        self.assertIn("type: hysteria2", json.loads(capture.getvalue())["content"])

    def test_h2_qr_and_speed_reject_unsupported_fields_before_execution(self):
        for method in ("command_hy2_qr", "command_speed"):
            self.assertTrue(hasattr(helper, method), "missing exact H2/speed action")
            with patch.object(helper, "read_payload", return_value={"name": "HK-1", "url": "https://not-allowed.test/"}), self.assertRaises(helper.HelperError):
                getattr(helper, method)()

    def test_h2_qr_uses_real_uri_as_stdin_not_process_argument(self):
        self.assertTrue(hasattr(helper, "command_hy2_qr"), "missing H2 QR action")
        sent = []
        def encode(command, **kwargs):
            sent.append((command, kwargs["input"]))
            return types.SimpleNamespace(returncode=0, stdout=b"\x89PNG\r\n\x1a\nfixture", stderr=b"")
        output = types.SimpleNamespace(buffer=io.BytesIO())
        with patch.object(helper, "read_payload", return_value={"name": "HK-1"}), patch.object(helper, "find_node", return_value=node()), patch.object(helper, "gateway_settings", return_value=SETTINGS), patch.object(helper.subprocess, "run", side_effect=encode), patch.object(helper.sys, "stdout", output):
            self.assertEqual(helper.command_hy2_qr(), 0)
        self.assertTrue(output.buffer.getvalue().startswith(b"\x89PNG"))
        self.assertTrue(sent[0][1].startswith(b"hysteria2://"))
        self.assertFalse(any("fixture" in arg for arg in sent[0][0]))

    def test_speed_returns_structured_failed_result_without_fake_success(self):
        self.assertTrue(hasattr(helper, "command_speed"), "missing bounded speed action")
        result = {"status": "failed", "actual_bytes": 0, "verified": False, "errors": ["exit_mismatch"]}
        capture = io.StringIO()
        with patch.object(helper, "read_payload", return_value={"name": "HK-1"}), patch.object(helper, "find_node", return_value=node()), patch.object(helper, "gateway_settings", return_value=SETTINGS), patch.object(helper, "run_nodegw", return_value=json.dumps(result)), contextlib.redirect_stdout(capture):
            helper.command_speed()
        self.assertEqual(json.loads(capture.getvalue()), {"ok": True, "result": result})


class SpeedCliTests(unittest.TestCase):
    def test_speed_cli_preserves_completed_and_isolated_final_contract(self):
        for status in ("completed", "isolated"):
            result = {"status": status, "actual_bytes": 5000000 if status == "completed" else 0, "verified": status == "completed", "errors": []}
            module = types.SimpleNamespace(measure=lambda *a: result)
            capture = io.StringIO()
            with self.subTest(status=status), patch.object(gw, "settings", return_value=SETTINGS), patch.object(gw, "load_state", return_value={"nodes": [node()]}), patch.object(gw, "load_speed_module", return_value=module), contextlib.redirect_stdout(capture):
                try:
                    gw.cmd_speed(types.SimpleNamespace(name="HK-1"))
                except gw.NodegwError as error:
                    self.fail("valid final speed status rejected: " + str(error))
                self.assertEqual(json.loads(capture.getvalue()), result)

    def test_speed_unexpected_exception_becomes_safe_failed_result(self):
        def fail(*args):
            raise RuntimeError("fixture-upstream-secret")
        capture = io.StringIO()
        with patch.object(gw, "settings", return_value=SETTINGS), patch.object(gw, "load_state", return_value={"nodes": [node()]}), patch.object(gw, "load_speed_module", return_value=types.SimpleNamespace(measure=fail)), contextlib.redirect_stdout(capture):
            gw.cmd_speed(types.SimpleNamespace(name="HK-1"))
        result = json.loads(capture.getvalue())
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["errors"], ["probe_internal_error"])
        self.assertNotIn("fixture", capture.getvalue())

    def test_speed_cli_is_unavailable_without_hk_setting(self):
        with patch.object(gw, "settings", return_value={**SETTINGS, "hysteria2_enabled": False}), self.assertRaises(gw.NodegwError):
            gw.cmd_speed(types.SimpleNamespace(name="HK-1"))

    def test_speed_cli_calls_fixed_module_with_original_node_and_connectors(self):
        self.assertTrue(hasattr(gw, "cmd_speed"), "missing nodegw speed entry")
        result = {"status": "failed", "actual_bytes": 0, "verified": False, "errors": ["timeout"]}
        module = types.SimpleNamespace(measure=lambda actual, connect, health: result if actual["name"] == "HK-1" and connect is gw.upstream_connect and health is gw.health_ip else {})
        capture = io.StringIO()
        with patch.object(gw, "settings", return_value=SETTINGS), patch.object(gw, "load_state", return_value={"nodes": [node()]}), patch.object(gw, "load_speed_module", return_value=module), contextlib.redirect_stdout(capture):
            args = gw.parser().parse_args(["speed", "HK-1"])
            args.func(args)
        self.assertEqual(json.loads(capture.getvalue()), result)


class RelayConfigTests(unittest.TestCase):
    def test_only_configured_socks5_host_uses_the_relay(self):
        value = node(upstream_host="PROXY.EXAMPLE.TEST.")
        self.assertEqual(gw.singbox_upstream(value, SETTINGS), ("PROXY.EXAMPLE.TEST.", 5001))
        options = {**SETTINGS, "paced_socks_hosts": ["proxy.example.test"]}
        self.assertEqual(gw.singbox_upstream(value, options), ("127.0.0.1", 15001))
        self.assertEqual(gw.singbox_upstream({**value, "upstream_type": "http"}, options), ("PROXY.EXAMPLE.TEST.", 5001))

    def test_health_and_speed_connector_dials_configured_relay_without_fallback(self):
        value = node()
        options = {**SETTINGS, "paced_socks_hosts": ["proxy.example.test"]}
        with patch.object(gw, "settings", return_value=options), \
                patch.object(gw.socket, "create_connection", side_effect=ConnectionRefusedError) as dial:
            with self.assertRaises(ConnectionRefusedError):
                gw.upstream_connect(value, "target.example.test", 443, timeout=1)
        dial.assert_called_once_with(("127.0.0.1", 15001), timeout=1)

    def test_relay_host_list_is_validated_at_config_boundary(self):
        for invalid in (None, "proxy.example.test", [42]):
            with self.subTest(value=invalid), patch.object(gw, "load_json", return_value={**SETTINGS, "paced_socks_hosts": invalid}):
                with self.assertRaises(gw.NodegwError):
                    gw.settings()


if __name__ == "__main__":
    unittest.main(verbosity=2)
