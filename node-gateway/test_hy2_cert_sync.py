"""Certificate transaction tests; no certificate/private key or service is real."""

import configparser
import contextlib
import io
import importlib.util
import os
from pathlib import Path
import stat
import tempfile
import types
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parent
SOURCE = ROOT / "hy2_cert_sync.py"
if SOURCE.exists():
    SPEC = importlib.util.spec_from_file_location("hy2_cert_sync_test", SOURCE)
    sync = importlib.util.module_from_spec(SPEC)
    SPEC.loader.exec_module(sync)
else:
    sync = types.ModuleType("hy2_cert_sync_missing")


class CertificateTransactionTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(callable(getattr(sync, "synchronize", None)), "certificate synchronizer is not implemented")
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.lineage = self.root / "lineage"
        self.lineage.mkdir()
        (self.lineage / "fullchain.pem").write_bytes(b"TEST-CERTIFICATE-NOT-PEM")
        (self.lineage / "privkey.pem").write_bytes(b"TEST-PRIVATE-KEY-NOT-PEM")
        self.destination = self.root / "cache"
        self.config = self.root / "hysteria2.json"
        self.commands = []
        self.bad_key = False
        self.bad_san = False
        self.expired = False
        self.fail_code = None
        self.recovery_failure = False
        self.service_active = True
        patchers = [
            mock.patch.object(sync, "_certificate_source", return_value=("nodes.example.com", self.lineage)),
            mock.patch.object(sync, "DESTINATION", self.destination),
            mock.patch.object(sync, "CONFIG", self.config),
            mock.patch.object(sync, "_root_group", return_value=0),
            mock.patch.object(sync, "_locked", side_effect=lambda: contextlib.nullcontext()),
            mock.patch.object(sync, "_prepare_destination", side_effect=lambda gid: self.destination.mkdir(exist_ok=True)),
            mock.patch.object(sync, "_check_existing_file", side_effect=lambda path: path.read_bytes()),
            mock.patch.object(sync, "_set_fd_owner"),
            mock.patch.object(sync, "_fsync_destination"),
            mock.patch.object(sync, "_run", side_effect=self.run_command),
        ]
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)

    def run_command(self, argv, error_code, *, input_data=None):
        self.commands.append(tuple(str(x) for x in argv))
        if self.fail_code == error_code:
            raise sync.SyncError(error_code)
        if self.recovery_failure and error_code == "HY2_ROLLBACK_RESTART_FAILED":
            raise sync.SyncError(error_code)
        if argv[0] == sync.SYSTEMCTL and "show" in argv:
            return b"active\n" if self.service_active else b"inactive\n"
        if argv[0] == sync.OPENSSL:
            if "-ext" in argv:
                domain = "wrong.invalid" if self.bad_san else "nodes.example.com"
                return ("X509v3 Subject Alternative Name:\n DNS:" + domain + "\n").encode()
            if "-dates" in argv:
                end = "Jan  1 00:00:00 2020 GMT" if self.expired else "Jan  1 00:00:00 2099 GMT"
                return ("notBefore=Jan  1 00:00:00 2020 GMT\nnotAfter=" + end + "\n").encode()
            if "x509" in argv:
                return b"PUBLIC-KEY-PEM"
            if "-pubin" in argv:
                self.assertEqual(input_data, b"PUBLIC-KEY-PEM")
                return b"PUBLIC-KEY-DER"
            return b"DIFFERENT-KEY" if self.bad_key else b"PUBLIC-KEY-DER"
        return b""

    def old_cache(self):
        self.destination.mkdir()
        (self.destination / "fullchain.pem").write_bytes(b"OLD-CERTIFICATE")
        (self.destination / "privkey.pem").write_bytes(b"OLD-PRIVATE-KEY")

    def assert_old_cache(self):
        self.assertEqual((self.destination / "fullchain.pem").read_bytes(), b"OLD-CERTIFICATE")
        self.assertEqual((self.destination / "privkey.pem").read_bytes(), b"OLD-PRIVATE-KEY")
        self.assertFalse(any(path.name.startswith(".hy2-") for path in self.destination.iterdir()))

    def test_initial_sync_without_config_does_not_check_or_restart_service(self):
        result = sync.synchronize()
        self.assertEqual(result, {"ok": True, "action": "synced"})
        self.assertEqual((self.destination / "privkey.pem").read_bytes(), b"TEST-PRIVATE-KEY-NOT-PEM")
        self.assertFalse(any(command[0] in {sync.SYSTEMCTL, sync.SINGBOX} for command in self.commands))

    def test_deployment_already_locked_interface_does_not_take_another_lock(self):
        self.assertTrue(callable(getattr(sync, "sync_locked", None)), "already-locked certificate transaction is not implemented")
        with mock.patch.object(sync, "_locked", side_effect=AssertionError("must not reacquire gateway lock")):
            self.assertEqual(sync.sync_locked(), {"ok": True, "action": "synced"})

    def test_existing_config_is_checked_before_only_hy2_try_restart(self):
        self.config.write_text("{}")
        result = sync.synchronize()
        self.assertEqual(result, {"ok": True, "action": "checked_and_try_restarted"})
        commands = [command for command in self.commands if command[0] != sync.OPENSSL]
        self.assertEqual(commands, [(sync.SINGBOX, "check", "-c", str(self.config)), (sync.SYSTEMCTL, "show", "--property=ActiveState", "--value", "nodegw-hysteria2.service"), (sync.SYSTEMCTL, "try-restart", "nodegw-hysteria2.service"), (sync.SYSTEMCTL, "show", "--property=ActiveState", "--value", "nodegw-hysteria2.service")])

    def test_unrelated_renewal_lineage_skips_all_file_and_command_work(self):
        self.assertEqual(sync.synchronize("/etc/letsencrypt/live/unrelated.invalid"), {"ok": True, "action": "skipped_unrelated_lineage"})
        self.assertFalse(self.destination.exists())
        self.assertEqual(self.commands, [])

    def test_mismatched_key_fails_without_mutating_old_cache(self):
        self.old_cache()
        self.bad_key = True
        with self.assertRaisesRegex(sync.SyncError, "CERT_KEY_MISMATCH"):
            sync.synchronize()
        self.assert_old_cache()
        self.assertFalse(any(command[0] == sync.SYSTEMCTL for command in self.commands))

    def test_exact_san_and_current_dates_are_required(self):
        self.old_cache()
        self.bad_san = True
        with self.assertRaisesRegex(sync.SyncError, "CERT_SAN_INVALID"):
            sync.synchronize()
        self.assert_old_cache()
        self.bad_san = False
        self.expired = True
        with self.assertRaisesRegex(sync.SyncError, "CERT_DATES_INVALID"):
            sync.synchronize()
        self.assert_old_cache()

    def test_bad_config_restores_both_old_files_without_service_action(self):
        self.old_cache()
        self.config.write_text("{}")
        self.fail_code = "CONFIG_CHECK_FAILED"
        with self.assertRaisesRegex(sync.SyncError, "CONFIG_CHECK_FAILED"):
            sync.synchronize()
        self.assert_old_cache()
        self.assertFalse(any(command[0] == sync.SYSTEMCTL for command in self.commands))

    def test_restart_failure_restores_cache_and_never_touches_main_services(self):
        self.old_cache()
        self.config.write_text("{}")
        self.fail_code = "HY2_TRY_RESTART_FAILED"
        with self.assertRaisesRegex(sync.SyncError, "HY2_TRY_RESTART_FAILED"):
            sync.synchronize()
        self.assert_old_cache()
        self.assertEqual([command for command in self.commands if command[0] == sync.SYSTEMCTL], [
            (sync.SYSTEMCTL, "show", "--property=ActiveState", "--value", "nodegw-hysteria2.service"),
            (sync.SYSTEMCTL, "try-restart", "nodegw-hysteria2.service"),
            (sync.SYSTEMCTL, "restart", "nodegw-hysteria2.service"),
            (sync.SYSTEMCTL, "show", "--property=ActiveState", "--value", "nodegw-hysteria2.service"),
        ])

    def test_failed_recovery_of_previously_active_service_reports_rollback_failed(self):
        self.old_cache()
        self.config.write_text("{}")
        self.fail_code = "HY2_TRY_RESTART_FAILED"
        self.recovery_failure = True
        with self.assertRaisesRegex(sync.SyncError, "^rollback_failed$"):
            sync.synchronize()
        self.assert_old_cache()

    def test_previously_inactive_service_is_not_started_during_failed_sync(self):
        self.old_cache()
        self.config.write_text("{}")
        self.service_active = False
        self.fail_code = "HY2_TRY_RESTART_FAILED"
        with self.assertRaisesRegex(sync.SyncError, "HY2_TRY_RESTART_FAILED"):
            sync.synchronize()
        self.assert_old_cache()
        self.assertFalse(any("restart" in command or "start" in command for command in self.commands))

    def test_partial_first_install_failure_removes_only_new_owned_copy(self):
        replace = os.replace
        failed = False
        def fail_second(source, target):
            nonlocal failed
            if Path(target) == self.destination / "privkey.pem" and not failed:
                failed = True
                raise OSError("test-only simulated atomic replacement failure")
            return replace(source, target)
        with mock.patch.object(sync.os, "replace", side_effect=fail_second):
            with self.assertRaisesRegex(sync.SyncError, "SYNC_IO_FAILED"):
                sync.synchronize()
        self.assertFalse((self.destination / "fullchain.pem").exists())
        self.assertFalse((self.destination / "privkey.pem").exists())

    def test_rollback_preserves_concurrent_change_and_reports_conflict(self):
        self.old_cache()
        self.config.write_text("{}")
        original = self.run_command
        def concurrent_change(argv, error_code, *, input_data=None):
            if error_code == "CONFIG_CHECK_FAILED":
                (self.destination / "privkey.pem").write_bytes(b"EXTERNAL-CHANGE")
                raise sync.SyncError(error_code)
            return original(argv, error_code, input_data=input_data)
        with mock.patch.object(sync, "_run", side_effect=concurrent_change):
            with self.assertRaisesRegex(sync.SyncError, "^rollback_failed$"):
                sync.synchronize()
        self.assertEqual((self.destination / "privkey.pem").read_bytes(), b"EXTERNAL-CHANGE")
        self.assertEqual((self.destination / "fullchain.pem").read_bytes(), b"OLD-CERTIFICATE")


class RootPermissionAndUnitTests(unittest.TestCase):
    def setUp(self):
        self.assertTrue(callable(getattr(sync, "synchronize", None)), "certificate synchronizer is not implemented")

    def test_non_root_is_rejected_before_any_lineage_work(self):
        with mock.patch.object(sync.os, "geteuid", return_value=1000, create=True):
            with self.assertRaisesRegex(sync.SyncError, "ROOT_REQUIRED"):
                sync._root_group()

    def test_cert_lineage_follows_settings_public_host(self):
        with tempfile.TemporaryDirectory() as directory:
            settings = Path(directory) / "settings.json"
            with mock.patch.object(sync, "SETTINGS", settings):
                settings.write_text('{"public_host":"Nodes.Example.com"}', encoding="utf-8")
                self.assertEqual(sync._certificate_source(), ("nodes.example.com", sync.LE_LIVE / "nodes.example.com"))
                settings.write_text('{"public_host":"../other.example.com"}', encoding="utf-8")
                with self.assertRaisesRegex(sync.SyncError, "CERT_SETTINGS_INVALID"):
                    sync._certificate_source()

    def test_untrusted_or_writable_cache_metadata_is_rejected(self):
        valid = types.SimpleNamespace(st_mode=stat.S_IFREG | 0o640, st_uid=0)
        sync._trusted_metadata(valid, directory=False)
        for mode, uid in [(stat.S_IFREG | 0o666, 0), (stat.S_IFREG | 0o640, 1000), (stat.S_IFLNK | 0o777, 0)]:
            with self.assertRaises(sync.SyncError):
                sync._trusted_metadata(types.SimpleNamespace(st_mode=mode, st_uid=uid), directory=False)

    def test_command_without_input_cannot_read_a_passphrase_from_parent_stdin(self):
        response = types.SimpleNamespace(returncode=0, stdout=b"safe-public-output")
        with mock.patch.object(sync.subprocess, "run", return_value=response) as runner:
            sync._run([sync.OPENSSL, "pkey"], "PRIVATE_KEY_INVALID")
        self.assertEqual(runner.call_args.kwargs.get("stdin"), sync.subprocess.DEVNULL)

    def test_service_command_wait_budget_covers_unit_stop_budget(self):
        response = types.SimpleNamespace(returncode=0, stdout=b"")
        with mock.patch.object(sync.subprocess, "run", return_value=response) as runner:
            sync._run([sync.SYSTEMCTL, "try-restart", sync.SERVICE], "HY2_TRY_RESTART_FAILED")
        self.assertGreater(runner.call_args.kwargs["timeout"], 30)

    def test_main_never_prints_raw_unexpected_exception_contents(self):
        output = io.StringIO()
        with mock.patch.object(sync, "synchronize", side_effect=OSError("TEST-PRIVATE-KEY-CONTENT")), contextlib.redirect_stdout(output):
            self.assertEqual(sync.main(), 1)
        self.assertNotIn("TEST-PRIVATE-KEY", output.getvalue())
        self.assertIn("CERT_SYNC_FAILED", output.getvalue())

    def test_service_uses_dedicated_config_user_and_only_bind_capability(self):
        unit = configparser.ConfigParser(interpolation=None, strict=False)
        unit.read(ROOT / "nodegw-hysteria2.service")
        self.assertTrue(unit.has_section("Service"), "dedicated service is not implemented")
        service = unit["Service"]
        self.assertEqual(service["ExecStart"], "/usr/bin/sing-box run -c /etc/sing-box/hysteria2.json")
        self.assertEqual(service["User"], "sing-box")
        self.assertEqual(service["Group"], "sing-box")
        self.assertEqual(service["AmbientCapabilities"], "CAP_NET_BIND_SERVICE")
        self.assertEqual(service["CapabilityBoundingSet"], "CAP_NET_BIND_SERVICE")
        self.assertEqual(service["NoNewPrivileges"], "yes")
        self.assertEqual(service["ProtectSystem"], "strict")
        self.assertEqual(service["UMask"], "0077")
        self.assertEqual(service["Restart"], "on-failure")


if __name__ == "__main__":
    unittest.main()
