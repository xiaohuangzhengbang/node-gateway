import importlib.util
import pathlib
import subprocess
import threading
import time
import unittest

ROOT = pathlib.Path(__file__).parent


class CommonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('hy2_common_under_test', ROOT / 'nodepanel_hy2.py')
        cls.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.mod)

    def test_hk_only_section_keeps_secrets_escaped_and_scopes_image(self):
        result = self.mod.hy2_section('A-01', 'hysteria2://test-only@example.test:443?sni=example.test',
                                      '/clash-hy2/A-01/test.yaml?server_id=hk', 'hk')
        self.assertIn('/hy2-qr/A-01.png?server_id=hk', result)
        self.assertIn('hysteria2://test-only@example.test', result)
        self.assertIn('Hysteria2', result)
        self.assertEqual(self.mod.hy2_section('A-01', 'hysteria2://x@test:443', '/', 'us'), '')
        self.assertEqual(self.mod.hy2_section('A-01', '', '/', 'hk'), '')

    def test_speed_content_declares_scope_and_escapes_name(self):
        body = self.mod.speed_content('A-01', 'hk', 'test-only-csrf')
        self.assertIn('/speed/start', body)
        self.assertIn('test-only-csrf', body)
        self.assertIn('server_id', body)
        self.assertIn('textContent', body)
        self.assertIn('不代表', body)
        with self.assertRaises(ValueError):
            self.mod.speed_content('<script>', 'hk', 'x')

    def test_generated_polling_script_is_valid_javascript(self):
        body = self.mod.speed_content('A-01', 'hk', 'test-csrf')
        script = body.split('<script>', 1)[1].split('</script>', 1)[0]
        result = subprocess.run(['node', '-e', "new Function(require('fs').readFileSync(0,'utf8'))"],
                                input=script.encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))

    def test_jobs_do_not_leak_across_sessions_and_serialize_server(self):
        gate = threading.Event()
        entered = threading.Event()
        jobs = self.mod.SpeedJobs()
        def work():
            entered.set()
            gate.wait(1)
            return {'status': 'completed', 'actual_bytes': 100, 'verified': True, 'credential': 'must-not-escape'}
        item = jobs.start('owner-a', 'hk', 'A-01', work)
        self.assertTrue(entered.wait(1))
        with self.assertRaises(ValueError):
            jobs.get('owner-b', item['id'])
        with self.assertRaises(ValueError):
            jobs.start('owner-b', 'hk', 'A-02', work)
        gate.set()
        limit = time.monotonic() + 2
        while jobs.get('owner-a', item['id'])['state'] == 'running' and time.monotonic() < limit:
            time.sleep(.01)
        final = jobs.get('owner-a', item['id'])
        self.assertEqual(final['state'], 'completed')
        self.assertEqual(final['result']['actual_bytes'], 100)
        self.assertNotIn('credential', final['result'])
        self.assertNotIn('owner', final)

    def test_jobs_failure_is_safe_and_does_not_lock_future_tests(self):
        jobs = self.mod.SpeedJobs()
        def fail():
            raise RuntimeError('secret-password-must-not-escape')
        item = jobs.start('owner', 'hk', 'A-01', fail)
        limit = time.monotonic() + 2
        while jobs.get('owner', item['id'])['state'] == 'running' and time.monotonic() < limit:
            time.sleep(.01)
        final = jobs.get('owner', item['id'])
        self.assertEqual(final['state'], 'failed')
        self.assertNotIn('secret-password', str(final))
        self.assertEqual(final['result']['errors'], ['SPEED_TEST_FAILED'])
        jobs.start('owner', 'hk', 'A-02', lambda: {'status': 'completed', 'verified': True})


if __name__ == '__main__':
    unittest.main()
