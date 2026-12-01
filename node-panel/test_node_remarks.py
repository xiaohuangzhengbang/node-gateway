#!/usr/bin/env python3
"""Regression tests for Chinese node remarks."""

from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path


SOURCE = Path(__file__).with_name("nodepanel_helper.py")
SPEC = importlib.util.spec_from_file_location("nodepanel_helper_under_test", SOURCE)
assert SPEC and SPEC.loader
helper = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(helper)


class RemarkValidationTests(unittest.TestCase):
    def test_accepts_and_trims_chinese_remark(self):
        self.assertEqual(helper.remark_from({"remark": "  日本东京 · 店铺 A  "}), "日本东京 · 店铺 A")

    def test_rejects_oversized_or_control_character_remark(self):
        with self.assertRaises(helper.HelperError):
            helper.remark_from({"remark": "中" * 81})
        with self.assertRaises(helper.HelperError):
            helper.remark_from({"remark": "客户 A\n第二行"})

    def test_add_command_passes_remark_to_nodegw(self):
        argv, password = helper.validated_upstream(
            {
                "name": "jp-01",
                "remark": "日本东京 · 店铺 A",
                "upstream_type": "socks",
                "upstream_host": "203.0.113.10",
                "upstream_port": "1080",
                "upstream_username": "user",
                "upstream_password": "password",
                "expected_exit_ip": "203.0.113.10",
                "udp": False,
            },
            "add",
        )
        self.assertEqual(password, "password")
        self.assertEqual(argv[argv.index("--expected-exit-ip") + 1], "203.0.113.10")
        self.assertEqual(argv[argv.index("--remark") + 1], "日本东京 · 店铺 A")


if __name__ == "__main__":
    unittest.main(verbosity=2)
