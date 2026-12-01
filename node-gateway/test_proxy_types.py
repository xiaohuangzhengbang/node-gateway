#!/usr/bin/env python3
"""Regression tests for SOCKS5 and HTTP upstream handling."""

from __future__ import annotations

import importlib.util
import importlib.machinery
import os
import unittest
from pathlib import Path
from unittest.mock import patch


def load_module(name: str, default_path: str, local_path: Path):
    path = Path(os.environ.get(name.upper() + "_SOURCE", default_path))
    if not path.exists():
        path = local_path
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"could not load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


HERE = Path(__file__).resolve().parent
nodegw = load_module("nodegw", str(HERE / "nodegw.py"), HERE / "nodegw.py")
helper = load_module(
    "nodepanel_helper",
    str(HERE.parent / "node-panel" / "nodepanel_helper.py"),
    HERE.parent / "node-panel" / "nodepanel_helper.py",
)


def sample_node(**changes):
    node = {
        "name": "test-01",
        "listen_port": 20001,
        "ss_method": "aes-256-gcm",
        "ss_password": "test-ss-password",
        "upstream_host": "192.0.2.10",
        "upstream_port": 8080,
        "upstream_username": "user",
        "upstream_password": "pass",
        "expected_exit_ip": "192.0.2.10",
        "udp": False,
    }
    node.update(changes)
    return node


class RenderConfigTests(unittest.TestCase):
    def setUp(self) -> None:
        config = patch.object(nodegw, "settings", return_value={"public_host": "nodes.example.test"})
        config.start()
        self.addCleanup(config.stop)

    def test_legacy_node_defaults_to_socks5(self) -> None:
        config = nodegw.render_config({"version": 1, "nodes": [sample_node()]})
        outbound = config["outbounds"][0]
        self.assertEqual(outbound["type"], "socks")
        self.assertEqual(outbound["version"], "5")

    def test_http_node_renders_http_connect_outbound(self) -> None:
        config = nodegw.render_config(
            {"version": 1, "nodes": [sample_node(upstream_type="http")]}
        )
        outbound = config["outbounds"][0]
        self.assertEqual(outbound["type"], "http")
        self.assertNotIn("version", outbound)
        self.assertNotIn("network", outbound)


class HelperValidationTests(unittest.TestCase):
    def payload(self, **changes):
        payload = {
            "name": "test-01",
            "upstream_type": "http",
            "upstream_host": "192.0.2.10",
            "upstream_port": "8080",
            "upstream_username": "user",
            "upstream_password": "pass",
            "expected_exit_ip": "192.0.2.10",
            "udp": False,
        }
        payload.update(changes)
        return payload

    def test_http_type_is_forwarded_to_nodegw(self) -> None:
        argv, password = helper.validated_upstream(self.payload(), "update")
        self.assertEqual(password, "pass")
        self.assertIn("--upstream-type", argv)
        self.assertEqual(argv[argv.index("--upstream-type") + 1], "http")

    def test_http_rejects_udp(self) -> None:
        with self.assertRaisesRegex(helper.HelperError, "HTTP upstreams do not support UDP"):
            helper.validated_upstream(self.payload(udp=True), "update")

    def test_unknown_upstream_type_is_rejected(self) -> None:
        with self.assertRaisesRegex(helper.HelperError, "invalid upstream type"):
            helper.validated_upstream(self.payload(upstream_type="unknown"), "update")


if __name__ == "__main__":
    unittest.main(verbosity=2)
