#!/usr/bin/env python3
"""Regression tests for public Origin and Fetch Metadata validation."""

from __future__ import annotations

import os
import sys
import tempfile
import unittest
from email.message import Message
from pathlib import Path

TEST_DATA = tempfile.TemporaryDirectory()
os.environ.setdefault("NODEPANEL_DATA_DIR", TEST_DATA.name)
SERVER_DIR = Path("/opt/node-panel")
sys.path.insert(0, str(SERVER_DIR if SERVER_DIR.exists() else Path(__file__).resolve().parent))
from nodepanel import Handler  # noqa: E402


def request_headers(**values: str) -> Handler:
    handler = object.__new__(Handler)
    handler.headers = Message()
    handler.headers["X-Panel-Public"] = "1"
    for name, value in values.items():
        handler.headers[name.replace("_", "-")] = value
    return handler


class ValidOriginTests(unittest.TestCase):
    def test_accepts_exact_public_origin(self) -> None:
        handler = request_headers(Origin="https://nodes.huang-ai.com")
        self.assertTrue(handler.valid_origin())

    def test_rejects_cross_site_origin(self) -> None:
        handler = request_headers(Origin="https://example.com")
        self.assertFalse(handler.valid_origin())

    def test_accepts_same_origin_fetch_metadata_fallback(self) -> None:
        handler = request_headers(
            Host="nodes.huang-ai.com",
            Sec_Fetch_Site="same-origin",
        )
        self.assertTrue(handler.valid_origin())

    def test_rejects_cross_site_fetch_metadata(self) -> None:
        handler = request_headers(
            Host="nodes.huang-ai.com",
            Sec_Fetch_Site="cross-site",
        )
        self.assertFalse(handler.valid_origin())

    def test_rejects_missing_origin_and_fetch_metadata(self) -> None:
        handler = request_headers(Host="nodes.huang-ai.com")
        self.assertFalse(handler.valid_origin())


if __name__ == "__main__":
    unittest.main(verbosity=2)
