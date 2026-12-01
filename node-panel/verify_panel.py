#!/usr/bin/env python3
"""Verify authenticated dashboard and QR delivery from the public panel."""

from __future__ import annotations

import argparse
import http.cookiejar
import re
import urllib.parse
import urllib.request
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--origin", required=True, help="trusted HTTPS panel origin")
    parser.add_argument("--node", required=True, help="node ID expected in the dashboard")
    args = parser.parse_args()
    base = args.origin.rstrip("/")
    origin = urllib.parse.urlsplit(base)
    if origin.scheme != "https" or not origin.hostname or origin.username is not None or origin.path or origin.query or origin.fragment:
        parser.error("--origin must be an HTTPS origin without credentials or a path")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", args.node):
        parser.error("--node must be a valid node ID")
    handoff = next(
        path for path in (Path("/root/.node-panel-reset"), Path("/root/.node-panel-admin")) if path.exists()
    )
    username, password = handoff.read_text(encoding="utf-8").splitlines()[:2]
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    data = urllib.parse.urlencode({"username": username, "password": password}).encode()
    request = urllib.request.Request(base + "/login", data=data, headers={"Origin": base})
    with opener.open(request, timeout=20) as response:
        dashboard = response.read().decode("utf-8")
    if response.url != base + "/" or args.node not in dashboard:
        raise RuntimeError("authenticated dashboard did not contain the managed node")
    with opener.open(base + "/qr/" + args.node + ".png", timeout=20) as response:
        qr = response.read()
    if not qr.startswith(b"\x89PNG\r\n\x1a\n"):
        raise RuntimeError("QR response was not a PNG")
    print("panel login, dashboard, and QR verified")


if __name__ == "__main__":
    main()
