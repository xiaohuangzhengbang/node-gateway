#!/usr/bin/env python3
"""Verify authenticated dashboard and QR delivery from the public panel."""

from __future__ import annotations

import http.cookiejar
import urllib.parse
import urllib.request
from pathlib import Path


BASE = "https://nodes.huang-ai.com"


def main() -> None:
    handoff = next(
        path for path in (Path("/root/.node-panel-reset"), Path("/root/.node-panel-admin")) if path.exists()
    )
    username, password = handoff.read_text(encoding="utf-8").splitlines()[:2]
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    data = urllib.parse.urlencode({"username": username, "password": password}).encode()
    request = urllib.request.Request(BASE + "/login", data=data, headers={"Origin": BASE})
    with opener.open(request, timeout=20) as response:
        dashboard = response.read().decode("utf-8")
    if response.url != BASE + "/" or "us-ny-01" not in dashboard:
        raise RuntimeError("authenticated dashboard did not contain the managed node")
    with opener.open(BASE + "/qr/us-ny-01.png", timeout=20) as response:
        qr = response.read()
    if not qr.startswith(b"\x89PNG\r\n\x1a\n"):
        raise RuntimeError("QR response was not a PNG")
    print("panel login, dashboard, and QR verified")


if __name__ == "__main__":
    main()
