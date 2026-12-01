#!/usr/bin/env python3
"""Initialize the private panel account once from the VPS loopback interface."""

from __future__ import annotations

import os
import re
import secrets
import urllib.parse
import urllib.request
from pathlib import Path


BASE = "http://127.0.0.1:17890"
PUBLIC_ORIGIN = os.environ.get("NODEPANEL_PUBLIC_ORIGIN", "https://nodes.example.com")
PASSWORD_FILE = Path("/root/.node-panel-admin")


def main() -> None:
    page = urllib.request.urlopen(BASE + "/setup", timeout=10).read().decode("utf-8")
    match = re.search(r'name="setup_token" value="([^"]+)"', page)
    if not match:
        raise RuntimeError("panel setup token was not found")
    password = secrets.token_urlsafe(20)
    encoded = urllib.parse.urlencode(
        {"setup_token": match.group(1), "password": password, "confirm": password}
    ).encode()
    request = urllib.request.Request(
        BASE + "/setup",
        data=encoded,
        headers={"Origin": BASE, "Content-Type": "application/x-www-form-urlencoded"},
    )
    with urllib.request.urlopen(request, timeout=15) as response:
        if response.status != 200 or response.url != PUBLIC_ORIGIN + "/login":
            raise RuntimeError(f"unexpected setup response: {response.status} {response.url}")
    PASSWORD_FILE.write_text("admin\n" + password + "\n", encoding="utf-8")
    os.chmod(PASSWORD_FILE, 0o600)
    print("panel account initialized")


if __name__ == "__main__":
    main()
