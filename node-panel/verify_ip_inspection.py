#!/usr/bin/env python3
"""Print a credential-free live verification summary for candidate deployments."""

import importlib.util
import base64
import json
import os


SOURCE = os.environ.get("NODEPANEL_SOURCE", "/opt/node-panel/nodepanel.py")
SPEC = importlib.util.spec_from_file_location("nodepanel_live_verify", SOURCE)
assert SPEC and SPEC.loader
panel = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(panel)

profiles = {}
for path in filter(None, os.environ.get("VERIFY_PROFILES", "").split(",")):
    with open(path, "r", encoding="utf-8") as handle:
        profile = json.load(handle)
    profiles[profile["ip"]] = {
        "html": base64.b64decode(profile.get("html", "")).decode("utf-8", errors="replace") or None,
        "ping0_geo": profile.get("ping0_geo") or {},
    }

output = {}
ips = profiles or {ip.strip(): {"html": None, "ping0_geo": {}} for ip in os.environ.get("VERIFY_IPS", "203.0.113.10").split(",")}
for ip, profile in ips.items():
    rows = panel.inspect_ip(ip, profile["html"], profile["ping0_geo"])
    output[ip] = [
        {
            key: row.get(key)
            for key in ("channel", "status", "location", "asn", "company", "ip_type", "risk", "native", "shared")
        }
        for row in rows
    ]
print(json.dumps(output, ensure_ascii=False, indent=2))
