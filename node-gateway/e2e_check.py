#!/usr/bin/env python3
"""End-to-end test: local SS client -> managed SS inbound -> fixed proxy exit."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path


STATE_FILE = Path("/etc/node-gateway/nodes.json")


def main() -> int:
    if os.geteuid() != 0 or len(sys.argv) != 2:
        print("usage: sudo nodegw-e2e-check NODE", file=sys.stderr)
        return 2
    state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
    node = next((item for item in state["nodes"] if item["name"] == sys.argv[1]), None)
    if not node:
        print("node not found", file=sys.stderr)
        return 2
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        local_port = probe.getsockname()[1]
    config = {
        "log": {"level": "warn"},
        "inbounds": [
            {"type": "socks", "tag": "test-in", "listen": "127.0.0.1", "listen_port": local_port}
        ],
        "outbounds": [
            {
                "type": "shadowsocks",
                "tag": "test-out",
                "server": "127.0.0.1",
                "server_port": node["listen_port"],
                "method": node["ss_method"],
                "password": node["ss_password"],
            }
        ],
        "route": {"final": "test-out"},
    }
    fd, path = tempfile.mkstemp(prefix="nodegw-e2e-", suffix=".json")
    process = None
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(config, handle)
        os.chmod(path, 0o600)
        subprocess.run(["/usr/bin/sing-box", "check", "-c", path], check=True)
        process = subprocess.Popen(
            ["/usr/bin/sing-box", "run", "-c", path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        for _ in range(30):
            try:
                with socket.create_connection(("127.0.0.1", local_port), timeout=0.2):
                    break
            except OSError:
                if process.poll() is not None:
                    raise RuntimeError("temporary sing-box client exited")
                time.sleep(0.1)
        observed = subprocess.run(
            [
                "/usr/bin/curl",
                "-fsS",
                "--connect-timeout",
                "10",
                "--max-time",
                "30",
                "--proxy",
                f"socks5h://127.0.0.1:{local_port}",
                "https://api.ipify.org",
            ],
            check=True,
            text=True,
            stdout=subprocess.PIPE,
        ).stdout.strip()
        expected = node.get("expected_exit_ip") or node["upstream_host"]
        if observed != expected:
            print(f"FAIL {node['name']}: exit {observed}, expected {expected}", file=sys.stderr)
            return 1
        print(f"OK {node['name']}: SS path exits through {observed}")
        return 0
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
