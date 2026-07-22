#!/usr/bin/env python3
"""Root-only, allow-listed bridge between the web panel and nodegw."""

from __future__ import annotations

import base64
import ipaddress
import json
import os
import re
import subprocess
import sys
from pathlib import Path


NODEGW = "/usr/local/sbin/nodegw"
STATE_FILE = Path("/etc/node-gateway/nodes.json")
QR_DIR = Path("/var/lib/node-gateway/qrcodes")
NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")
REMARK_MAX_CHARS = 80
REMARK_MAX_BYTES = 240
MAX_INPUT = 16 * 1024


class HelperError(RuntimeError):
    pass


def fail(message: str) -> int:
    print(json.dumps({"ok": False, "error": message}, ensure_ascii=False), file=sys.stderr)
    return 1


def read_payload() -> dict:
    raw = sys.stdin.buffer.read(MAX_INPUT + 1)
    if len(raw) > MAX_INPUT:
        raise HelperError("request is too large")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HelperError("invalid JSON request") from exc
    if not isinstance(payload, dict):
        raise HelperError("request must be a JSON object")
    return payload


def name_from(payload: dict) -> str:
    name = payload.get("name", "")
    if not isinstance(name, str) or not NAME_RE.fullmatch(name):
        raise HelperError("invalid node name")
    return name


def remark_from(payload: dict) -> str:
    remark = payload.get("remark", "")
    if not isinstance(remark, str):
        raise HelperError("invalid node remark")
    remark = remark.strip()
    if len(remark) > REMARK_MAX_CHARS or len(remark.encode("utf-8")) > REMARK_MAX_BYTES:
        raise HelperError("node remark is too long")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in remark):
        raise HelperError("node remark contains control characters")
    return remark


def state() -> dict:
    try:
        with STATE_FILE.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        raise HelperError("could not read node state") from exc
    if data.get("version") != 1 or not isinstance(data.get("nodes"), list):
        raise HelperError("node state is invalid")
    return data


def find_node(name: str) -> dict:
    for node in state()["nodes"]:
        if node.get("name") == name:
            return node
    raise HelperError("node not found")


def safe_nodes() -> list[dict]:
    result = []
    for node in state()["nodes"]:
        result.append(
            {
                "name": node["name"],
                "remark": node.get("remark", ""),
                "listen_port": int(node["listen_port"]),
                "upstream_type": node.get("upstream_type", "socks"),
                "upstream_host": node["upstream_host"],
                "upstream_port": int(node["upstream_port"]),
                "expected_exit_ip": node.get("expected_exit_ip", ""),
                "udp": bool(node.get("udp", False)),
            }
        )
    return sorted(result, key=lambda item: item["listen_port"])


def run_nodegw(argv: list[str], password: str | None = None, timeout: int = 45) -> str:
    command = [NODEGW, *argv]
    result = subprocess.run(
        command,
        input=(password + "\n") if password is not None else None,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
        cwd="/",
        env={"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"},
        close_fds=True,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "node operation failed").strip()
        if len(detail) > 1000:
            detail = detail[:1000]
        raise HelperError(detail)
    return result.stdout.strip()


def validated_upstream(payload: dict, action: str) -> tuple[list[str], str]:
    allowed = {
        "name",
        "upstream_type",
        "upstream_host",
        "upstream_port",
        "upstream_username",
        "upstream_password",
        "expected_exit_ip",
        "udp",
        "listen_port",
        "remark",
    }
    unknown = set(payload) - allowed
    if unknown:
        raise HelperError("request contains unsupported fields")
    name = name_from(payload)
    remark = remark_from(payload)
    upstream_type = payload.get("upstream_type", "socks")
    host = payload.get("upstream_host", "")
    username = payload.get("upstream_username", "")
    password = payload.get("upstream_password", "")
    expected = payload.get("expected_exit_ip", "")
    udp = payload.get("udp", False)
    if not isinstance(upstream_type, str) or upstream_type not in {"socks", "http"}:
        raise HelperError("invalid upstream type")
    if not isinstance(host, str) or not host or len(host) > 253 or any(ch.isspace() for ch in host):
        raise HelperError("invalid upstream host")
    if not isinstance(username, str) or len(username.encode("utf-8")) > 255:
        raise HelperError("invalid upstream username")
    if not isinstance(password, str) or not password or len(password.encode("utf-8")) > 255:
        raise HelperError("invalid upstream password")
    if not isinstance(udp, bool):
        raise HelperError("invalid UDP option")
    if upstream_type == "http" and udp:
        raise HelperError("HTTP upstreams do not support UDP")
    try:
        port = int(payload.get("upstream_port"))
    except (TypeError, ValueError) as exc:
        raise HelperError("invalid upstream port") from exc
    if not 1 <= port <= 65535:
        raise HelperError("invalid upstream port")
    if expected:
        if not isinstance(expected, str):
            raise HelperError("invalid expected exit IP")
        try:
            ipaddress.ip_address(expected)
        except ValueError as exc:
            raise HelperError("expected exit IP must be an IPv4 or IPv6 address") from exc
    argv = [
        action,
        name,
        "--upstream-type",
        upstream_type,
        "--upstream-host",
        host,
        "--upstream-port",
        str(port),
        "--upstream-username",
        username,
        "--upstream-password-stdin",
    ]
    if expected:
        argv.extend(["--expected-exit-ip", expected])
    if udp:
        argv.append("--udp")
    if action == "add" and payload.get("listen_port") not in (None, ""):
        try:
            listen_port = int(payload["listen_port"])
        except (TypeError, ValueError) as exc:
            raise HelperError("invalid Shadowsocks port") from exc
        if not 20000 <= listen_port <= 39999:
            raise HelperError("Shadowsocks port must be in 20000-39999")
        argv.extend(["--listen-port", str(listen_port)])
    if action == "add":
        argv.extend(["--remark", remark])
    return argv, password


def command_list() -> int:
    print(json.dumps({"ok": True, "nodes": safe_nodes()}, ensure_ascii=False))
    return 0


def command_status() -> int:
    active = subprocess.run(
        ["systemctl", "is-active", "sing-box.service"],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=False,
        timeout=5,
    ).stdout.strip()
    version = subprocess.run(
        ["/usr/bin/sing-box", "version"],
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=False,
        timeout=5,
    ).stdout.splitlines()
    print(
        json.dumps(
            {
                "ok": True,
                "active": active == "active",
                "version": version[0].replace("sing-box version ", "") if version else "unknown",
                "node_count": len(safe_nodes()),
            },
            ensure_ascii=False,
        )
    )
    return 0


def command_mutate(action: str) -> int:
    payload = read_payload()
    argv, password = validated_upstream(payload, action)
    output = run_nodegw(argv, password=password)
    print(json.dumps({"ok": True, "message": output}, ensure_ascii=False))
    return 0


def command_remark() -> int:
    payload = read_payload()
    if set(payload) != {"name", "remark"}:
        raise HelperError("request contains unsupported fields")
    name = name_from(payload)
    remark = remark_from(payload)
    find_node(name)
    output = run_nodegw(["remark", name, "--text", remark], timeout=15)
    print(json.dumps({"ok": True, "message": output}, ensure_ascii=False))
    return 0


def command_named(action: str) -> int:
    payload = read_payload()
    if set(payload) != {"name"}:
        raise HelperError("request contains unsupported fields")
    name = name_from(payload)
    find_node(name)
    output = run_nodegw([action, name], timeout=30)
    print(json.dumps({"ok": True, "message": output}, ensure_ascii=False))
    return 0


def command_profile() -> int:
    payload = read_payload()
    if set(payload) != {"name"}:
        raise HelperError("request contains unsupported fields")
    name = name_from(payload)
    find_node(name)
    output = run_nodegw(["profile", name], timeout=45)
    try:
        profile = json.loads(output)
        observed = str(ipaddress.ip_address(profile["ip"]))
        geo = profile.get("ping0_geo") or {}
        if not isinstance(geo, dict):
            raise ValueError("invalid Ping0 response")
        if geo:
            if set(geo) != {"ip", "location", "asn", "company"}:
                raise ValueError("invalid Ping0 fields")
            geo = {
                "ip": str(ipaddress.ip_address(geo["ip"])),
                "location": str(geo["location"])[:300],
                "asn": str(geo["asn"])[:20],
                "company": str(geo["company"])[:300],
            }
            if not re.fullmatch(r"AS\d+", geo["asn"], flags=re.I):
                raise ValueError("invalid Ping0 ASN")
        encoded = profile.get("html", "")
        if not isinstance(encoded, str) or len(encoded) > 720 * 1024:
            raise ValueError("invalid profile response size")
        if encoded:
            base64.b64decode(encoded, validate=True)
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        raise HelperError("node profile returned invalid data") from exc
    print(json.dumps({"ok": True, "ip": observed, "html": encoded, "ping0_geo": geo}, ensure_ascii=False))
    return 0


def command_qr() -> int:
    payload = read_payload()
    if set(payload) != {"name"}:
        raise HelperError("request contains unsupported fields")
    name = name_from(payload)
    find_node(name)
    path = QR_DIR / f"{name}.png"
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise HelperError("QR code is unavailable") from exc
    if not data.startswith(b"\x89PNG\r\n\x1a\n") or len(data) > 2 * 1024 * 1024:
        raise HelperError("QR code file is invalid")
    sys.stdout.buffer.write(data)
    return 0


def main() -> int:
    if os.geteuid() != 0:
        return fail("helper must run as root")
    if len(sys.argv) != 2:
        return fail("exactly one action is required")
    action = sys.argv[1]
    try:
        if action == "list":
            return command_list()
        if action == "status":
            return command_status()
        if action in {"add", "update"}:
            return command_mutate(action)
        if action == "remark":
            return command_remark()
        if action in {"remove", "health"}:
            return command_named(action)
        if action == "profile":
            return command_profile()
        if action == "qr":
            return command_qr()
        raise HelperError("unsupported action")
    except (HelperError, OSError, subprocess.SubprocessError, ValueError) as exc:
        return fail(str(exc))


if __name__ == "__main__":
    raise SystemExit(main())
