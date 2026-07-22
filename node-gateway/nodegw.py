#!/usr/bin/env python3
"""Small root-only manager for one Shadowsocks inbound per fixed proxy egress."""

from __future__ import annotations

import argparse
import base64
import copy
import fcntl
import getpass
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import urllib.parse
from contextlib import contextmanager
from pathlib import Path


STATE_DIR = Path("/etc/node-gateway")
STATE_FILE = STATE_DIR / "nodes.json"
SETTINGS_FILE = STATE_DIR / "settings.json"
CONFIG_FILE = Path("/etc/sing-box/config.json")
QR_DIR = Path("/var/lib/node-gateway/qrcodes")
LOCK_FILE = Path("/run/lock/nodegw.lock")
SING_BOX = "/usr/bin/sing-box"
SERVICE = "sing-box.service"
PORT_MIN = 20000
PORT_MAX = 39999
NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")
REMARK_MAX_CHARS = 80
REMARK_MAX_BYTES = 240


class NodegwError(RuntimeError):
    pass


def require_root() -> None:
    if os.geteuid() != 0:
        raise NodegwError("must run as root (use sudo)")


def run(
    argv: list[str],
    *,
    check: bool = True,
    capture: bool = True,
    input_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        argv,
        check=check,
        text=True,
        input=input_text,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
    )


@contextmanager
def locked():
    LOCK_FILE.parent.mkdir(parents=True, exist_ok=True)
    with LOCK_FILE.open("a+", encoding="utf-8") as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield


def load_json(path: Path, default):
    if not path.exists():
        return copy.deepcopy(default)
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def load_state() -> dict:
    state = load_json(STATE_FILE, {"version": 1, "nodes": []})
    if state.get("version") != 1 or not isinstance(state.get("nodes"), list):
        raise NodegwError(f"unsupported or corrupt state file: {STATE_FILE}")
    return state


def settings() -> dict:
    data = load_json(SETTINGS_FILE, {})
    if not data.get("public_host"):
        raise NodegwError(f"public_host is missing from {SETTINGS_FILE}")
    return data


def atomic_json(path: Path, data: dict, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temp_name, mode)
        os.replace(temp_name, path)
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)


def atomic_config(data: dict) -> None:
    atomic_json(CONFIG_FILE, data, mode=0o640)
    shutil.chown(CONFIG_FILE, user="root", group="sing-box")
    os.chmod(CONFIG_FILE, 0o640)


def render_config(state: dict) -> dict:
    inbounds = []
    outbounds = []
    rules = []
    for node in state["nodes"]:
        tag = node["name"]
        inbound = {
            "type": "shadowsocks",
            "tag": f"in-{tag}",
            "listen": "0.0.0.0",
            "listen_port": node["listen_port"],
            "method": node["ss_method"],
            "password": node["ss_password"],
            "network": "tcp" if not node.get("udp") else None,
        }
        upstream_type = node.get("upstream_type", "socks")
        outbound = {
            "type": upstream_type,
            "tag": f"out-{tag}",
            "server": node["upstream_host"],
            "server_port": node["upstream_port"],
            "username": node.get("upstream_username", ""),
            "password": node.get("upstream_password", ""),
            "tcp_keep_alive": "3m",
            "tcp_keep_alive_interval": "30s",
        }
        if upstream_type == "socks":
            outbound["version"] = "5"
            outbound["network"] = "tcp" if not node.get("udp") else None
        inbound = {k: v for k, v in inbound.items() if v is not None}
        outbound = {k: v for k, v in outbound.items() if v not in (None, "")}
        inbounds.append(inbound)
        outbounds.append(outbound)
        rules.append(
            {
                "inbound": [f"in-{tag}"],
                "action": "route",
                "outbound": f"out-{tag}",
            }
        )
    outbounds.append({"type": "block", "tag": "fail-closed"})
    rules.append({"action": "reject", "method": "default"})
    return {
        "log": {"level": "warn", "timestamp": True},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "route": {"rules": rules, "final": "fail-closed"},
    }


def validate_config(config: dict) -> None:
    CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=".nodegw-check.", suffix=".json", dir=str(CONFIG_FILE.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(config, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
        os.chmod(temp_name, 0o600)
        result = run([SING_BOX, "check", "-c", temp_name], check=False)
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "unknown validation error").strip()
            raise NodegwError(f"sing-box rejected the generated config: {detail}")
    finally:
        if os.path.exists(temp_name):
            os.unlink(temp_name)


def service_restart() -> None:
    result = run(["systemctl", "restart", SERVICE], check=False)
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "restart failed").strip()
        raise NodegwError(f"could not restart {SERVICE}: {detail}")
    result = run(["systemctl", "is-active", "--quiet", SERVICE], check=False)
    if result.returncode != 0:
        raise NodegwError(f"{SERVICE} is not active after restart")


def commit_state(old_state: dict, new_state: dict) -> None:
    new_config = render_config(new_state)
    validate_config(new_config)
    old_config = render_config(old_state)
    try:
        atomic_json(STATE_FILE, new_state)
        atomic_config(new_config)
        service_restart()
    except Exception:
        atomic_json(STATE_FILE, old_state)
        atomic_config(old_config)
        try:
            service_restart()
        except Exception as rollback_error:
            raise NodegwError(f"deployment failed and rollback restart also failed: {rollback_error}")
        raise


def port_is_free(port: int, udp: bool = False) -> bool:
    families = [(socket.SOCK_STREAM, "tcp")]
    if udp:
        families.append((socket.SOCK_DGRAM, "udp"))
    for sock_type, _ in families:
        sock = socket.socket(socket.AF_INET, sock_type)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("0.0.0.0", port))
        except OSError:
            return False
        finally:
            sock.close()
    return True


def select_port(state: dict, requested: int | None, udp: bool) -> int:
    used = {int(node["listen_port"]) for node in state["nodes"]}
    if requested is not None:
        if not PORT_MIN <= requested <= PORT_MAX:
            raise NodegwError(f"port must be in {PORT_MIN}-{PORT_MAX}")
        if requested in used or not port_is_free(requested, udp):
            raise NodegwError(f"port {requested} is already in use")
        return requested
    for port in range(PORT_MIN, PORT_MAX + 1):
        if port not in used and port_is_free(port, udp):
            return port
    raise NodegwError("no free managed port is available")


def firewall_allow(node: dict) -> None:
    port = str(node["listen_port"])
    comment = f"nodegw:{node['name']}"
    protocols = ["tcp"] + (["udp"] if node.get("udp") else [])
    for proto in protocols:
        result = run(
            ["ufw", "allow", "proto", proto, "from", "any", "to", "any", "port", port, "comment", comment],
            check=False,
        )
        if result.returncode != 0:
            raise NodegwError((result.stderr or result.stdout or "ufw allow failed").strip())


def firewall_delete(node: dict) -> None:
    port = str(node["listen_port"])
    protocols = ["tcp"] + (["udp"] if node.get("udp") else [])
    for proto in protocols:
        run(
            ["ufw", "--force", "delete", "allow", "proto", proto, "from", "any", "to", "any", "port", port],
            check=False,
        )


def uri_for(node: dict) -> str:
    public_host = settings()["public_host"]
    try:
        if ipaddress.ip_address(public_host).version == 6:
            public_host = f"[{public_host}]"
    except ValueError:
        pass
    userinfo = f"{node['ss_method']}:{node['ss_password']}".encode()
    encoded = base64.urlsafe_b64encode(userinfo).decode().rstrip("=")
    fragment = urllib.parse.quote(node["name"], safe="")
    return f"ss://{encoded}@{public_host}:{node['listen_port']}#{fragment}"


def write_qr(node: dict) -> Path:
    QR_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(QR_DIR, 0o700)
    output = QR_DIR / f"{node['name']}.png"
    result = run(
        ["qrencode", "-o", str(output), "-s", "8", "-m", "2"],
        check=False,
        input_text=uri_for(node),
    )
    if result.returncode != 0:
        raise NodegwError((result.stderr or result.stdout or "qrencode failed").strip())
    os.chmod(output, 0o600)
    return output


def get_node(state: dict, name: str) -> dict:
    for node in state["nodes"]:
        if node["name"] == name:
            return node
    raise NodegwError(f"node not found: {name}")


def read_secret(args) -> str:
    if args.upstream_password_stdin:
        value = sys.stdin.readline().rstrip("\r\n")
    else:
        value = getpass.getpass("Upstream proxy password: ")
    if not value:
        raise NodegwError("upstream password cannot be empty")
    if len(value.encode()) > 255:
        raise NodegwError("upstream password cannot exceed 255 bytes")
    return value


def validate_common(args) -> None:
    if not NAME_RE.fullmatch(args.name):
        raise NodegwError("name must use 1-64 letters, digits, dot, underscore, or hyphen")
    if not 1 <= args.upstream_port <= 65535:
        raise NodegwError("upstream port must be in 1-65535")
    if not args.upstream_host or any(ch.isspace() for ch in args.upstream_host):
        raise NodegwError("invalid upstream host")
    if len(args.upstream_username.encode()) > 255:
        raise NodegwError("upstream username cannot exceed 255 bytes")
    if args.upstream_type not in {"socks", "http"}:
        raise NodegwError("upstream type must be socks or http")
    if args.upstream_type == "http" and args.udp:
        raise NodegwError("HTTP upstreams do not support UDP; disable --udp")


def validated_remark(value: str) -> str:
    if not isinstance(value, str):
        raise NodegwError("remark must be text")
    value = value.strip()
    if len(value) > REMARK_MAX_CHARS or len(value.encode("utf-8")) > REMARK_MAX_BYTES:
        raise NodegwError("remark cannot exceed 80 characters or 240 UTF-8 bytes")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise NodegwError("remark cannot contain control characters")
    return value


def cmd_add(args) -> None:
    validate_common(args)
    remark = validated_remark(args.remark)
    password = read_secret(args)
    with locked():
        old_state = load_state()
        if any(node["name"] == args.name for node in old_state["nodes"]):
            raise NodegwError(f"node already exists: {args.name}")
        new_state = copy.deepcopy(old_state)
        node = {
            "name": args.name,
            "remark": remark,
            "listen_port": select_port(old_state, args.listen_port, args.udp),
            "ss_method": "aes-256-gcm",
            "ss_password": secrets.token_urlsafe(24),
            "upstream_type": args.upstream_type,
            "upstream_host": args.upstream_host,
            "upstream_port": args.upstream_port,
            "upstream_username": args.upstream_username,
            "upstream_password": password,
            "expected_exit_ip": args.expected_exit_ip or "",
            "udp": bool(args.udp),
        }
        new_state["nodes"].append(node)
        new_state["nodes"].sort(key=lambda item: item["listen_port"])
        commit_state(old_state, new_state)
        try:
            firewall_allow(node)
            qr_path = write_qr(node)
        except Exception:
            firewall_delete(node)
            commit_state(new_state, old_state)
            raise
    print(f"Added {node['name']} on Shadowsocks port {node['listen_port']} (UDP={'on' if node['udp'] else 'off'})")
    print(f"QR: {qr_path}")
    print("Run: nodegw show " + node["name"])


def cmd_remark(args) -> None:
    if not NAME_RE.fullmatch(args.name):
        raise NodegwError("name must use 1-64 letters, digits, dot, underscore, or hyphen")
    remark = validated_remark(args.text)
    with locked():
        state = load_state()
        node = get_node(state, args.name)
        node["remark"] = remark
        atomic_json(STATE_FILE, state)
    print(f"Updated remark for {args.name}")


def cmd_update(args) -> None:
    validate_common(args)
    password = read_secret(args)
    with locked():
        old_state = load_state()
        new_state = copy.deepcopy(old_state)
        node = get_node(new_state, args.name)
        old_node = copy.deepcopy(node)
        node.update(
            {
                "upstream_type": args.upstream_type,
                "upstream_host": args.upstream_host,
                "upstream_port": args.upstream_port,
                "upstream_username": args.upstream_username,
                "upstream_password": password,
                "expected_exit_ip": args.expected_exit_ip or "",
                "udp": bool(args.udp),
            }
        )
        if node["udp"] and not old_node.get("udp"):
            # The running sing-box owns TCP; test only the newly requested UDP socket.
            udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                udp_sock.bind(("0.0.0.0", node["listen_port"]))
            except OSError as exc:
                raise NodegwError(f"UDP port {node['listen_port']} is already in use") from exc
            finally:
                udp_sock.close()
        commit_state(old_state, new_state)
        firewall_delete(old_node)
        try:
            firewall_allow(node)
            write_qr(node)
        except Exception:
            firewall_delete(node)
            commit_state(new_state, old_state)
            firewall_allow(old_node)
            raise
    print(f"Updated upstream for {node['name']}; its SS link and QR did not change")


def cmd_remove(args) -> None:
    with locked():
        old_state = load_state()
        node = get_node(old_state, args.name)
        new_state = copy.deepcopy(old_state)
        new_state["nodes"] = [item for item in new_state["nodes"] if item["name"] != args.name]
        commit_state(old_state, new_state)
        firewall_delete(node)
        qr_path = QR_DIR / f"{node['name']}.png"
        if qr_path.exists():
            qr_path.unlink()
    print(f"Removed {args.name}")


def cmd_list(_args) -> None:
    state = load_state()
    if not state["nodes"]:
        print("No nodes configured")
        return
    print("NAME\tREMARK\tSS_PORT\tTYPE\tUPSTREAM\tUDP\tEXPECTED_EXIT")
    for node in state["nodes"]:
        print(
            f"{node['name']}\t{node.get('remark') or '-'}\t{node['listen_port']}\t"
            f"{node.get('upstream_type', 'socks')}\t"
            f"{node['upstream_host']}:{node['upstream_port']}\t"
            f"{'on' if node.get('udp') else 'off'}\t{node.get('expected_exit_ip') or '-'}"
        )


def cmd_show(args) -> None:
    node = get_node(load_state(), args.name)
    qr_path = write_qr(node)
    uri = uri_for(node)
    print(uri)
    print(f"PNG: {qr_path}")
    if sys.stdout.isatty() and shutil.which("qrencode"):
        subprocess.run(["qrencode", "-t", "ANSIUTF8"], input=uri, text=True, check=False)


def socks5_connect(node: dict, target_host: str, target_port: int, timeout: float = 12.0) -> socket.socket:
    sock = socket.create_connection((node["upstream_host"], node["upstream_port"]), timeout=timeout)
    sock.settimeout(timeout)
    username = node.get("upstream_username", "").encode()
    password = node.get("upstream_password", "").encode()
    methods = b"\x00\x02" if username or password else b"\x00"
    sock.sendall(b"\x05" + bytes([len(methods)]) + methods)
    reply = sock.recv(2)
    if len(reply) != 2 or reply[0] != 5 or reply[1] == 0xFF:
        sock.close()
        raise NodegwError("SOCKS5 method negotiation failed")
    if reply[1] == 2:
        if len(username) > 255 or len(password) > 255:
            sock.close()
            raise NodegwError("SOCKS5 credentials are too long")
        sock.sendall(b"\x01" + bytes([len(username)]) + username + bytes([len(password)]) + password)
        auth_reply = sock.recv(2)
        if len(auth_reply) != 2 or auth_reply[1] != 0:
            sock.close()
            raise NodegwError("SOCKS5 authentication failed")
    host_bytes = target_host.encode("idna")
    sock.sendall(b"\x05\x01\x00\x03" + bytes([len(host_bytes)]) + host_bytes + target_port.to_bytes(2, "big"))
    head = sock.recv(4)
    if len(head) != 4 or head[0] != 5 or head[1] != 0:
        sock.close()
        code = head[1] if len(head) > 1 else "short reply"
        raise NodegwError(f"SOCKS5 connect failed: {code}")
    atyp = head[3]
    if atyp == 1:
        remaining = 4
    elif atyp == 4:
        remaining = 16
    elif atyp == 3:
        length = sock.recv(1)
        if len(length) != 1:
            sock.close()
            raise NodegwError("short SOCKS5 address reply")
        remaining = length[0]
    else:
        sock.close()
        raise NodegwError("invalid SOCKS5 address type")
    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            sock.close()
            raise NodegwError("short SOCKS5 address reply")
        remaining -= len(chunk)
    port_reply = sock.recv(2)
    if len(port_reply) != 2:
        sock.close()
        raise NodegwError("short SOCKS5 port reply")
    return sock


def http_connect(node: dict, target_host: str, target_port: int, timeout: float = 12.0) -> socket.socket:
    sock = socket.create_connection((node["upstream_host"], node["upstream_port"]), timeout=timeout)
    sock.settimeout(timeout)
    target = f"{target_host}:{target_port}"
    headers = [
        f"CONNECT {target} HTTP/1.1",
        f"Host: {target}",
        "Proxy-Connection: keep-alive",
    ]
    username = node.get("upstream_username", "")
    password = node.get("upstream_password", "")
    if username or password:
        token = base64.b64encode(f"{username}:{password}".encode()).decode()
        headers.append(f"Proxy-Authorization: Basic {token}")
    sock.sendall(("\r\n".join(headers) + "\r\n\r\n").encode())

    response = b""
    while b"\r\n\r\n" not in response:
        chunk = sock.recv(4096)
        if not chunk:
            sock.close()
            raise NodegwError("HTTP proxy closed the CONNECT handshake")
        response += chunk
        if len(response) > 16384:
            sock.close()
            raise NodegwError("HTTP proxy CONNECT response is too large")
    header, extra = response.split(b"\r\n\r\n", 1)
    status_line = header.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    match = re.fullmatch(r"HTTP/\d(?:\.\d)?\s+(\d{3})(?:\s+.*)?", status_line)
    if not match:
        sock.close()
        raise NodegwError("HTTP proxy returned an invalid CONNECT response")
    status = int(match.group(1))
    if status == 407:
        sock.close()
        raise NodegwError("HTTP proxy authentication failed")
    if not 200 <= status < 300:
        sock.close()
        raise NodegwError(f"HTTP proxy CONNECT failed with status {status}")
    if extra:
        sock.close()
        raise NodegwError("HTTP proxy sent unexpected data after CONNECT")
    return sock


def upstream_connect(node: dict, target_host: str, target_port: int) -> socket.socket:
    upstream_type = node.get("upstream_type", "socks")
    if upstream_type == "socks":
        return socks5_connect(node, target_host, target_port)
    if upstream_type == "http":
        return http_connect(node, target_host, target_port)
    raise NodegwError(f"unsupported upstream type: {upstream_type}")


def health_ip(node: dict) -> str:
    raw = upstream_connect(node, "api.ipify.org", 443)
    context = ssl.create_default_context()
    with context.wrap_socket(raw, server_hostname="api.ipify.org") as tls:
        tls.sendall(
            b"GET / HTTP/1.1\r\nHost: api.ipify.org\r\nUser-Agent: nodegw/1\r\nConnection: close\r\n\r\n"
        )
        chunks = []
        while True:
            chunk = tls.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
            if sum(map(len, chunks)) > 65536:
                raise NodegwError("health response is unexpectedly large")
    response = b"".join(chunks)
    if b"\r\n\r\n" not in response or not response.startswith(b"HTTP/1.1 200"):
        raise NodegwError("exit-IP health endpoint returned an unexpected response")
    body = response.split(b"\r\n\r\n", 1)[1].decode().strip()
    ipaddress.ip_address(body)
    return body


def _decode_chunked(body: bytes, limit: int) -> bytes:
    decoded = bytearray()
    remaining = body
    while True:
        if b"\r\n" not in remaining:
            raise NodegwError("profile endpoint returned invalid chunked data")
        raw_size, remaining = remaining.split(b"\r\n", 1)
        try:
            size = int(raw_size.split(b";", 1)[0], 16)
        except ValueError as exc:
            raise NodegwError("profile endpoint returned an invalid chunk size") from exc
        if size == 0:
            return bytes(decoded)
        if len(remaining) < size + 2 or remaining[size : size + 2] != b"\r\n":
            raise NodegwError("profile endpoint returned a truncated chunk")
        decoded.extend(remaining[:size])
        if len(decoded) > limit:
            raise NodegwError("profile response is unexpectedly large")
        remaining = remaining[size + 2 :]


def https_page(node: dict, host: str, path: str) -> bytes:
    raw = upstream_connect(node, host, 443)
    context = ssl.create_default_context()
    with context.wrap_socket(raw, server_hostname=host) as tls:
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            "Accept: text/html,application/xhtml+xml\r\n"
            "Accept-Encoding: identity\r\n"
            "User-Agent: Mozilla/5.0 (compatible; NodeGateway/1.0)\r\n"
            "Connection: close\r\n\r\n"
        )
        tls.sendall(request.encode("ascii"))
        chunks = []
        total = 0
        while True:
            chunk = tls.recv(16384)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > 640 * 1024:
                raise NodegwError("profile response is unexpectedly large")
    response = b"".join(chunks)
    if b"\r\n\r\n" not in response:
        raise NodegwError("profile endpoint returned an invalid response")
    header, body = response.split(b"\r\n\r\n", 1)
    status_line = header.split(b"\r\n", 1)[0].decode("latin-1", "replace")
    status = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", status_line)
    if not status or int(status.group(1)) != 200:
        code = status.group(1) if status else "unknown"
        raise NodegwError(f"profile endpoint returned HTTP {code}")
    lower_header = header.lower()
    if b"content-encoding:" in lower_header and b"content-encoding: identity" not in lower_header:
        raise NodegwError("profile endpoint returned unsupported compression")
    if b"transfer-encoding: chunked" in lower_header:
        body = _decode_chunked(body, 512 * 1024)
    if len(body) > 512 * 1024:
        raise NodegwError("profile response is unexpectedly large")
    return body


def profile_html(node: dict, observed_ip: str) -> bytes:
    return https_page(node, "ping0.cc", "/ip/" + urllib.parse.quote(observed_ip, safe=""))


def ping0_geo(node: dict) -> dict[str, str]:
    lines = [line.strip() for line in https_page(node, "ping0.cc", "/geo").decode("utf-8").splitlines() if line.strip()]
    if len(lines) < 4:
        raise NodegwError("Ping0 geo endpoint returned incomplete data")
    observed = str(ipaddress.ip_address(lines[0]))
    if not re.fullmatch(r"AS\d+", lines[2], flags=re.I):
        raise NodegwError("Ping0 geo endpoint returned an invalid ASN")
    return {"ip": observed, "location": lines[1][:300], "asn": lines[2].upper(), "company": lines[3][:300]}


def cmd_health(args) -> None:
    node = get_node(load_state(), args.name)
    observed = health_ip(node)
    expected = node.get("expected_exit_ip", "")
    if expected and observed != expected:
        raise NodegwError(f"FAIL {node['name']}: exit {observed}, expected {expected}")
    print(f"OK {node['name']}: exit {observed}" + (" (expected)" if expected else ""))


def cmd_profile(args) -> None:
    node = get_node(load_state(), args.name)
    observed = health_ip(node)
    encoded = ""
    geo: dict[str, str] = {}
    try:
        encoded = base64.b64encode(profile_html(node, observed)).decode("ascii")
    except (NodegwError, OSError, ssl.SSLError):
        pass
    try:
        geo = ping0_geo(node)
    except (NodegwError, OSError, UnicodeError, ValueError, ssl.SSLError):
        pass
    print(json.dumps({"ip": observed, "html": encoded, "ping0_geo": geo}, separators=(",", ":")))


def cmd_check(_args) -> None:
    state = load_state()
    validate_config(render_config(state))
    result = run(["systemctl", "is-active", SERVICE], check=False)
    if result.returncode != 0 or result.stdout.strip() != "active":
        raise NodegwError(f"{SERVICE} is not active")
    print(f"OK: config valid, service active, {len(state['nodes'])} node(s)")


def add_upstream_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("name")
    parser.add_argument("--upstream-type", choices=("socks", "http"), default="socks")
    parser.add_argument("--upstream-host", required=True)
    parser.add_argument("--upstream-port", type=int, required=True)
    parser.add_argument("--upstream-username", default="")
    parser.add_argument(
        "--upstream-password-stdin",
        action="store_true",
        help="read one password line from stdin (interactive prompt is safer for manual use)",
    )
    parser.add_argument("--expected-exit-ip", default="")
    parser.add_argument("--udp", action="store_true", help="enable only for an upstream that supports SOCKS5 UDP")


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="nodegw", description=__doc__)
    sub = root.add_subparsers(dest="command", required=True)
    add = sub.add_parser("add", help="create one SS node bound to one SOCKS5 or HTTP upstream")
    add_upstream_args(add)
    add.add_argument("--listen-port", type=int)
    add.add_argument("--remark", default="", help="optional display remark, including Chinese text")
    add.set_defaults(func=cmd_add)
    update = sub.add_parser("update", help="replace an upstream while keeping the SS link unchanged")
    add_upstream_args(update)
    update.set_defaults(func=cmd_update)
    remove = sub.add_parser("remove", help="remove a node and its firewall rules")
    remove.add_argument("name")
    remove.set_defaults(func=cmd_remove)
    remark = sub.add_parser("remark", help="set or clear a node display remark")
    remark.add_argument("name")
    remark.add_argument("--text", required=True)
    remark.set_defaults(func=cmd_remark)
    listing = sub.add_parser("list", help="list nodes without secrets")
    listing.set_defaults(func=cmd_list)
    show = sub.add_parser("show", help="show a node URI and regenerate its private QR")
    show.add_argument("name")
    show.set_defaults(func=cmd_show)
    health = sub.add_parser("health", help="verify an upstream and report its observed exit IP")
    health.add_argument("name")
    health.set_defaults(func=cmd_health)
    profile = sub.add_parser("profile", help="verify an upstream and fetch its fixed IP profile")
    profile.add_argument("name")
    profile.set_defaults(func=cmd_profile)
    check = sub.add_parser("check", help="validate config and service state")
    check.set_defaults(func=cmd_check)
    return root


def main() -> int:
    try:
        require_root()
        args = parser().parse_args()
        args.func(args)
        return 0
    except (NodegwError, OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"nodegw: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
