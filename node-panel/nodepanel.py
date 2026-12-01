#!/usr/bin/env python3
"""Low-memory, dependency-free web UI for the node gateway."""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import importlib.util
import ipaddress
import json
import os
import re
import secrets
import subprocess
import threading
import time
import urllib.parse
import urllib.request
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

try:
    from nodepanel_hy2 import SpeedJobs, hy2_section, speed_content, speed_csp
except ModuleNotFoundError as exc:
    if exc.name != "nodepanel_hy2":
        raise
    # The service runs Python -I, which deliberately omits the script directory.
    # Load only the root-owned sibling rather than widening the import search path.
    _hy2_spec = importlib.util.spec_from_file_location(
        "nodepanel_hy2", Path(__file__).resolve().with_name("nodepanel_hy2.py"),
    )
    if _hy2_spec is None or _hy2_spec.loader is None:
        raise RuntimeError("optional-entry module is unavailable") from exc
    _hy2_module = importlib.util.module_from_spec(_hy2_spec)
    _hy2_spec.loader.exec_module(_hy2_module)
    SpeedJobs = _hy2_module.SpeedJobs
    hy2_section = _hy2_module.hy2_section
    speed_content = _hy2_module.speed_content
    speed_csp = _hy2_module.speed_csp


HOST = "127.0.0.1"
PORT = 17890
PUBLIC_ORIGIN = os.environ.get("NODEPANEL_PUBLIC_ORIGIN", "https://nodes.example.com")
SITE_NAME = os.environ.get("NODEPANEL_SITE_NAME", "节点网关").strip() or "节点网关"
SITE_LOGO = os.environ.get("NODEPANEL_SITE_LOGO", "NG").strip() or "NG"
DATA_DIR = Path(os.environ.get("NODEPANEL_DATA_DIR", "/var/lib/node-panel"))
AUTH_FILE = DATA_DIR / "auth.json"
SECRET_FILE = DATA_DIR / "session.key"
HELPER = os.environ.get("NODEPANEL_HELPER", "/usr/local/libexec/nodepanel-helper")
SUDO = os.environ.get("NODEPANEL_SUDO", "/usr/bin/sudo")
SESSION_COOKIE = "nodepanel_session"
FLASH_COOKIE = "nodepanel_flash"
SESSION_AGE = 8 * 60 * 60
MAX_BODY = 64 * 1024
PAGE_SIZE = 10
NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$")
PREFIX_RE = re.compile(r"^[a-zA-Z0-9_.-]{0,64}$")
SETUP_NONCE = secrets.token_urlsafe(32)
AUTH_LOCK = threading.Lock()
LOGIN_SEMAPHORE = threading.BoundedSemaphore(2)
LOGIN_FAILURES: dict[str, deque[float]] = defaultdict(deque)
LOOKUP_CACHE_TTL = 10 * 60
LOOKUP_MAX_BYTES = 512 * 1024
LOOKUP_CACHE: dict[str, tuple[float, list[dict]]] = {}
LOOKUP_CACHE_LOCK = threading.Lock()
SPEED_JOBS = SpeedJobs()


class PanelError(RuntimeError):
    pass


def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def b64d(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def atomic_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}.{secrets.token_hex(6)}")
    with temp.open("w", encoding="utf-8") as handle:
        json.dump(data, handle, ensure_ascii=False, indent=2)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(temp, 0o600)
    os.replace(temp, path)


def load_or_create_secret() -> bytes:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if SECRET_FILE.exists():
        data = SECRET_FILE.read_bytes()
        if len(data) != 32:
            raise RuntimeError("invalid session secret")
        return data
    data = secrets.token_bytes(32)
    fd = os.open(SECRET_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    return data


SESSION_SECRET = load_or_create_secret()


def rotate_secret() -> None:
    global SESSION_SECRET
    value = secrets.token_bytes(32)
    temp = SECRET_FILE.with_name(f".{SECRET_FILE.name}.{secrets.token_hex(6)}")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(value)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temp, SECRET_FILE)
    SESSION_SECRET = value


def password_record(password: str) -> dict:
    salt = secrets.token_bytes(16)
    n, r, p = 16384, 8, 1
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=32)
    return {"version": 1, "username": "admin", "n": n, "r": r, "p": p, "salt": b64e(salt), "hash": b64e(digest)}


def valid_password(password: str) -> bool:
    try:
        data = json.loads(AUTH_FILE.read_text(encoding="utf-8"))
        salt = b64d(data["salt"])
        expected = b64d(data["hash"])
        observed = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(data["n"]),
            r=int(data["r"]),
            p=int(data["p"]),
            dklen=len(expected),
        )
        return hmac.compare_digest(observed, expected)
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError):
        return False


def sign(value: str, purpose: bytes = b"session") -> str:
    return b64e(hmac.new(SESSION_SECRET, purpose + b":" + value.encode(), hashlib.sha256).digest())


def issue_session() -> str:
    payload = b64e(
        json.dumps(
            {"exp": int(time.time()) + SESSION_AGE, "nonce": secrets.token_urlsafe(18)},
            separators=(",", ":"),
        ).encode()
    )
    return payload + "." + sign(payload)


def verify_session(token: str) -> bool:
    try:
        payload, signature = token.rsplit(".", 1)
        if not hmac.compare_digest(signature, sign(payload)):
            return False
        data = json.loads(b64d(payload))
        return int(data["exp"]) >= int(time.time())
    except (ValueError, KeyError, TypeError, json.JSONDecodeError):
        return False


def csrf_token(session: str) -> str:
    return sign(session, purpose=b"csrf")


def flash_value(kind: str, message: str) -> str:
    payload = b64e(
        json.dumps(
            {"kind": kind, "message": message[:600], "exp": int(time.time()) + 45},
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode()
    )
    return payload + "." + sign(payload, purpose=b"flash")


def read_flash(value: str) -> tuple[str, str] | None:
    try:
        payload, signature = value.rsplit(".", 1)
        if not hmac.compare_digest(signature, sign(payload, purpose=b"flash")):
            return None
        data = json.loads(b64d(payload))
        if int(data["exp"]) < int(time.time()):
            return None
        kind = "ok" if data.get("kind") == "ok" else "error"
        return kind, str(data.get("message", ""))[:600]
    except (ValueError, KeyError, TypeError, json.JSONDecodeError):
        return None


def call_helper(action: str, payload: dict | None = None, *, binary: bool = False, timeout: int = 60):
    encoded = json.dumps(payload or {}, ensure_ascii=False).encode()
    result = subprocess.run(
        [SUDO, "-n", HELPER, action],
        input=encoded,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        check=False,
        cwd="/",
        env={"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"},
        close_fds=True,
    )
    if result.returncode != 0:
        try:
            detail = json.loads(result.stderr.decode("utf-8"))["error"]
        except (UnicodeDecodeError, json.JSONDecodeError, KeyError):
            detail = "节点操作失败"
        raise PanelError(str(detail)[:600])
    if binary:
        if len(result.stdout) > 2 * 1024 * 1024:
            raise PanelError("二维码响应过大")
        return result.stdout
    try:
        return json.loads(result.stdout.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PanelError("节点助手返回了无效响应") from exc


def observed_ip_from_health(result: dict) -> str:
    """Extract the egress IP from the trusted helper's health message."""
    match = re.search(r"\bexit\s+([0-9a-fA-F:.]+)", str(result.get("message", "")))
    if not match:
        raise PanelError("出口检测成功，但未能读取出口 IP")
    try:
        return str(ipaddress.ip_address(match.group(1)))
    except ValueError as exc:
        raise PanelError("出口检测返回了无效 IP") from exc


def _fetch_url(url: str, *, json_response: bool = False):
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/json" if json_response else "text/html,application/xhtml+xml",
            "User-Agent": "NodeGateway/1.0 (+IP inspection)",
        },
    )
    last_error: Exception | None = None
    for _ in range(2):
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                body = response.read(LOOKUP_MAX_BYTES + 1)
                if len(body) > LOOKUP_MAX_BYTES:
                    raise ValueError("response too large")
                text = body.decode("utf-8", errors="replace")
                return json.loads(text) if json_response else text
        except Exception as exc:  # A transient upstream failure must not break other channels.
            last_error = exc
    assert last_error is not None
    raise last_error


def _plain(fragment: str) -> str:
    fragment = re.sub(r"<script\b.*?</script>|<style\b.*?</style>", " ", fragment, flags=re.I | re.S)
    fragment = re.sub(r"<[^>]+>", " ", fragment)
    return re.sub(r"\s+", " ", html.unescape(fragment)).strip()


def _first(pattern: str, text: str, default: str = "") -> str:
    match = re.search(pattern, text, flags=re.I | re.S)
    return _plain(match.group(1)) if match else default


def _line_value(markup: str, class_name: str) -> str:
    match = re.search(
        rf'<div class="line [^"]*\b{re.escape(class_name)}\b[^"]*">.*?<div class="content">(.*?)</div>\s*</div>',
        markup,
        flags=re.I | re.S,
    )
    if not match:
        return ""
    fragment = match.group(1)
    label_pattern = r'<span[^>]*>(.*?)</span>' if class_name in {"line-iptype", "line-nativeip"} else r'<span class="label[^"]*">(.*?)</span>'
    label = re.search(label_pattern, fragment, flags=re.I | re.S)
    if label:
        return _plain(label.group(1))
    fragment = re.split(r"<(?:span|a)\b", fragment, maxsplit=1, flags=re.I)[0]
    return _plain(fragment)


def _location(parts: list[object]) -> str:
    seen: list[str] = []
    for part in parts:
        value = str(part or "").strip()
        if value and value not in seen:
            seen.append(value)
    return " · ".join(seen)


def _source_a(
    ip: str,
    markup: str | None = None,
    fallback: dict | None = None,
    *,
    direct_retry: bool = True,
) -> dict:
    supplied_markup = markup is not None
    if markup is None:
        try:
            markup = _fetch_url("https://ping0.cc/ip/" + urllib.parse.quote(ip, safe=""))
        except Exception:
            markup = ""
    location = _first(r"window\.loc\s*=\s*`([^`]*)`", markup)
    longitude = _first(r"window\.longitude\s*=\s*['\"]([^'\"]*)", markup)
    latitude = _first(r"window\.latitude\s*=\s*['\"]([^'\"]*)", markup)
    asn = _first(r'href="[^"]*/as/(AS\d+)"', markup)
    country_code = _first(r"/flags/([a-z]{2})\.png", markup).upper()
    risk_match = re.search(
        r'class="riskitem riskcurrent".*?<span class="value">(.*?)</span>.*?<span class="lab">(.*?)</span>',
        markup,
        flags=re.I | re.S,
    )
    risk = ""
    if risk_match:
        risk = " ".join(filter(None, (_plain(risk_match.group(1)), _plain(risk_match.group(2)))))
    scenes = []
    for scene_name, advice in re.findall(
        r'<span class="scene-name">(.*?)</span>.*?<div class="advice [^"]*">(.*?)</div>',
        markup,
        flags=re.I | re.S,
    ):
        scenes.append({"name": _plain(scene_name), "advice": _plain(advice).lstrip("?✅❌ ")})
    shared = _first(r'class="usecountbar"\s+usecount="([^"]+)"', markup)
    result = {
        "channel": "Ping0",
        "status": "ok",
        "location": location,
        "country_code": country_code,
        "asn": asn,
        "asn_owner": _line_value(markup, "asnname"),
        "company": _line_value(markup, "orgname"),
        "longitude": longitude,
        "latitude": latitude,
        "ip_type": _line_value(markup, "line-iptype"),
        "risk": risk,
        "native": _line_value(markup, "line-nativeip"),
        "shared": shared,
        "scenarios": scenes,
        "signals": [],
    }
    if fallback:
        try:
            fallback_ip = str(ipaddress.ip_address(str(fallback.get("ip", ""))))
        except ValueError:
            fallback_ip = ""
        if fallback_ip == str(ipaddress.ip_address(ip)):
            result["location"] = result["location"] or str(fallback.get("location") or "")
            result["asn"] = result["asn"] or str(fallback.get("asn") or "")
            result["company"] = result["company"] or str(fallback.get("company") or "")
            if not any((longitude, latitude, risk, result["native"], shared)):
                result["signals"].append("Ping0 免费接口基础数据")
    if not any((location, asn, result["company"])):
        if not any((result["location"], result["asn"], result["company"])):
            if supplied_markup and direct_retry:
                direct = _fetch_url("https://ping0.cc/ip/" + urllib.parse.quote(ip, safe=""))
                return _source_a(ip, direct, fallback, direct_retry=False)
            raise ValueError("unrecognized response")
    return result


def _source_b(ip: str) -> dict:
    data = _fetch_url("https://api.ipapi.is?q=" + urllib.parse.quote(ip, safe=""), json_response=True)
    location = data.get("location") if isinstance(data.get("location"), dict) else {
        "country": data.get("country"),
        "state": data.get("region"),
        "city": data.get("city"),
        "country_code": data.get("country_code"),
        "longitude": data.get("lon"),
        "latitude": data.get("lat"),
    }
    asn_data = data.get("asn") if isinstance(data.get("asn"), dict) else {"asn": data.get("asn")}
    company = data.get("company") if isinstance(data.get("company"), dict) else {"name": data.get("company")}
    flags = {
        "数据中心": data.get("is_datacenter"),
        "代理": data.get("is_proxy"),
        "VPN": data.get("is_vpn"),
        "Tor": data.get("is_tor"),
        "滥用记录": data.get("is_abuser"),
    }
    signals = [f"{label}：{'是' if value else '否'}" for label, value in flags.items() if isinstance(value, bool)]
    positives = [label for label, value in flags.items() if value is True]
    risk = "未发现明显风险信号" if not positives else "风险信号：" + "、".join(positives)
    asn_value = str(asn_data.get("asn") or "").upper()
    if asn_value and not asn_value.startswith("AS"):
        asn_value = "AS" + asn_value
    return {
        "channel": "IPAPI",
        "status": "ok",
        "location": _location([location.get("country"), location.get("state"), location.get("city")]),
        "country_code": str(location.get("country_code") or "").upper(),
        "asn": asn_value,
        "asn_owner": str(asn_data.get("org") or asn_data.get("descr") or ""),
        "company": str(company.get("name") or ""),
        "longitude": str(location.get("longitude") or ""),
        "latitude": str(location.get("latitude") or ""),
        "ip_type": str(company.get("type") or asn_data.get("type") or ""),
        "risk": risk,
        "native": "",
        "shared": "",
        "scenarios": [],
        "signals": signals,
    }


def _source_c(ip: str) -> dict:
    data = _fetch_url("https://ipwho.is/" + urllib.parse.quote(ip, safe=""), json_response=True)
    if data.get("success") is False:
        raise ValueError("lookup rejected")
    connection = data.get("connection") or {}
    asn_value = str(connection.get("asn") or "").upper()
    if asn_value and not asn_value.startswith("AS"):
        asn_value = "AS" + asn_value
    return {
        "channel": "IPWhois",
        "status": "ok",
        "location": _location([data.get("country"), data.get("region"), data.get("city")]),
        "country_code": str(data.get("country_code") or "").upper(),
        "asn": asn_value,
        "asn_owner": str(connection.get("isp") or ""),
        "company": str(connection.get("org") or ""),
        "longitude": str(data.get("longitude") or ""),
        "latitude": str(data.get("latitude") or ""),
        "ip_type": "",
        "risk": "",
        "native": "",
        "shared": "",
        "scenarios": [],
        "signals": [],
    }


def inspect_ip(ip: str, source_a_html: str | None = None, ping0_fallback: dict | None = None) -> list[dict]:
    canonical = str(ipaddress.ip_address(ip))
    now = time.time()
    with LOOKUP_CACHE_LOCK:
        cached = LOOKUP_CACHE.get(canonical)
        if cached and cached[0] > now:
            return json.loads(json.dumps(cached[1]))
    sources = [
        ("A", "Ping0", lambda: _source_a(canonical, source_a_html, ping0_fallback)),
        ("B", "IPAPI", lambda: _source_b(canonical)),
        ("C", "IPWhois", lambda: _source_c(canonical)),
    ]
    results: dict[str, dict] = {}
    with ThreadPoolExecutor(max_workers=3, thread_name_prefix="ip-lookup") as executor:
        futures = {executor.submit(fetcher): (source_id, label) for source_id, label, fetcher in sources}
        for future in as_completed(futures):
            source_id, label = futures[future]
            try:
                results[label] = future.result()
            except Exception as exc:
                print(f"LOOKUP_FAIL channel={source_id} error={type(exc).__name__}", flush=True)
                results[label] = {"channel": label, "status": "error"}
    ordered = [results[label] for _, label, _ in sources]
    with LOOKUP_CACHE_LOCK:
        LOOKUP_CACHE[canonical] = (now + LOOKUP_CACHE_TTL, ordered)
        for key, (expires, _) in list(LOOKUP_CACHE.items()):
            if expires <= now:
                LOOKUP_CACHE.pop(key, None)
    return json.loads(json.dumps(ordered))


CSS = """
:root{color-scheme:light;--bg:#f5f7fb;--card:#fff;--ink:#172033;--muted:#687189;--line:#e3e7ef;--blue:#2563eb;--blue2:#1d4ed8;--green:#0f9f6e;--red:#d33b45;--shadow:0 12px 36px rgba(28,39,64,.08)}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif}a{color:var(--blue);text-decoration:none}button,input,select{font:inherit}.shell{max-width:1120px;margin:auto;padding:28px 20px 56px}.topbar{display:flex;align-items:center;justify-content:space-between;gap:16px;margin-bottom:22px}.brand{display:flex;align-items:center;gap:12px}.logo{display:grid;place-items:center;width:42px;height:42px;border-radius:13px;background:linear-gradient(145deg,#2563eb,#5b8cff);color:#fff;font-weight:800;box-shadow:0 8px 22px rgba(37,99,235,.28)}h1{font-size:22px;line-height:1.2;margin:0}.subtitle{color:var(--muted);font-size:13px}.nav{display:flex;align-items:center;gap:10px;flex-wrap:wrap}.card{background:var(--card);border:1px solid var(--line);border-radius:18px;box-shadow:var(--shadow)}.pad{padding:22px}.stats{display:grid;grid-template-columns:repeat(3,1fr);gap:14px;margin-bottom:18px}.stat{padding:18px}.stat strong{display:block;font-size:25px}.stat span{color:var(--muted);font-size:13px}.dot{display:inline-block;width:9px;height:9px;border-radius:50%;background:var(--green);margin-right:7px}.dot.off{background:var(--red)}.grid{display:grid;grid-template-columns:360px 1fr;gap:18px;align-items:start}h2{font-size:17px;margin:0 0 16px}.form-grid{display:grid;gap:13px}.row2{display:grid;grid-template-columns:1fr 130px;gap:10px}label{display:grid;gap:6px;color:#3b455a;font-size:13px;font-weight:650}input[type=text],input[type=password],input[type=number],select{width:100%;border:1px solid #ccd3df;border-radius:10px;padding:10px 11px;background:#fff;color:var(--ink);outline:none}input:focus,select:focus{border-color:#7aa2ff;box-shadow:0 0 0 3px rgba(37,99,235,.12)}.check{display:flex;align-items:flex-start;gap:9px;font-weight:500}.check input{margin-top:4px}.hint{font-size:12px;color:var(--muted)}.btn{display:inline-flex;align-items:center;justify-content:center;border:0;border-radius:10px;padding:9px 13px;font-weight:700;cursor:pointer;background:#edf2ff;color:#244a9d}.btn:hover{filter:brightness(.98)}.btn.primary{background:var(--blue);color:#fff}.btn.primary:hover{background:var(--blue2)}.btn.danger{background:#fff0f1;color:#b4232d}.btn.ghost{background:#f4f6fa;color:#4f5a70}.btn.small{padding:7px 10px;font-size:13px}.full{width:100%}.flash{padding:12px 14px;border-radius:11px;margin-bottom:16px;border:1px solid}.flash.ok{color:#087653;background:#ebfbf5;border-color:#bcebdc}.flash.error{color:#a12630;background:#fff0f1;border-color:#f3c6ca}.nodes{display:grid;gap:12px}.empty{padding:38px 18px;text-align:center;color:var(--muted)}.node{padding:16px;border:1px solid var(--line);border-radius:14px}.node-head{display:flex;align-items:flex-start;justify-content:space-between;gap:12px}.node-name{font-size:17px;font-weight:800}.node-id{margin:2px 0 6px;color:var(--muted);font-size:12px}.pill{display:inline-flex;padding:3px 8px;border-radius:999px;background:#eef3ff;color:#3157ad;font-size:11px;font-weight:750}.meta{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin:14px 0}.meta div{min-width:0}.meta span{display:block;color:var(--muted);font-size:11px}.meta strong{display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:13px}.actions{display:flex;gap:8px;flex-wrap:wrap}.actions form{margin:0}.list-head{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:16px}.list-head h2{margin:0}.pagination{display:flex;align-items:center;justify-content:center;gap:6px;flex-wrap:wrap;margin-top:16px}.page-link{display:inline-flex;align-items:center;justify-content:center;min-width:36px;height:36px;padding:0 10px;border:1px solid var(--line);border-radius:9px;background:#fff;color:#3157ad;font-size:13px;font-weight:700}.page-link.current{border-color:var(--blue);background:var(--blue);color:#fff}.page-link.disabled{color:#a5adbc;background:#f5f6f8}.page-gap{color:var(--muted);padding:0 3px}.login-wrap{min-height:100vh;display:grid;place-items:center;padding:20px}.login{width:min(430px,100%);padding:28px}.login .logo{margin-bottom:18px}.login h1{font-size:24px;margin-bottom:6px}.login p{color:var(--muted);margin:0 0 22px}.login .form-grid{gap:15px}.qr-wrap{text-align:center}.qr{max-width:min(420px,90vw);width:100%;height:auto;border:12px solid #fff;border-radius:18px;box-shadow:var(--shadow);image-rendering:pixelated}.back{display:inline-block;margin-bottom:16px}.danger-zone{border-color:#f0c5c8}.mono{font-family:ui-monospace,SFMono-Regular,Consolas,monospace}.footer{color:var(--muted);text-align:center;font-size:12px;margin-top:22px}
.inspect-hero{display:flex;align-items:center;justify-content:space-between;gap:18px;padding:22px;margin-bottom:16px}.inspect-ip{font-size:28px;font-weight:850;letter-spacing:.2px}.inspect-status{display:flex;gap:8px;flex-wrap:wrap;margin-top:9px}.status-ok{background:#e8f8f1;color:#087653}.status-warn{background:#fff5dd;color:#8a5a00}.inspect-actions{display:flex;gap:8px;flex-wrap:wrap}.inspect-actions form{margin:0}.summary-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin-bottom:16px}.summary{padding:16px}.summary span{display:block;color:var(--muted);font-size:12px}.summary strong{font-size:17px}.table-wrap{overflow-x:auto}.inspect-table{width:100%;border-collapse:collapse;min-width:760px}.inspect-table th,.inspect-table td{padding:12px 14px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}.inspect-table th{background:#f7f9fd;font-size:12px;color:#58647b}.inspect-table th:first-child,.inspect-table td:first-child{width:150px;font-weight:750;color:#354057}.inspect-table tr:last-child td{border-bottom:0}.source-state{display:inline-flex;margin-left:7px;padding:2px 7px;border-radius:999px;font-size:10px;background:#e8f8f1;color:#087653}.source-state.off{background:#fff0f1;color:#a12630}.signal-grid{display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-top:16px}.chip-list{display:flex;gap:8px;flex-wrap:wrap}.signal-chip,.scene-chip{padding:7px 10px;border:1px solid var(--line);border-radius:10px;background:#f8faff;font-size:12px}.scene-chip strong{display:block}.muted-value{color:#9aa2b2}.inspect-note{margin:14px 2px 0;color:var(--muted);font-size:12px}
input:not([type]){width:100%;border:1px solid #ccd3df;border-radius:10px;padding:10px 11px;background:#fff;color:var(--ink);outline:none}input:not([type]):focus{border-color:#7aa2ff;box-shadow:0 0 0 3px rgba(37,99,235,.12)}
.filter-form{display:grid;grid-template-columns:minmax(0,1fr) auto auto;gap:8px;margin-bottom:16px}
.uri-panel{max-width:720px;margin:24px auto 0;padding:18px;border:1px solid var(--line);border-radius:14px;background:#f8faff;text-align:left}.uri-panel h3{margin:0 0 6px;font-size:16px}.uri-field{display:grid;gap:8px;margin-top:12px}.uri-field input{font-family:ui-monospace,SFMono-Regular,Consolas,monospace}.uri-actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}
@media(max-width:820px){.grid{grid-template-columns:1fr}.stats{grid-template-columns:1fr 1fr}.stats .stat:last-child{grid-column:1/-1}.shell{padding:20px 14px 42px}.topbar{align-items:flex-start}.meta{grid-template-columns:1fr 1fr}.summary-grid{grid-template-columns:1fr 1fr}.signal-grid{grid-template-columns:1fr}}
@media(max-width:520px){.topbar{display:grid}.nav{justify-content:flex-start}.stats{grid-template-columns:1fr}.stats .stat:last-child{grid-column:auto}.row2{grid-template-columns:1fr}.meta{grid-template-columns:1fr}.pad{padding:17px}.node-head{display:grid}.btn{min-height:42px}.actions{display:grid;grid-template-columns:1fr 1fr}.actions form,.actions .btn{width:100%}.inspect-hero{display:grid}.inspect-ip{font-size:23px}.summary-grid{grid-template-columns:1fr}.inspect-actions,.inspect-actions form,.inspect-actions .btn{width:100%}}
"""


def page(title: str, body: str, *, login: bool = False) -> str:
    content = f'<main class="login-wrap">{body}</main>' if login else body
    return f"""<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{html.escape(title)} · {html.escape(SITE_NAME)}</title><style>{CSS}</style></head><body>{content}</body></html>"""


def login_page(error: str = "") -> str:
    alert = f'<div class="flash error" role="alert">{html.escape(error)}</div>' if error else ""
    body = f"""<section class="card login"><div class="logo">{html.escape(SITE_LOGO)}</div><h1>{html.escape(SITE_NAME)}</h1><p>登录后管理独立出口节点和二维码。</p>{alert}<form method="post" action="/login" class="form-grid"><label>用户名<input name="username" value="admin" autocomplete="username" readonly aria-readonly="true" required></label><label>密码<input type="password" name="password" autocomplete="current-password" autofocus required></label><button class="btn primary full" type="submit">登录</button></form></section>"""
    return page("登录", body, login=True)


def setup_page(error: str = "") -> str:
    alert = f'<div class="flash error" role="alert">{html.escape(error)}</div>' if error else ""
    body = f"""<section class="card login"><div class="logo">NG</div><h1>首次设置</h1><p>创建管理员密码。该页面只允许通过服务器本地地址或 SSH 隧道访问。</p>{alert}<form method="post" action="/setup" class="form-grid"><input type="hidden" name="setup_token" value="{SETUP_NONCE}"><label>管理员密码<input type="password" name="password" minlength="12" maxlength="128" autocomplete="new-password" required></label><label>再次输入<input type="password" name="confirm" minlength="12" maxlength="128" autocomplete="new-password" required></label><span class="hint">至少 12 个字符，请使用未在其他网站使用过的密码。</span><button class="btn primary full" type="submit">完成初始化</button></form></section>"""
    return page("首次设置", body, login=True)


def public_setup_required() -> str:
    body = """<section class="card login"><div class="logo">NG</div><h1>面板等待初始化</h1><p>请通过 SSH 隧道打开 <span class="mono">http://127.0.0.1:17890/setup</span> 创建管理员密码，然后刷新本页。</p></section>"""
    return page("等待初始化", body, login=True)


def layout(content: str, csrf: str, title: str | None = None) -> str:
    heading = title or SITE_NAME
    body = f"""<div class="shell"><header class="topbar"><div class="brand"><div class="logo">{html.escape(SITE_LOGO)}</div><div><h1>{html.escape(heading)}</h1><div class="subtitle">一个入口对应一个固定出口</div></div></div><nav class="nav"><a class="btn ghost small" href="/">节点</a><a class="btn ghost small" href="/password">修改密码</a><form method="post" action="/logout"><input type="hidden" name="csrf" value="{csrf}"><button class="btn ghost small" type="submit">退出</button></form></nav></header>{content}<div class="footer">{html.escape(SITE_NAME)} · 仅保存管理所需信息</div></div>"""
    return page(heading, body)


def normalized_prefix(value: str) -> str:
    value = value.strip()
    return value if PREFIX_RE.fullmatch(value) else ""


def dashboard(
    nodes: list[dict],
    status: dict,
    csrf: str,
    flash: tuple[str, str] | None,
    current_page: int = 1,
    prefix: str = "",
) -> str:
    alert = ""
    if flash:
        alert = f'<div class="flash {flash[0]}" role="status">{html.escape(flash[1])}</div>'
    prefix = normalized_prefix(prefix)
    total_nodes = len(nodes)
    filtered_nodes = [
        node
        for node in nodes
        if not prefix or str(node.get("name") or "").casefold().startswith(prefix.casefold())
    ]
    filtered_count = len(filtered_nodes)
    page_count = max(1, (filtered_count + PAGE_SIZE - 1) // PAGE_SIZE)
    current_page = max(1, min(current_page, page_count))
    start = (current_page - 1) * PAGE_SIZE
    visible_nodes = filtered_nodes[start : start + PAGE_SIZE]
    page_query = {"prefix": prefix} if prefix else {}

    def page_href(number: int) -> str:
        return "/?" + urllib.parse.urlencode({**page_query, "page": number})
    cards = []
    for node in visible_nodes:
        name = html.escape(str(node["name"]))
        raw_name = urllib.parse.quote(str(node["name"]), safe="")
        remark_raw = str(node.get("remark") or "").strip()
        display_name = html.escape(remark_raw or str(node["name"]))
        node_id = f'<div class="node-id">节点 ID：{name}</div>' if remark_raw else ""
        is_direct = node.get("upstream_type") == "direct"
        upstream = "香港本机直出" if is_direct else html.escape(f"{node['upstream_host']}:{node['upstream_port']}")
        expected_raw = str(node.get("expected_exit_ip") or "").strip()
        expected = html.escape(expected_raw or "未设置")
        route_mode = "固定，不回落" if expected_raw else "隔离：未设置预期出口"
        upstream_label = "香港直连 · 数据中心IP" if is_direct else ("HTTP" if node.get("upstream_type") == "http" else "SOCKS5")
        network_label = "TCP + UDP" if node.get("udp") else "TCP"
        protocol = f"{upstream_label} · {network_label}"
        cards.append(
            f"""<article class="node"><div class="node-head"><div><div class="node-name">{display_name}</div>{node_id}<span class="pill">SS 端口 {int(node['listen_port'])}</span></div><span class="pill">{protocol}</span></div><div class="meta"><div><span>上游代理</span><strong title="{upstream}">{upstream}</strong></div><div><span>预期出口</span><strong>{expected}</strong></div><div><span>路由模式</span><strong>{route_mode}</strong></div></div><div class="actions"><form method="post" action="/health"><input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="name" value="{name}"><button class="btn small" type="submit">检测详情</button></form><a class="btn small" href="/qr/{raw_name}">二维码</a><a class="btn small ghost" href="/speed/{raw_name}?server_id=hk">测速</a><a class="btn small ghost" href="/remark/{raw_name}?{html.escape(urllib.parse.urlencode({**page_query, 'page': current_page}), quote=True)}">修改备注</a><a class="btn small ghost" href="/edit/{raw_name}">更新上游</a><form method="post" action="/remove"><input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="name" value="{name}"><input type="hidden" name="confirm" value="{name}"><button class="btn small danger" type="submit">删除</button></form></div></article>"""
        )
    if cards:
        nodes_html = "".join(cards)
    elif prefix:
        nodes_html = '<div class="empty">没有匹配此前缀的节点。</div>'
    else:
        nodes_html = '<div class="empty">还没有节点。使用左侧表单添加第一个固定出口。</div>'
    pager = ""
    if page_count > 1:
        candidates = {1, page_count, current_page - 1, current_page, current_page + 1}
        page_numbers = sorted(number for number in candidates if 1 <= number <= page_count)
        items = []
        if current_page > 1:
            items.append(f'<a class="page-link" href="{html.escape(page_href(current_page - 1), quote=True)}">上一页</a>')
        else:
            items.append('<span class="page-link disabled">上一页</span>')
        previous = 0
        for number in page_numbers:
            if previous and number > previous + 1:
                items.append('<span class="page-gap">…</span>')
            if number == current_page:
                items.append(f'<span class="page-link current" aria-current="page">{number}</span>')
            else:
                items.append(f'<a class="page-link" href="{html.escape(page_href(number), quote=True)}">{number}</a>')
            previous = number
        if current_page < page_count:
            items.append(f'<a class="page-link" href="{html.escape(page_href(current_page + 1), quote=True)}">下一页</a>')
        else:
            items.append('<span class="page-link disabled">下一页</span>')
        pager = f'<nav class="pagination" aria-label="节点分页">{"".join(items)}</nav>'
    active = bool(status.get("active"))
    count_text = f"筛选到 {filtered_count}/{total_nodes} 个" if prefix else f"共 {total_nodes} 个"
    content = f"""{alert}<section class="stats"><div class="card stat"><strong>{total_nodes}</strong><span>已配置节点</span></div><div class="card stat"><strong><i class="dot{' off' if not active else ''}"></i>{'运行中' if active else '异常'}</strong><span>sing-box 服务</span></div><div class="card stat"><strong>{html.escape(str(status.get('version','unknown')))}</strong><span>核心版本</span></div></section><section class="grid"><div class="card pad"><h2>添加固定出口</h2><form method="post" action="/add" class="form-grid"><label>节点名称<input name="name" placeholder="例如 jp-01（仅英文、数字）" pattern="[A-Za-z0-9][A-Za-z0-9_.-]{{0,63}}" maxlength="64" required></label><label>中文备注（可选）<input name="remark" placeholder="例如：日本东京 · 店铺 A" maxlength="80" autocomplete="off"></label><label>上游类型<select name="upstream_type"><option value="socks">SOCKS5</option><option value="http">HTTP</option></select></label><div class="row2"><label>上游 IP 或域名<input name="upstream_host" autocomplete="off" required></label><label>端口<input type="number" name="upstream_port" min="1" max="65535" inputmode="numeric" required></label></div><label>上游用户名<input name="upstream_username" autocomplete="off"></label><label>上游密码<input type="password" name="upstream_password" autocomplete="new-password" maxlength="255" required></label><label>预期出口 IP（必填）<input name="expected_exit_ip" placeholder="必须与实际固定出口一致" autocomplete="off" required></label><label>指定 SS 端口（可选）<input type="number" name="listen_port" min="20000" max="39999" inputmode="numeric" placeholder="留空自动分配"></label><label class="check"><input type="checkbox" name="udp"><span>启用 UDP<br><small class="hint">仅 SOCKS5 且供应商明确支持 UDP 时开启；HTTP 不支持 UDP</small></span></label><input type="hidden" name="csrf" value="{csrf}"><button class="btn primary full" type="submit">添加并生成二维码</button></form></div><div class="card pad"><div class="list-head"><h2>节点列表</h2><span class="hint">{count_text} · 第 {current_page}/{page_count} 页</span></div><form method="get" action="/" class="filter-form"><input type="text" name="prefix" value="{html.escape(prefix, quote=True)}" maxlength="64" pattern="[A-Za-z0-9_.-]*" placeholder="按节点 ID 前缀筛选，例如 jp-"><button class="btn small" type="submit">筛选</button>{'<a class="btn small ghost" href="/">清除</a>' if prefix else ''}</form><div class="nodes">{nodes_html}</div>{pager}</div></section>"""
    return layout(content, csrf)


def _agreement(sources: list[dict], key: str) -> str:
    values = [str(source.get(key) or "").strip().upper() for source in sources if source.get("status") == "ok"]
    values = [value for value in values if value]
    if not values:
        return "暂无可比数据"
    best = max(set(values), key=values.count)
    return f"{values.count(best)}/{len(values)} 渠道一致"


def inspection_page(node: dict, observed_ip: str, sources: list[dict], csrf: str) -> str:
    name_raw = str(node.get("name") or "")
    name = html.escape(name_raw)
    expected_raw = str(node.get("expected_exit_ip") or "").strip()
    expected = html.escape(expected_raw or "未设置")
    try:
        matches = bool(expected_raw) and ipaddress.ip_address(expected_raw) == ipaddress.ip_address(observed_ip)
    except ValueError:
        matches = False
    status_text = "出口与预期一致" if matches else ("未设置预期出口" if not expected_raw else "出口与预期不一致")
    status_class = "status-ok" if matches else "status-warn"
    successful = sum(source.get("status") == "ok" for source in sources)
    numeric_ip = str(int(ipaddress.ip_address(observed_ip)))

    headers = []
    provider_urls = {
        "Ping0": "https://ping0.cc/ip/" + urllib.parse.quote(observed_ip, safe=""),
        "IPAPI": "https://api.ipapi.is?q=" + urllib.parse.quote(observed_ip, safe=""),
        "IPWhois": "https://ipwho.is/" + urllib.parse.quote(observed_ip, safe=""),
    }
    for source in sources:
        state = source.get("status")
        ok = state == "ok"
        channel = str(source.get("channel", "查询渠道"))
        label = html.escape(channel)
        if channel in provider_urls:
            label = f'<a href="{html.escape(provider_urls[channel], quote=True)}" target="_blank" rel="noopener noreferrer">{label} ↗</a>'
        headers.append(
            f'<th>{label}<span class="source-state{"" if ok else " off"}">'
            f'{"已返回" if ok else "点击品牌复核"}</span></th>'
        )

    def cell(source: dict, key: str) -> str:
        if source.get("status") != "ok":
            return '<span class="muted-value">暂时不可用</span>'
        value = str(source.get(key) or "").strip()
        return html.escape(value) if value else '<span class="muted-value">—</span>'

    fields = [
        ("IP 地址", "ip"),
        ("IP 位置", "location"),
        ("ASN", "asn"),
        ("ASN 所有者", "asn_owner"),
        ("企业", "company"),
        ("经度", "longitude"),
        ("纬度", "latitude"),
        ("IP 类型", "ip_type"),
        ("风控值", "risk"),
        ("原生 IP", "native"),
        ("IP 地址（数字）", "numeric_ip"),
        ("共享人数", "shared"),
    ]
    for source in sources:
        source["ip"] = observed_ip
        source["numeric_ip"] = numeric_ip
    rows = "".join(
        f'<tr><td>{label}</td>{"".join(f"<td>{cell(source, key)}</td>" for source in sources)}</tr>'
        for label, key in fields
    )

    signals = []
    scenes = []
    for source in sources:
        if source.get("status") != "ok":
            continue
        signals.extend(str(value) for value in source.get("signals") or [] if value)
        scenes.extend(item for item in source.get("scenarios") or [] if isinstance(item, dict))
    signal_html = "".join(f'<span class="signal-chip">{html.escape(value)}</span>' for value in signals)
    if not signal_html:
        signal_html = '<span class="muted-value">暂无额外风险信号</span>'
    scene_html = "".join(
        f'<span class="scene-chip"><strong>{html.escape(str(item.get("name") or "场景"))}</strong>{html.escape(str(item.get("advice") or "仅供参考"))}</span>'
        for item in scenes
    )
    if not scene_html:
        scene_html = '<span class="muted-value">暂无场景建议</span>'

    content = f"""<a class="back" href="/">← 返回节点列表</a>
    <section class="card inspect-hero"><div><div class="subtitle">{name} · 当前出口 IP</div><div class="inspect-ip mono">{html.escape(observed_ip)}</div><div class="inspect-status"><span class="pill {status_class}">{status_text}</span><span class="pill">预期：{expected}</span></div></div><div class="inspect-actions"><form method="post" action="/health"><input type="hidden" name="csrf" value="{html.escape(csrf, quote=True)}"><input type="hidden" name="name" value="{html.escape(name_raw, quote=True)}"><button class="btn primary" type="submit">重新检测</button></form><a class="btn ghost" href="/">完成</a></div></section>
    <section class="summary-grid"><div class="card summary"><span>查询渠道</span><strong>{successful}/{len(sources)} 自动返回</strong></div><div class="card summary"><span>国家/地区交叉验证</span><strong>{html.escape(_agreement(sources, "country_code"))}</strong></div><div class="card summary"><span>ASN 交叉验证</span><strong>{html.escape(_agreement(sources, "asn"))}</strong></div></section>
    <section class="card"><div class="pad"><h2>多渠道查询结果</h2><div class="hint">同一字段在不同数据库中可能存在差异。</div></div><div class="table-wrap"><table class="inspect-table"><thead><tr><th>字段</th>{''.join(headers)}</tr></thead><tbody>{rows}</tbody></table></div></section>
    <section class="signal-grid"><div class="card pad"><h2>风险信号</h2><div class="chip-list">{signal_html}</div></div><div class="card pad"><h2>适用场景</h2><div class="chip-list">{scene_html}</div></div></section>
    <p class="inspect-note">结果已缓存 10 分钟。IP 类型、风险、共享人数和适用场景来自第三方数据库估算，只适合作为交叉参考。Ping0 自动查询受限时，可点击品牌名打开对应 IP 的官网结果。</p>"""
    rendered = layout(content, csrf, title="出口检测结果")
    return rendered


def edit_page(node: dict, csrf: str) -> str:
    name = html.escape(str(node["name"]))
    host = html.escape(str(node["upstream_host"]), quote=True)
    expected = html.escape(str(node.get("expected_exit_ip") or ""), quote=True)
    checked = " checked" if node.get("udp") else ""
    upstream_type = node.get("upstream_type", "socks")
    socks_selected = " selected" if upstream_type == "socks" else ""
    http_selected = " selected" if upstream_type == "http" else ""
    content = f"""<a class="back" href="/">← 返回节点列表</a><section class="card pad"><h2>更新 {name} 的上游</h2><p class="hint">SS 端口和二维码保持不变。用户名和密码需要重新输入。</p><form method="post" action="/update" class="form-grid"><input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="name" value="{name}"><label>上游类型<select name="upstream_type"><option value="socks"{socks_selected}>SOCKS5</option><option value="http"{http_selected}>HTTP</option></select></label><div class="row2"><label>上游 IP 或域名<input name="upstream_host" value="{host}" required></label><label>端口<input type="number" name="upstream_port" value="{int(node['upstream_port'])}" min="1" max="65535" required></label></div><label>上游用户名<input name="upstream_username" autocomplete="off"></label><label>新的上游密码<input type="password" name="upstream_password" autocomplete="new-password" maxlength="255" required></label><label>预期出口 IP（必填）<input name="expected_exit_ip" value="{expected}" required></label><label class="check"><input type="checkbox" name="udp"{checked}><span>启用 UDP<br><small class="hint">仅 SOCKS5 且供应商明确支持 UDP 时开启；HTTP 不支持 UDP</small></span></label><button class="btn primary" type="submit">保存更新</button></form></section>"""
    return layout(content, csrf, title="更新节点")


def remark_page(node: dict, csrf: str, return_page: int = 1, return_prefix: str = "") -> str:
    name_raw = str(node["name"])
    name = html.escape(name_raw)
    remark = html.escape(str(node.get("remark") or ""), quote=True)
    return_page = max(1, return_page)
    return_prefix = normalized_prefix(return_prefix)
    back_query = urllib.parse.urlencode(
        {key: value for key, value in {"page": return_page, "prefix": return_prefix}.items() if value}
    )
    back_href = "/?" + back_query
    content = f"""<a class="back" href="{html.escape(back_href, quote=True)}">← 返回节点列表</a><section class="card pad"><h2>修改 {name} 的备注</h2><p class="hint">备注可以使用中文，仅用于管理页面显示；节点端口、密码和二维码都不会改变。</p><form method="post" action="/remark" class="form-grid"><input type="hidden" name="csrf" value="{csrf}"><input type="hidden" name="name" value="{name}"><input type="hidden" name="page" value="{return_page}"><input type="hidden" name="prefix" value="{html.escape(return_prefix, quote=True)}"><label>中文备注<input type="text" name="remark" value="{remark}" maxlength="80" placeholder="例如：日本东京 · 店铺 A" autofocus></label><span class="hint">最多 80 个字符；清空后将恢复显示节点 ID。</span><button class="btn primary" type="submit">保存备注</button></form></section>"""
    return layout(content, csrf, title="修改节点备注")


def password_page(csrf: str, error: str = "") -> str:
    alert = f'<div class="flash error">{html.escape(error)}</div>' if error else ""
    content = f"""<a class="back" href="/">← 返回节点列表</a><section class="card pad"><h2>修改管理员密码</h2>{alert}<form method="post" action="/password" class="form-grid"><input type="hidden" name="csrf" value="{csrf}"><label>当前密码<input type="password" name="current" autocomplete="current-password" required></label><label>新密码<input type="password" name="password" minlength="12" maxlength="128" autocomplete="new-password" required></label><label>再次输入<input type="password" name="confirm" minlength="12" maxlength="128" autocomplete="new-password" required></label><button class="btn primary" type="submit">修改并退出所有会话</button></form></section>"""
    return layout(content, csrf, title="安全设置")


def qr_page(
    name: str, csrf: str, uri: str, stable_uri: str, clash_url: str,
    hy2_uri: str = "", hy2_clash_url: str = "",
) -> str:
    escaped = html.escape(name)
    quoted = urllib.parse.quote(name, safe="")
    safe_uri = html.escape(uri, quote=True)
    safe_stable_uri = html.escape(stable_uri, quote=True)
    safe_clash_url = html.escape(clash_url, quote=True)
    hy2_html = hy2_section(name, hy2_uri, hy2_clash_url, "hk")
    content = f"""<a class="back" href="/">← 返回节点列表</a><section class="card pad qr-wrap"><h2>{escaped}</h2><h3>稳定入口 · 443/TLS</h3><p class="hint">推荐 Shadowrocket 等兼容客户端使用。所有节点共享 HTTPS 端口，但仍按各自密码绑定固定出口。</p><img class="qr" src="/stable-qr/{quoted}.png" alt="{escaped} 稳定入口二维码"><div class="uri-panel"><h3>稳定 Trojan URL</h3><p class="hint">不能扫码时，复制此链接导入。它通过 443/TLS + WebSocket 连接。</p><div class="uri-field"><input type="text" value="{safe_stable_uri}" readonly aria-label="稳定 Trojan URL"><div class="uri-actions"><a class="btn primary" href="{safe_stable_uri}">直接打开兼容客户端</a></div></div></div><div class="uri-panel"><h3>Clash 配置 URL（安卓）</h3><p class="hint">适用于只接受 http(s) Clash 配置文件的客户端。该配置也已切换到稳定 443 入口。</p><div class="uri-field"><input type="text" value="{safe_clash_url}" readonly aria-label="Clash 配置 URL"><div class="uri-actions"><a class="btn primary" href="{safe_clash_url}">检查配置地址</a></div></div><p class="hint">一个配置地址只包含当前这一个节点。</p></div>{hy2_html}<div class="uri-panel"><h3>旧 Shadowsocks 入口（备用）</h3><p class="hint">旧高位端口暂时保留，仅用于回退。</p><img class="qr" src="/qr/{quoted}.png" alt="{escaped} Shadowsocks 备用二维码"><div class="uri-field"><input type="text" value="{safe_uri}" readonly aria-label="Shadowsocks 备用 URL"><div class="uri-actions"><a class="btn ghost" href="{safe_uri}">打开旧入口</a></div></div></div><p class="hint">二维码和 URL 均包含节点凭据，请勿公开分享。</p></section>"""
    return layout(content, csrf, title="稳定入口 / 备用入口")


class PanelServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 32


class Handler(BaseHTTPRequestHandler):
    server_version = "NodePanel"
    sys_version = ""

    def is_public(self) -> bool:
        return self.headers.get("X-Panel-Public", "") == "1"

    def cookie_secure(self) -> str:
        """Require Secure cookies publicly, but allow loopback SSH tunnels over HTTP."""
        return "; Secure" if self.is_public() else ""

    def remote_ip(self) -> str:
        candidate = self.headers.get("X-Real-IP", "") if self.is_public() else self.client_address[0]
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            return self.client_address[0]

    def cookies(self) -> SimpleCookie:
        parsed = SimpleCookie()
        try:
            parsed.load(self.headers.get("Cookie", ""))
        except Exception:
            pass
        return parsed

    def session(self) -> str | None:
        morsel = self.cookies().get(SESSION_COOKIE)
        if morsel and verify_session(morsel.value):
            return morsel.value
        return None

    def standard_headers(self, content_type: str, length: int) -> None:
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        if not self.is_public():
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header(
            "Content-Security-Policy",
            (speed_csp() if urllib.parse.urlsplit(self.path).path.startswith("/speed/") else "")
            + "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
        )

    def html(self, body: str, status: int = 200, cookies: list[str] | None = None) -> None:
        encoded = body.encode("utf-8")
        self.send_response(status)
        self.standard_headers("text/html; charset=utf-8", len(encoded))
        for cookie in cookies or []:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(encoded)

    def data(self, body: bytes, content_type: str, status: int = 200) -> None:
        self.send_response(status)
        self.standard_headers(content_type, len(body))
        self.end_headers()
        self.wfile.write(body)

    def send_json(self, value: dict, status: int = 200) -> None:
        self.data(
            json.dumps(value, ensure_ascii=False).encode("utf-8"),
            "application/json; charset=utf-8",
            status=status,
        )

    def redirect(self, location: str, cookies: list[str] | None = None) -> None:
        self.send_response(HTTPStatus.SEE_OTHER)
        self.send_header("Location", location)
        self.send_header("Cache-Control", "no-store")
        for cookie in cookies or []:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()

    def flash_redirect(self, kind: str, message: str, location: str = "/") -> None:
        cookie = f"{FLASH_COOKIE}={flash_value(kind, message)}; Path=/; Max-Age=45; HttpOnly{self.cookie_secure()}; SameSite=Strict"
        self.redirect(location, [cookie])

    def require_session(self) -> str | None:
        token = self.session()
        if token:
            return token
        self.redirect("/login")
        return None

    def form(self) -> dict[str, str]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as exc:
            raise PanelError("无效请求长度") from exc
        if not 0 <= length <= MAX_BODY:
            raise PanelError("请求内容过大")
        raw = self.rfile.read(length).decode("utf-8")
        parsed = urllib.parse.parse_qs(raw, keep_blank_values=True, max_num_fields=32)
        return {key: values[-1] for key, values in parsed.items()}

    def valid_origin(self) -> bool:
        origin = self.headers.get("Origin", "").rstrip("/")
        referer = self.headers.get("Referer", "")
        if self.is_public():
            if origin:
                return origin == PUBLIC_ORIGIN
            if referer:
                return referer.startswith(PUBLIC_ORIGIN + "/")
            # Some privacy-focused browsers omit both headers on same-origin
            # form posts. Sec-Fetch-Site still distinguishes a genuine
            # same-origin submission from a cross-site login or mutation.
            expected_host = urllib.parse.urlsplit(PUBLIC_ORIGIN).netloc
            request_host = self.headers.get("Host", "").split(":", 1)[0]
            return (
                self.headers.get("Sec-Fetch-Site", "") == "same-origin"
                and request_host == expected_host
            )

        # A direct request can only reach this service through its loopback
        # listener (normally an authenticated SSH tunnel).  Public Nginx
        # requests are handled by the strict branch above.  Trust the actual
        # peer address here instead of browser Origin values, which local
        # proxy/extension software may rewrite to null or a non-HTTP scheme.
        try:
            return ipaddress.ip_address(self.client_address[0]).is_loopback
        except (AttributeError, IndexError, ValueError):
            return False

    def require_csrf(self, form: dict[str, str], session: str) -> bool:
        return self.valid_origin() and hmac.compare_digest(form.get("csrf", ""), csrf_token(session))

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        server_id = urllib.parse.parse_qs(parsed.query).get("server_id", ["hk"])[-1]
        try:
            requested_page = max(1, int(urllib.parse.parse_qs(parsed.query).get("page", ["1"])[-1]))
        except (TypeError, ValueError):
            requested_page = 1
        requested_prefix = normalized_prefix(
            urllib.parse.parse_qs(parsed.query).get("prefix", [""])[-1]
        )
        if path == "/healthz":
            self.data(b"ok\n", "text/plain; charset=utf-8")
            return
        if path.startswith("/clash-hy2/"):
            match = re.fullmatch(
                r"/clash-hy2/([A-Za-z0-9][A-Za-z0-9_.-]{0,63})/([0-9a-f]{40})\.yaml",
                path,
            )
            if not match or server_id != "hk":
                self.data(b"not found\n", "text/plain; charset=utf-8", status=404)
                return
            name, token = match.groups()
            try:
                result = call_helper("hy2_clash", {"name": name, "token": token})
                content = result.get("content", "")
                if not isinstance(content, str) or not content.startswith("mixed-port:") or len(content) > 65536:
                    raise PanelError("invalid Hysteria2 configuration")
            except PanelError:
                self.data(b"not found\n", "text/plain; charset=utf-8", status=404)
                return
            self.data(content.encode("utf-8"), "application/yaml; charset=utf-8")
            return
        if path.startswith("/clash/"):
            match = re.fullmatch(
                r"/clash/([A-Za-z0-9][A-Za-z0-9_.-]{0,63})/([0-9a-f]{40})\.yaml",
                path,
            )
            if not match:
                self.data(b"not found\n", "text/plain; charset=utf-8", status=404)
                return
            name, token = match.groups()
            try:
                result = call_helper("clash", {"name": name, "token": token})
                content = result.get("content", "")
                if not isinstance(content, str) or not content.startswith("mixed-port:") or len(content) > 65536:
                    raise PanelError("invalid Clash configuration")
            except PanelError:
                self.data(b"not found\n", "text/plain; charset=utf-8", status=404)
                return
            self.data(content.encode("utf-8"), "application/yaml; charset=utf-8")
            return
        if path == "/robots.txt":
            self.data(b"User-agent: *\nDisallow: /\n", "text/plain; charset=utf-8")
            return
        if path == "/favicon.ico":
            self.data(b"", "image/x-icon", status=204)
            return
        if not AUTH_FILE.exists():
            if self.is_public():
                self.html(public_setup_required(), status=503)
            elif path in {"/", "/setup"}:
                self.html(setup_page())
            else:
                self.html(setup_page(), status=404)
            return
        if path == "/setup":
            self.redirect("/login")
            return
        if path == "/login":
            if self.session():
                self.redirect("/")
            else:
                self.html(login_page())
            return
        session = self.require_session()
        if not session:
            return
        csrf = csrf_token(session)
        try:
            if path.startswith("/speed/status/"):
                ident = path[len("/speed/status/") :]
                try:
                    if server_id != "hk":
                        raise ValueError("invalid speed scope")
                    owner = hashlib.sha256(session.encode()).hexdigest()
                    job = SPEED_JOBS.get(owner, ident)
                except ValueError:
                    self.send_json({"error": "测速任务不存在或已过期"}, status=404)
                    return
                self.send_json(job)
                return
            if path.startswith("/speed/"):
                name = urllib.parse.unquote(path[len("/speed/") :])
                if server_id != "hk" or not NAME_RE.fullmatch(name):
                    raise PanelError("无效测速范围")
                names = {item["name"] for item in call_helper("list")["nodes"]}
                if name not in names:
                    raise PanelError("节点不存在")
                self.html(layout(speed_content(name, "hk", csrf), csrf, title="固定出口测速"))
                return
            if path == "/":
                nodes = call_helper("list")["nodes"]
                status = call_helper("status")
                flash = None
                morsel = self.cookies().get(FLASH_COOKIE)
                clear = []
                if morsel:
                    flash = read_flash(morsel.value)
                    clear.append(
                        f"{FLASH_COOKIE}=; Path=/; Max-Age=0; HttpOnly{self.cookie_secure()}; SameSite=Strict"
                    )
                self.html(
                    dashboard(nodes, status, csrf, flash, requested_page, requested_prefix),
                    cookies=clear,
                )
                return
            if path == "/password":
                self.html(password_page(csrf))
                return
            if path.startswith("/edit/"):
                name = urllib.parse.unquote(path[len("/edit/") :])
                if not NAME_RE.fullmatch(name):
                    raise PanelError("无效节点名称")
                nodes = call_helper("list")["nodes"]
                node = next((item for item in nodes if item["name"] == name), None)
                if not node:
                    raise PanelError("节点不存在")
                self.html(edit_page(node, csrf))
                return
            if path.startswith("/remark/"):
                name = urllib.parse.unquote(path[len("/remark/") :])
                if not NAME_RE.fullmatch(name):
                    raise PanelError("无效节点名称")
                nodes = call_helper("list")["nodes"]
                node = next((item for item in nodes if item["name"] == name), None)
                if not node:
                    raise PanelError("节点不存在")
                self.html(remark_page(node, csrf, requested_page, requested_prefix))
                return
            if path.startswith("/qr/") and path.endswith(".png"):
                name = urllib.parse.unquote(path[len("/qr/") : -len(".png")])
                if not NAME_RE.fullmatch(name):
                    raise PanelError("无效节点名称")
                png = call_helper("qr", {"name": name}, binary=True)
                self.data(png, "image/png")
                return
            if path.startswith("/stable-qr/") and path.endswith(".png"):
                name = urllib.parse.unquote(path[len("/stable-qr/") : -len(".png")])
                if not NAME_RE.fullmatch(name):
                    raise PanelError("无效节点名称")
                png = call_helper("stable_qr", {"name": name}, binary=True)
                self.data(png, "image/png")
                return
            if path.startswith("/hy2-qr/") and path.endswith(".png"):
                name = urllib.parse.unquote(path[len("/hy2-qr/") : -len(".png")])
                if server_id != "hk" or not NAME_RE.fullmatch(name):
                    raise PanelError("无效节点名称或服务器范围")
                png = call_helper("hy2_qr", {"name": name}, binary=True)
                self.data(png, "image/png")
                return
            if path.startswith("/qr/"):
                name = urllib.parse.unquote(path[len("/qr/") :])
                if not NAME_RE.fullmatch(name):
                    raise PanelError("无效节点名称")
                names = {item["name"] for item in call_helper("list")["nodes"]}
                if name not in names:
                    raise PanelError("节点不存在")
                uri_result = call_helper("uri", {"name": name})
                uri = uri_result.get("uri", "")
                if not isinstance(uri, str) or not uri.startswith("ss://") or len(uri) > 4096:
                    raise PanelError("节点 URL 不可用")
                stable_uri = uri_result.get("stable_uri", "")
                if (
                    not isinstance(stable_uri, str)
                    or not stable_uri.startswith("trojan://")
                    or len(stable_uri) > 4096
                ):
                    raise PanelError("稳定节点 URL 不可用")
                clash_token = uri_result.get("clash_token", "")
                if not isinstance(clash_token, str) or not re.fullmatch(r"[0-9a-f]{40}", clash_token):
                    raise PanelError("Clash 配置 URL 不可用")
                clash_url = (
                    f"{PUBLIC_ORIGIN}/clash/"
                    f"{urllib.parse.quote(name, safe='')}/{clash_token}.yaml"
                )
                hy2_uri = uri_result.get("hy2_uri", "")
                if not isinstance(hy2_uri, str) or (hy2_uri and (
                    not hy2_uri.startswith("hysteria2://") or len(hy2_uri) > 4096
                )):
                    raise PanelError("Hysteria2 URL 不合法")
                hy2_clash_url = (
                    f"{PUBLIC_ORIGIN}/clash-hy2/{urllib.parse.quote(name, safe='')}/"
                    f"{clash_token}.yaml?server_id=hk"
                ) if hy2_uri else ""
                self.html(qr_page(name, csrf, uri, stable_uri, clash_url, hy2_uri, hy2_clash_url))
                return
            self.html(layout('<section class="card pad"><h2>页面不存在</h2></section>', csrf), status=404)
        except PanelError as exc:
            self.html(layout(f'<div class="flash error">{html.escape(str(exc))}</div>', csrf), status=400)

    def do_POST(self) -> None:
        path = urllib.parse.urlsplit(self.path).path
        if not AUTH_FILE.exists():
            if path != "/setup" or self.is_public() or not self.valid_origin():
                self.html(public_setup_required() if self.is_public() else setup_page("初始化请求无效"), status=403)
                return
            try:
                form = self.form()
                if not hmac.compare_digest(form.get("setup_token", ""), SETUP_NONCE):
                    raise PanelError("初始化令牌无效，请刷新页面")
                password = form.get("password", "")
                if len(password) < 12 or len(password) > 128:
                    raise PanelError("密码必须为 12 到 128 个字符")
                if password != form.get("confirm", ""):
                    raise PanelError("两次输入的密码不一致")
                with AUTH_LOCK:
                    if AUTH_FILE.exists():
                        raise PanelError("面板已经初始化")
                    atomic_json(AUTH_FILE, password_record(password))
                self.redirect(PUBLIC_ORIGIN + "/login")
            except PanelError as exc:
                self.html(setup_page(str(exc)), status=400)
            return
        if path == "/login":
            if not self.valid_origin():
                self.html(login_page("登录来源校验失败"), status=403)
                return
            ip = self.remote_ip()
            now = time.time()
            attempts = LOGIN_FAILURES[ip]
            while attempts and attempts[0] < now - 600:
                attempts.popleft()
            if len(attempts) >= 5:
                print(f"LOGIN_RATE_LIMIT ip={ip}", flush=True)
                self.html(login_page("尝试次数过多，请稍后再试"), status=429)
                return
            try:
                form = self.form()
            except PanelError as exc:
                self.html(login_page(str(exc)), status=400)
                return
            acquired = LOGIN_SEMAPHORE.acquire(blocking=False)
            if not acquired:
                self.html(login_page("登录服务繁忙，请稍后再试"), status=429)
                return
            try:
                valid = form.get("username") == "admin" and valid_password(form.get("password", ""))
            finally:
                LOGIN_SEMAPHORE.release()
            if not valid:
                attempts.append(now)
                print(f"LOGIN_FAIL ip={ip}", flush=True)
                self.html(login_page("用户名或密码错误"), status=401)
                return
            LOGIN_FAILURES.pop(ip, None)
            token = issue_session()
            cookie = f"{SESSION_COOKIE}={token}; Path=/; Max-Age={SESSION_AGE}; HttpOnly{self.cookie_secure()}; SameSite=Strict"
            self.redirect("/", [cookie])
            return
        session = self.session()
        if not session:
            self.redirect("/login")
            return
        if path == "/speed/start":
            try:
                form = self.form()
                if not self.require_csrf(form, session):
                    self.send_json({"error": "安全校验失败，请刷新页面后重试"}, status=403)
                    return
                name = form.get("name", "")
                server_id = form.get("server_id", "hk")
                query_scope = urllib.parse.parse_qs(
                    urllib.parse.urlsplit(self.path).query, keep_blank_values=True,
                ).get("server_id", ["hk"])
                if (server_id != "hk" or query_scope != ["hk"] or not NAME_RE.fullmatch(name)
                        or set(form) - {"csrf", "name", "server_id"}):
                    raise PanelError("无效测速范围")
                names = {item["name"] for item in call_helper("list")["nodes"]}
                if name not in names:
                    raise PanelError("节点不存在")
                owner = hashlib.sha256(session.encode()).hexdigest()
                job = SPEED_JOBS.start(
                    owner, "hk", name,
                    lambda: call_helper("speed", {"name": name}, timeout=65)["result"],
                )
            except (PanelError, ValueError):
                self.send_json({"error": "无法开始测速：请确认节点有效且没有正在运行的任务"}, status=400)
                return
            self.send_json(job, status=202)
            return
        try:
            form = self.form()
            if not self.require_csrf(form, session):
                raise PanelError("安全校验失败，请刷新页面后重试")
            if path == "/logout":
                self.redirect(
                    "/login",
                    [
                        f"{SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly{self.cookie_secure()}; SameSite=Strict"
                    ],
                )
                return
            if path in {"/add", "/update"}:
                payload = {
                    "name": form.get("name", ""),
                    "upstream_type": form.get("upstream_type", "socks"),
                    "upstream_host": form.get("upstream_host", ""),
                    "upstream_port": form.get("upstream_port", ""),
                    "upstream_username": form.get("upstream_username", ""),
                    "upstream_password": form.get("upstream_password", ""),
                    "expected_exit_ip": form.get("expected_exit_ip", "").strip(),
                    "udp": form.get("udp") == "on",
                }
                if path == "/add":
                    payload["remark"] = form.get("remark", "").strip()
                    if form.get("listen_port", "").strip():
                        payload["listen_port"] = form["listen_port"].strip()
                result = call_helper("add" if path == "/add" else "update", payload)
                message = "节点已添加并生成独立二维码" if path == "/add" else "上游已更新，原二维码保持不变"
                self.flash_redirect("ok", message)
                return
            if path == "/remark":
                name = form.get("name", "")
                if not NAME_RE.fullmatch(name):
                    raise PanelError("无效节点名称")
                call_helper("remark", {"name": name, "remark": form.get("remark", "").strip()})
                try:
                    return_page = max(1, int(form.get("page", "1")))
                except ValueError:
                    return_page = 1
                return_prefix = normalized_prefix(form.get("prefix", ""))
                return_query = urllib.parse.urlencode(
                    {key: value for key, value in {"page": return_page, "prefix": return_prefix}.items() if value}
                )
                self.flash_redirect("ok", "节点备注已保存", location="/?" + return_query)
                return
            if path == "/health":
                name = form.get("name", "")
                if not NAME_RE.fullmatch(name):
                    raise PanelError("无效节点名称")
                result = call_helper("profile", {"name": name}, timeout=50)
                try:
                    observed_ip = str(ipaddress.ip_address(result["ip"]))
                    ping0_fallback = result.get("ping0_geo") or {}
                    if not isinstance(ping0_fallback, dict):
                        raise ValueError("invalid Ping0 response")
                    encoded_profile = result.get("html", "")
                    if not isinstance(encoded_profile, str) or len(encoded_profile) > 720 * 1024:
                        raise ValueError("invalid profile response")
                    profile_html = (
                        base64.b64decode(encoded_profile, validate=True).decode("utf-8", errors="replace")
                        if encoded_profile
                        else None
                    )
                except (KeyError, TypeError, ValueError) as exc:
                    raise PanelError("出口检测返回了无效结果") from exc
                nodes = call_helper("list")["nodes"]
                node = next((item for item in nodes if item.get("name") == name), None)
                if not node:
                    raise PanelError("节点不存在")
                sources = inspect_ip(observed_ip, profile_html, ping0_fallback)
                self.html(inspection_page(node, observed_ip, sources, csrf_token(session)))
                return
            if path == "/remove":
                name = form.get("name", "")
                if form.get("confirm") != name:
                    raise PanelError("删除确认失败")
                call_helper("remove", {"name": name})
                self.flash_redirect("ok", f"节点 {name} 已删除")
                return
            if path == "/password":
                current = form.get("current", "")
                password = form.get("password", "")
                if not valid_password(current):
                    self.html(password_page(csrf_token(session), "当前密码错误"), status=400)
                    return
                if len(password) < 12 or len(password) > 128:
                    self.html(password_page(csrf_token(session), "新密码必须为 12 到 128 个字符"), status=400)
                    return
                if password != form.get("confirm", ""):
                    self.html(password_page(csrf_token(session), "两次输入的新密码不一致"), status=400)
                    return
                with AUTH_LOCK:
                    atomic_json(AUTH_FILE, password_record(password))
                    rotate_secret()
                self.redirect(
                    "/login",
                    [
                        f"{SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly{self.cookie_secure()}; SameSite=Strict"
                    ],
                )
                return
            raise PanelError("不支持的操作")
        except PanelError as exc:
            self.flash_redirect("error", str(exc), location="/")

    def log_message(self, fmt: str, *args) -> None:
        path = urllib.parse.urlsplit(self.path).path
        if path.startswith("/clash/"):
            path = "/clash/<redacted>"
        elif path.startswith("/clash-hy2/"):
            path = "/clash-hy2/<redacted>"
        print(f"HTTP ip={self.remote_ip()} method={self.command} path={path} status={args[1] if len(args) > 1 else '-'}", flush=True)


def main() -> None:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(DATA_DIR, 0o700)
    server = PanelServer((HOST, PORT), Handler)
    print(f"node-panel listening on {HOST}:{PORT}", flush=True)
    server.serve_forever(poll_interval=0.5)


if __name__ == "__main__":
    main()
