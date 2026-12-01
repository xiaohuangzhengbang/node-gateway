#!/usr/bin/env python3
"""Bounded, read-only server-egress measurement through one existing node.

``measure(node, upstream_connect, health_ip)`` never changes the node or chooses
another route. The injected gateway callables must honor their timeout argument
(the gateway implementations use absolute socket deadlines). This module also
resets every socket operation to its remaining absolute deadline.

Payload is counted and discarded in at most 32 KiB reads; it is never retained,
logged or written to disk. Duration and TTFB include upstream connection/TLS and
are measured from the start of the download phase. Mbps is decimal megabits per
second, only populated when both expected-exit checks pass. A partial result is
not a successful full-size test even when its exit was verified.

The only OS write is the fixed nonblocking flock file, shared by all nodes.
No exception text, node name, upstream address or credentials enter the result.
"""

from __future__ import annotations

import errno
import ipaddress
import os
import re
import ssl
import time

try:
    import fcntl
except ImportError:  # Linux production only; other hosts fail closed.
    fcntl = None


HOST = "speed.cloudflare.com"
PATH = "/__down?bytes=5000000"
BYTE_LIMIT = 5_000_000
TOTAL_SECONDS = 35.0
DOWNLOAD_SECONDS = 15.0
HEALTH_SECONDS = 8.0
READ_SIZE = 32_768
LOCK_PATH = "/run/lock/nodegw-speed.lock"
SCOPE = "server-egress-not-client-last-mile"

_TOKEN = rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+"
_QUOTED = rb'"(?:[\t !#-\[\]-~\x80-\xff]|\\[\t -~\x80-\xff])*"'
_CHUNK_LINE = re.compile(
    rb"([0-9A-Fa-f]+)(?:[ \t]*;[ \t]*" + _TOKEN
    + rb"(?:[ \t]*=[ \t]*(?:" + _TOKEN + rb"|" + _QUOTED + rb"))?)*[ \t]*"
)
_REQUEST = (
    f"GET {PATH} HTTP/1.1\r\nHost: {HOST}\r\n"
    "Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
).encode("ascii")


class _ProbeFailure(Exception):
    """An internal, fixed safe error code, never a remote exception message."""


def _remaining(deadline: float) -> float:
    value = deadline - time.monotonic()
    if value <= 0:
        raise TimeoutError
    return value


class _Stream:
    def __init__(self, sock, deadline: float, started: float, result: dict):
        self.sock = sock
        self.deadline = deadline
        self.started = started
        self.result = result

    def receive(self, size: int) -> bytes:
        self.sock.settimeout(_remaining(self.deadline))
        data = self.sock.recv(min(size, READ_SIZE))
        if data and self.result["ttfb_seconds"] is None:
            self.result["ttfb_seconds"] = time.monotonic() - self.started
        return data

    def line(self, limit: int, error: str) -> bytes:
        # Deliberately avoid body prefetch while reading untrusted framing. This
        # also makes an over-limit Content-Length fail before any payload read.
        value = bytearray()
        while len(value) <= limit:
            data = self.receive(1)
            if not data:
                raise _ProbeFailure(error)
            value.extend(data)
            if data == b"\n":
                if not value.endswith(b"\r\n"):
                    raise _ProbeFailure(error)
                return bytes(value[:-2])
        raise _ProbeFailure(error)

    def payload(self, size: int) -> None:
        while size:
            data = self.receive(min(size, READ_SIZE))
            if not data:
                raise _ProbeFailure("body_truncated")
            size -= len(data)
            self.result["actual_bytes"] += len(data)


def _field(line: bytes, error: str) -> tuple[bytes, bytes]:
    if b":" not in line:
        raise _ProbeFailure(error)
    key, value = line.split(b":", 1)
    if not re.fullmatch(_TOKEN, key):
        raise _ProbeFailure(error)
    if any(character < 32 and character != 9 or character == 127 for character in value):
        raise _ProbeFailure(error)
    return key.lower(), value.strip(b" \t")


def _read_headers(stream: _Stream) -> dict[bytes, list[bytes]]:
    status = stream.line(4096, "malformed_http_headers")
    match = re.fullmatch(rb"HTTP/1\.[01] ([0-9]{3})(?: [\x20-\x7e\x80-\xff]*)?", status)
    if not match:
        raise _ProbeFailure("malformed_http_headers")
    if match.group(1) != b"200":
        raise _ProbeFailure("http_status_not_200")
    fields: dict[bytes, list[bytes]] = {}
    total = len(status) + 2
    while True:
        line = stream.line(min(4096, 16384 - total), "malformed_http_headers")
        total += len(line) + 2
        if total > 16384:
            raise _ProbeFailure("malformed_http_headers")
        if not line:
            return fields
        key, value = _field(line, "malformed_http_headers")
        fields.setdefault(key, []).append(value)


def _chunked(stream: _Stream, result: dict) -> None:
    framing_bytes = 0
    for _ in range(4096):
        line = stream.line(1024, "malformed_chunked")
        framing_bytes += len(line) + 2
        if framing_bytes > 65536:
            raise _ProbeFailure("malformed_chunked")
        match = _CHUNK_LINE.fullmatch(line)
        if not match:
            raise _ProbeFailure("malformed_chunked")
        size = int(match.group(1), 16)
        if size == 0:
            trailer_bytes = 0
            while True:
                trailer = stream.line(4096, "malformed_chunked")
                trailer_bytes += len(trailer) + 2
                if trailer_bytes > 8192:
                    raise _ProbeFailure("malformed_chunked")
                if not trailer:
                    return
                key, _value = _field(trailer, "malformed_chunked")
                if key in {b"content-length", b"transfer-encoding", b"content-encoding", b"host"}:
                    raise _ProbeFailure("malformed_chunked")
        if size > BYTE_LIMIT - result["actual_bytes"]:
            raise _ProbeFailure("body_limit_exceeded")
        stream.payload(size)
        if stream.receive(1) != b"\r" or stream.receive(1) != b"\n":
            raise _ProbeFailure("malformed_chunked")
    raise _ProbeFailure("malformed_chunked")


def _body(stream: _Stream, result: dict) -> None:
    fields = _read_headers(stream)
    lengths = fields.get(b"content-length", [])
    transfers = fields.get(b"transfer-encoding", [])
    encodings = fields.get(b"content-encoding", [])
    if len(lengths) > 1 or len(transfers) > 1 or lengths and transfers:
        raise _ProbeFailure("conflicting_message_framing")
    if encodings and (len(encodings) != 1 or encodings[0].lower() != b"identity"):
        raise _ProbeFailure("unsupported_content_encoding")
    if transfers:
        if transfers[0].lower() != b"chunked":
            raise _ProbeFailure("unsupported_transfer_encoding")
        _chunked(stream, result)
    elif lengths:
        value = lengths[0]
        if not re.fullmatch(rb"[0-9]+", value):
            raise _ProbeFailure("invalid_content_length")
        if len(value) > 12 or int(value) > BYTE_LIMIT:
            raise _ProbeFailure("body_limit_exceeded")
        stream.payload(int(value))
    else:
        raise _ProbeFailure("missing_message_framing")
    if result["actual_bytes"] != BYTE_LIMIT:
        raise _ProbeFailure("incomplete_download")


def _download(node: dict, upstream_connect, deadline: float, result: dict) -> bool:
    started = time.monotonic()
    raw = None
    tls = None
    phase = "upstream_connect_failed"
    try:
        raw = upstream_connect(node, HOST, 443, timeout=_remaining(deadline))
        phase = "tls_handshake_failed"
        context = ssl.create_default_context()
        raw.settimeout(_remaining(deadline))
        tls = context.wrap_socket(raw, server_hostname=HOST)
        phase = "download_io_failed"
        tls.settimeout(_remaining(deadline))
        tls.sendall(_REQUEST)
        _body(_Stream(tls, deadline, started, result), result)
        _remaining(deadline)
        return True
    except _ProbeFailure as exc:
        result["errors"].append(exc.args[0])
    except ssl.SSLCertVerificationError:
        result["errors"].append("tls_verification_failed")
    except TimeoutError:
        result["errors"].append("download_timeout")
    except Exception:
        # Never serialize exception text: SOCKS/HTTP errors may contain secrets.
        result["errors"].append(phase)
    finally:
        result["duration_seconds"] = max(0.0, time.monotonic() - started)
        for sock in (tls, raw):
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
    return False


def _acquire_lock() -> tuple[int | None, str]:
    if fcntl is None:
        return None, "lock_unavailable"
    fd = None
    try:
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(LOCK_PATH, flags, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd, ""
    except OSError as exc:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                return None, "lock_unavailable"
        if isinstance(exc, BlockingIOError) or exc.errno in {errno.EAGAIN, errno.EACCES}:
            return None, "lock_busy"
        return None, "lock_unavailable"


def _exit_check(node: dict, health_ip, deadline: float, phase: str, result: dict) -> str:
    try:
        observed = health_ip(node, timeout=min(HEALTH_SECONDS, _remaining(deadline)))
        # Only parsed literal IP addresses may enter safe result fields.
        if "%" in str(observed):
            raise ValueError
        observed = str(ipaddress.ip_address(str(observed).strip()))
        _remaining(deadline)
        return observed
    except Exception:
        result["errors"].append(phase + "_exit_check_failed")
        return ""


def _finish(result: dict, started: float, deadline: float) -> dict:
    now = time.monotonic()
    if now > deadline and "total_deadline_exceeded" not in result["errors"]:
        result["errors"].append("total_deadline_exceeded")
        result["status"] = "failed"
        result["verified"] = False
    duration = result["duration_seconds"]
    if result["verified"] and result["actual_bytes"] and duration > 0:
        result["mbps"] = round(result["actual_bytes"] * 8 / duration / 1_000_000, 3)
    result["duration_seconds"] = round(duration, 6)
    if result["ttfb_seconds"] is not None:
        result["ttfb_seconds"] = round(result["ttfb_seconds"], 6)
    result["total_duration_seconds"] = round(max(0.0, now - started), 6)
    return result


def measure(node: dict, upstream_connect, health_ip) -> dict:
    """Measure one existing node, never route-fallback or mutate its state.

    The fixed-size request is download-only. ``completed`` requires a complete
    5,000,000-byte framed HTTP 200 response and matching expected IP both before
    and after. ``partial`` retains actual bytes, but only if both IP checks pass;
    any missing/mismatching after-check forces ``failed`` and no Mbps value.
    """
    started = time.monotonic()
    deadline = started + TOTAL_SECONDS
    result = {
        "status": "failed",
        "actual_bytes": 0,
        "duration_seconds": 0.0,
        "total_duration_seconds": 0.0,
        "mbps": None,
        "ttfb_seconds": None,
        "expected_exit_ip": "",
        "before_exit_ip": "",
        "after_exit_ip": "",
        "verified": False,
        "errors": [],
        "scope": SCOPE,
    }
    expected = str(node.get("expected_exit_ip") or "").strip()
    if not expected:
        result["errors"].append("missing_expected_exit_ip")
        return _finish(result, started, deadline)
    try:
        if "%" in expected:
            raise ValueError
        result["expected_exit_ip"] = str(ipaddress.ip_address(expected))
    except ValueError:
        result["errors"].append("invalid_expected_exit_ip")
        return _finish(result, started, deadline)
    if node.get("lifecycle_status", "active") not in {"active", "unknown_expiry"}:
        result["errors"].append("node_quarantined")
        return _finish(result, started, deadline)
    if node.get("upstream_type", "socks") not in {"socks", "http", "direct"}:
        result["errors"].append("unsupported_upstream_type")
        return _finish(result, started, deadline)
    fd, error = _acquire_lock()
    if error:
        result["status"] = "busy" if error == "lock_busy" else "failed"
        result["errors"].append(error)
        return _finish(result, started, deadline)
    try:
        before = _exit_check(node, health_ip, deadline, "before", result)
        result["before_exit_ip"] = before
        if not before:
            return _finish(result, started, deadline)
        if before != result["expected_exit_ip"]:
            result["errors"].append("before_exit_mismatch")
            return _finish(result, started, deadline)

        # Reserve a health-check window even after a slow/partial download.
        download_deadline = min(time.monotonic() + DOWNLOAD_SECONDS, deadline - HEALTH_SECONDS)
        complete = _download(node, upstream_connect, download_deadline, result)
        after = _exit_check(node, health_ip, deadline, "after", result)
        result["after_exit_ip"] = after
        if after and after != result["expected_exit_ip"]:
            result["errors"].append("after_exit_mismatch")
        result["verified"] = before == after == result["expected_exit_ip"]
        if result["verified"]:
            result["status"] = "completed" if complete else ("partial" if result["actual_bytes"] else "failed")
        return _finish(result, started, deadline)
    finally:
        release_failed = False
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            release_failed = True
        try:
            os.close(fd)
        except OSError:
            release_failed = True
        if release_failed:
            result["errors"].append("lock_release_failed")
            result["status"] = "failed"
            result["mbps"] = None
