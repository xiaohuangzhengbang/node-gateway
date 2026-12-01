#!/usr/bin/env python3
"""Root-only HK certificate-cache transaction; never logs command output or keys."""

from __future__ import annotations

import contextlib
import hmac
import json
import os
from pathlib import Path
import re
import ssl
import stat
import subprocess
import tempfile
import time


SETTINGS = Path("/etc/node-gateway/settings.json")
LE_LIVE = Path("/etc/letsencrypt/live")
_DNS_NAME = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.IGNORECASE | re.ASCII)
DESTINATION = Path("/etc/sing-box/tls")
CONFIG = Path("/etc/sing-box/hysteria2.json")
LOCK = Path("/run/lock/nodegw.lock")
OPENSSL = "/usr/bin/openssl"
SINGBOX = "/usr/bin/sing-box"
SYSTEMCTL = "/usr/bin/systemctl"
SERVICE = "nodegw-hysteria2.service"


class SyncError(RuntimeError):
    """Only fixed, non-sensitive operational error codes leave this module."""


def _certificate_source() -> tuple[str, Path]:
    try:
        data = json.loads(SETTINGS.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise SyncError("CERT_SETTINGS_INVALID") from None
    host = data.get("public_host") if isinstance(data, dict) else None
    if not isinstance(host, str) or len(host) > 253 or not _DNS_NAME.fullmatch(host):
        raise SyncError("CERT_SETTINGS_INVALID")
    return host.lower(), LE_LIVE / host.lower()


def _root_group() -> int:
    if not hasattr(os, "geteuid") or os.geteuid() != 0:
        raise SyncError("ROOT_REQUIRED")
    import grp
    try:
        return grp.getgrnam("sing-box").gr_gid
    except KeyError:
        raise SyncError("SINGBOX_GROUP_MISSING") from None


def _trusted_metadata(info, *, directory: bool) -> None:
    expected_type = stat.S_ISDIR if directory else stat.S_ISREG
    if not expected_type(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) & 0o022:
        raise SyncError("UNTRUSTED_CACHE_PATH")


@contextlib.contextmanager
def _locked():
    import fcntl
    fd = os.open(LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        _trusted_metadata(os.fstat(fd), directory=False)
        deadline = time.monotonic() + 10
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise SyncError("GATEWAY_LOCK_BUSY") from None
                time.sleep(0.1)
        try:
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    finally:
        os.close(fd)


def _prepare_destination(gid: int) -> None:
    _trusted_metadata(DESTINATION.parent.lstat(), directory=True)
    DESTINATION.mkdir(mode=0o750, exist_ok=True)
    _trusted_metadata(DESTINATION.lstat(), directory=True)
    os.chown(DESTINATION, 0, gid)
    os.chmod(DESTINATION, 0o750)


def _read_source(path: Path, limit: int) -> bytes:
    info = path.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != 0:
        raise SyncError("UNTRUSTED_CERT_SOURCE")
    with path.open("rb") as handle:
        value = handle.read(limit + 1)
    if not value or len(value) > limit:
        raise SyncError("CERT_SOURCE_SIZE_INVALID")
    return value


def _check_existing_file(path: Path) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        _trusted_metadata(os.fstat(fd), directory=False)
        with os.fdopen(fd, "rb", closefd=False) as handle:
            value = handle.read(1024 * 1024 + 1)
        if len(value) > 1024 * 1024:
            raise SyncError("CACHE_FILE_SIZE_INVALID")
        return value
    finally:
        os.close(fd)


def _set_fd_owner(fd: int, gid: int) -> None:
    os.fchown(fd, 0, gid)


def _stage(value: bytes, gid: int) -> Path:
    fd, name = tempfile.mkstemp(prefix=".hy2-", dir=DESTINATION)
    path = Path(name)
    try:
        with os.fdopen(fd, "wb") as handle:
            _set_fd_owner(handle.fileno(), gid)
            handle.write(value)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(path, 0o640)
        return path
    except Exception:
        path.unlink(missing_ok=True)
        raise


def _fsync_destination() -> None:
    fd = os.open(DESTINATION, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _run(argv: list[str], error_code: str, *, input_data: bytes | None = None) -> bytes:
    try:
        stream = {"stdin": subprocess.DEVNULL} if input_data is None else {"input": input_data}
        result = subprocess.run(
            argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=55 if argv[0] == SYSTEMCTL else 20,
            check=False, cwd="/", close_fds=True, **stream,
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8"},
        )
    except (OSError, subprocess.TimeoutExpired):
        raise SyncError(error_code) from None
    if result.returncode != 0:
        raise SyncError(error_code)
    return result.stdout


def _validate_pair(certificate: Path, private_key: Path, host: str) -> None:
    san = _run([OPENSSL, "x509", "-in", str(certificate), "-noout", "-ext", "subjectAltName"], "CERT_PARSE_FAILED")
    names = re.findall(r"DNS:([^\s,]+)", san.decode("ascii", errors="replace"))
    if host not in {name.lower() for name in names}:
        raise SyncError("CERT_SAN_INVALID")
    raw_dates = _run([OPENSSL, "x509", "-in", str(certificate), "-noout", "-dates"], "CERT_PARSE_FAILED")
    try:
        dates = dict(line.split("=", 1) for line in raw_dates.decode("ascii").splitlines())
        now = time.time()
        if not ssl.cert_time_to_seconds(dates["notBefore"]) <= now < ssl.cert_time_to_seconds(dates["notAfter"]):
            raise ValueError("outside certificate validity")
    except (ValueError, KeyError, UnicodeError):
        raise SyncError("CERT_DATES_INVALID") from None
    public_pem = _run([OPENSSL, "x509", "-in", str(certificate), "-pubkey", "-noout"], "CERT_PARSE_FAILED")
    cert_public = _run([OPENSSL, "pkey", "-pubin", "-outform", "DER"], "CERT_PUBLIC_KEY_INVALID", input_data=public_pem)
    key_public = _run([OPENSSL, "pkey", "-in", str(private_key), "-pubout", "-outform", "DER"], "PRIVATE_KEY_INVALID")
    if not cert_public or not hmac.compare_digest(cert_public, key_public):
        raise SyncError("CERT_KEY_MISMATCH")


def _service_active() -> bool:
    state = _run(
        [SYSTEMCTL, "show", "--property=ActiveState", "--value", SERVICE],
        "HY2_STATUS_FAILED",
    ).decode("ascii", errors="replace").strip()
    if state not in {"active", "inactive", "failed", "activating", "deactivating", "reloading"}:
        raise SyncError("HY2_STATUS_FAILED")
    return state == "active"


def _restore(installed: list[Path], old: dict, new: dict, gid: int) -> None:
    conflict = False
    for path in reversed(installed):
        try:
            current = _check_existing_file(path)
            if not hmac.compare_digest(current, new[path]):
                conflict = True
                continue
            if old[path] is None:
                path.unlink()
            else:
                stage = _stage(old[path], gid)
                try:
                    os.replace(stage, path)
                finally:
                    stage.unlink(missing_ok=True)
        except (OSError, SyncError):
            conflict = True
    _fsync_destination()
    if conflict:
        raise SyncError("ROLLBACK_CONFLICT")


def sync_locked() -> dict:
    """Run the fixed root-only transaction while caller owns nodegw.lock."""
    gid = _root_group()
    host, lineage = _certificate_source()
    return _sync_locked(gid, host, lineage)


def _sync_locked(gid: int, host: str, lineage: Path) -> dict:
    try:
        _prepare_destination(gid)
        certificate = DESTINATION / "fullchain.pem"
        private_key = DESTINATION / "privkey.pem"
        new = {
            certificate: _read_source(lineage / "fullchain.pem", 1024 * 1024),
            private_key: _read_source(lineage / "privkey.pem", 64 * 1024),
        }
        old = {path: _check_existing_file(path) if os.path.lexists(path) else None for path in new}
        stages = []
        installed = []
        was_active = False
        restart_attempted = False
        try:
            for path in new:
                stages.append(_stage(new[path], gid))
            _validate_pair(stages[0], stages[1], host)
            for path, stage in zip(new, stages):
                os.replace(stage, path)
                installed.append(path)
            _fsync_destination()
            if CONFIG.exists() or CONFIG.is_symlink():
                _check_existing_file(CONFIG)
                _run([SINGBOX, "check", "-c", str(CONFIG)], "CONFIG_CHECK_FAILED")
                was_active = _service_active()
                restart_attempted = True
                _run([SYSTEMCTL, "try-restart", SERVICE], "HY2_TRY_RESTART_FAILED")
                if was_active and not _service_active():
                    raise SyncError("HY2_TRY_RESTART_FAILED")
                return {"ok": True, "action": "checked_and_try_restarted"}
            return {"ok": True, "action": "synced"}
        except Exception:
            if installed:
                try:
                    _restore(installed, old, new, gid)
                    if restart_attempted and was_active:
                        # A failed try-restart can already have stopped the old
                        # process. Restore only this previously active service.
                        _run([SYSTEMCTL, "restart", SERVICE], "HY2_ROLLBACK_RESTART_FAILED")
                        if not _service_active():
                            raise SyncError("HY2_ROLLBACK_RESTART_FAILED")
                except Exception:
                    raise SyncError("rollback_failed") from None
            raise
        finally:
            for stage in stages:
                stage.unlink(missing_ok=True)
    except SyncError:
        raise
    except OSError:
        raise SyncError("SYNC_IO_FAILED") from None


def synchronize(renewed_lineage: str | None = None) -> dict:
    gid = _root_group()
    host, lineage = _certificate_source()
    if renewed_lineage is not None and Path(renewed_lineage) != lineage:
        return {"ok": True, "action": "skipped_unrelated_lineage"}
    try:
        with _locked():
            return _sync_locked(gid, host, lineage)
    except SyncError:
        raise
    except OSError:
        raise SyncError("SYNC_IO_FAILED") from None


def main() -> int:
    try:
        result = synchronize(os.environ.get("RENEWED_LINEAGE"))
    except SyncError as exc:
        result = {"ok": False, "error": str(exc)}
    except Exception:
        result = {"ok": False, "error": "CERT_SYNC_FAILED"}
    print(json.dumps(result, separators=(",", ":")), flush=True)
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
