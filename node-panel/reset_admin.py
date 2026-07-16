#!/usr/bin/env python3
"""Reset the node-panel administrator password and invalidate old sessions."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import pwd
import secrets
import tempfile
from pathlib import Path


DATA_DIR = Path("/var/lib/node-panel")
AUTH_FILE = DATA_DIR / "auth.json"
SECRET_FILE = DATA_DIR / "session.key"
HANDOFF_FILE = Path("/root/.node-panel-reset")
ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"


def b64e(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode().rstrip("=")


def atomic_write(path: Path, data: bytes, uid: int, gid: int) -> None:
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o600)
        os.chown(temporary, uid, gid)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def main() -> None:
    if os.geteuid() != 0:
        raise SystemExit("run as root")
    account = pwd.getpwnam("nodepanel")
    password = "".join(secrets.choice(ALPHABET) for _ in range(20))
    salt = secrets.token_bytes(16)
    n, r, p = 16384, 8, 1
    digest = hashlib.scrypt(password.encode(), salt=salt, n=n, r=r, p=p, dklen=32)
    record = {
        "version": 1,
        "username": "admin",
        "n": n,
        "r": r,
        "p": p,
        "salt": b64e(salt),
        "hash": b64e(digest),
    }
    atomic_write(
        AUTH_FILE,
        (json.dumps(record, ensure_ascii=False, indent=2) + "\n").encode(),
        account.pw_uid,
        account.pw_gid,
    )
    atomic_write(SECRET_FILE, secrets.token_bytes(32), account.pw_uid, account.pw_gid)
    HANDOFF_FILE.write_text("admin\n" + password + "\n", encoding="utf-8")
    os.chmod(HANDOFF_FILE, 0o600)
    print("panel password reset")


if __name__ == "__main__":
    main()
