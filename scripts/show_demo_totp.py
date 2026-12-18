"""
Print current 6-digit TOTP codes for the demo staff accounts.
Handy during live presentation / testing when you want fast MFA entry.
"""
from __future__ import annotations

import sqlite3
import sys
import time
from pathlib import Path

import pyotp

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from securevault.config import Config
from securevault.crypto import KeyStore


def main():
    ks = KeyStore(Config.KEY_DIR).load()
    conn = sqlite3.connect(str(Config.DB_PATH))
    conn.row_factory = sqlite3.Row
    rows = conn.execute(
        "SELECT id, username, role, totp_secret_enc FROM users WHERE totp_enabled = 1 ORDER BY id"
    ).fetchall()
    conn.close()

    remaining = 30 - (int(time.time()) % 30)
    print(f"Current TOTP codes (valid for {remaining}s):")
    for r in rows:
        secret = ks.decrypt_field(r["totp_secret_enc"], f"users:{r['id']}:totp_secret")
        code = pyotp.TOTP(secret).now()
        print(f"  {r['username']:10s} ({r['role']:12s}) -> {code}   [secret: {secret}]")


if __name__ == "__main__":
    main()
