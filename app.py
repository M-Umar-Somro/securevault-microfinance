"""
WSGI entrypoint for Vercel (and gunicorn / Render / Railway).

Vercel automatically detects `app` in `app.py`.
Because Vercel serverless functions have a read-only filesystem outside `/tmp`,
we redirect `INSTANCE_DIR`, `KEY_DIR`, and `DB_PATH` to `/tmp/securevault` when
running on Vercel, and auto-seed the demo database on cold start.
"""
from __future__ import annotations

import hashlib
import os
import tempfile
from pathlib import Path

from securevault import create_app
from securevault.seed import seed_demo_data

_override: dict = {}

if os.environ.get("VERCEL"):
    # tempfile.gettempdir() == "/tmp" on Vercel (the only writable location)
    _base = Path(tempfile.gettempdir()) / "securevault"
    _key_dir = _base / "keys"
    _key_dir.mkdir(parents=True, exist_ok=True)
    # Ensure all Vercel serverless instances share the same session HMAC key
    _seed_material = (
        os.environ.get("SV_SESSION_SECRET")
        or os.environ.get("VERCEL_PROJECT_ID")
        or "securevault-vercel-demo-session-key"
    )
    (_key_dir / "session_hmac.key").write_bytes(
        hashlib.sha256(_seed_material.encode("utf-8")).digest()
    )
    _override = {
        "INSTANCE_DIR": _base,
        "KEY_DIR": _key_dir,
        "DB_PATH": _base / "securevault.db",
        "USE_TLS": True,  # Vercel terminates HTTPS at the edge
        "STATELESS_SESSIONS": True,
        # Slightly lighter Argon2id on Vercel's constrained serverless CPU
        "ARGON2_TIME_COST": 2,
        "ARGON2_MEMORY_KIB": 32 * 1024,
        "ARGON2_PARALLELISM": 1,
    }

app = create_app(_override)
seed_demo_data(Path(app.config["DB_PATH"]), app.keystore, app.config)
