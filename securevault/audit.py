"""
Tamper-evident audit log using an HMAC-SHA256 hash chain.

How it works:
  * Entry 1 computes: H_1 = HMAC_K("GENESIS" || canonical(entry_1))
  * Entry N computes: H_N = HMAC_K(H_{N-1}   || canonical(entry_N))
  * Every security-relevant event (login, failed login, MFA, PII reveal,
    loan application, loan decision, access denial, user unlock) is appended.

Why HMAC-SHA256 instead of plain SHA-256?
  If an attacker gains SQLite write access and modifies row 10, with a plain
  SHA-256 chain they could recompute H_10..H_latest. With HMAC-SHA256 keyed by
  `keys/audit_hmac.key` (outside the DB), the attacker CANNOT forge a valid
  chain unless they also compromise the key file.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from typing import Any

GENESIS_HASH = "0" * 64
_AUDIT_LOCK = threading.Lock()


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canonical_entry(
    *,
    timestamp: str,
    actor_user_id: int | None,
    actor_username: str,
    actor_role: str,
    action: str,
    target_type: str | None,
    target_id: str | None,
    details: str,
    ip_address: str | None,
    prev_hash: str,
) -> bytes:
    payload = {
        "timestamp": timestamp,
        "actor_user_id": actor_user_id,
        "actor_username": actor_username,
        "actor_role": actor_role,
        "action": action,
        "target_type": target_type or "",
        "target_id": str(target_id) if target_id is not None else "",
        "details": details,
        "ip_address": ip_address or "",
        "prev_hash": prev_hash,
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def log_event(
    conn: sqlite3.Connection,
    keystore,
    *,
    actor_user_id: int | None,
    actor_username: str,
    actor_role: str,
    action: str,
    target_type: str | None = None,
    target_id: Any = None,
    details: str = "",
    ip_address: str | None = None,
    commit: bool = True,
) -> int:
    """Append a signed entry to the hash-chained audit log (thread-safe)."""
    with _AUDIT_LOCK:
        row = conn.execute(
            "SELECT entry_hash FROM audit_log ORDER BY id DESC LIMIT 1"
        ).fetchone()
        prev_hash = row["entry_hash"] if row else GENESIS_HASH
        ts = utc_now_iso()
        target_id_str = str(target_id) if target_id is not None else None

        canonical = _canonical_entry(
            timestamp=ts,
            actor_user_id=actor_user_id,
            actor_username=actor_username,
            actor_role=actor_role,
            action=action,
            target_type=target_type,
            target_id=target_id_str,
            details=details,
            ip_address=ip_address,
            prev_hash=prev_hash,
        )
        entry_hash = keystore.mac("audit_hmac", canonical)

        cur = conn.execute(
            """
            INSERT INTO audit_log
                (timestamp, actor_user_id, actor_username, actor_role,
                 action, target_type, target_id, details, ip_address,
                 prev_hash, entry_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ts,
                actor_user_id,
                actor_username,
                actor_role,
                action,
                target_type,
                target_id_str,
                details,
                ip_address,
                prev_hash,
                entry_hash,
            ),
        )
        if commit:
            conn.commit()
        return cur.lastrowid


def verify_audit_chain(conn: sqlite3.Connection, keystore) -> dict:
    """
    Walk the entire audit_log from id=1 to the latest entry and verify:
      1. Every entry's `prev_hash` matches the preceding entry's `entry_hash`
         (detects deletions or insertions).
      2. Every entry's `entry_hash` matches HMAC-SHA256 over its fields
         (detects in-place edits).

    Returns a dict: {"valid": bool, "total": int, "errors": [str, ...]}.
    """
    rows = conn.execute("SELECT * FROM audit_log ORDER BY id ASC").fetchall()
    expected_prev = GENESIS_HASH
    errors: list[str] = []

    for row in rows:
        if row["prev_hash"] != expected_prev:
            errors.append(
                f"Entry #{row['id']}: broken chain link "
                f"(expected prev_hash={expected_prev[:12]}..., "
                f"found {row['prev_hash'][:12]}...)"
            )
        canonical = _canonical_entry(
            timestamp=row["timestamp"],
            actor_user_id=row["actor_user_id"],
            actor_username=row["actor_username"],
            actor_role=row["actor_role"],
            action=row["action"],
            target_type=row["target_type"],
            target_id=row["target_id"],
            details=row["details"],
            ip_address=row["ip_address"],
            prev_hash=row["prev_hash"],
        )
        if not keystore.mac_ok("audit_hmac", canonical, row["entry_hash"]):
            errors.append(
                f"Entry #{row['id']}: HMAC mismatch — row was modified or forged!"
            )
        expected_prev = row["entry_hash"]

    return {
        "valid": len(errors) == 0,
        "total": len(rows),
        "errors": errors,
    }
