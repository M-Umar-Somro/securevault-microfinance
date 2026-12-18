"""
SQLite database layer for SecureVault.

Security properties enforced here:
  1. All queries use parameterised placeholders (?) -> prevents SQL injection.
  2. Foreign keys are enabled on every connection.
  3. Sensitive customer columns (CNIC, monthly_income, phone, address,
     repayment_history) are stored ONLY as AES-256-GCM ciphertexts with
     row-bound AAD ("customers:<id>:<column>").
  4. An HMAC-SHA256 blind index (`cnic_index`) allows exact-match CNIC lookup
     without exposing plaintext CNICs in the database.
"""
from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Any

from flask import current_app, g

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    username        TEXT    NOT NULL UNIQUE,
    full_name       TEXT    NOT NULL,
    email           TEXT    NOT NULL UNIQUE,
    role            TEXT    NOT NULL CHECK (role IN ('customer', 'loan_officer', 'auditor', 'admin')),
    password_hash   TEXT    NOT NULL,
    totp_secret_enc TEXT,                    -- AES-256-GCM encrypted TOTP seed
    totp_enabled    INTEGER NOT NULL DEFAULT 0,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until    TEXT,                    -- ISO-8601 UTC timestamp
    is_active       INTEGER NOT NULL DEFAULT 1,
    created_at      TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS customers (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id               INTEGER UNIQUE REFERENCES users(id) ON DELETE SET NULL,
    full_name             TEXT    NOT NULL,
    cnic_enc              TEXT    NOT NULL,  -- AES-256-GCM (AAD: customers:<id>:cnic)
    cnic_index            TEXT    NOT NULL UNIQUE,  -- HMAC-SHA256 blind index
    cnic_last4            TEXT    NOT NULL,  -- safe masked suffix for UI/auditors
    phone_enc             TEXT    NOT NULL,
    income_pkr_enc        TEXT    NOT NULL,
    repayment_history_enc TEXT    NOT NULL,
    created_at            TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS loans (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    customer_id       INTEGER NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
    amount_pkr        INTEGER NOT NULL CHECK (amount_pkr > 0),
    tenure_months     INTEGER NOT NULL CHECK (tenure_months > 0),
    purpose           TEXT    NOT NULL,
    status            TEXT    NOT NULL CHECK (status IN ('pending', 'approved', 'rejected')),
    applied_at        TEXT    NOT NULL,
    decided_by        INTEGER REFERENCES users(id),
    decided_at        TEXT,
    decision_notes    TEXT,
    -- Ed25519 digital signature over canonical decision payload (asymmetric integrity)
    decision_sig      TEXT
);

CREATE TABLE IF NOT EXISTS sessions (
    session_id        TEXT    PRIMARY KEY,   -- 256-bit random hex token
    user_id           INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role              TEXT    NOT NULL,
    csrf_token        TEXT    NOT NULL,
    mfa_verified      INTEGER NOT NULL DEFAULT 0,
    mfa_verified_at   TEXT,
    created_at        TEXT    NOT NULL,
    last_seen_at      TEXT    NOT NULL,
    ip_address        TEXT,
    user_agent        TEXT,
    revoked           INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS audit_log (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp         TEXT    NOT NULL,
    actor_user_id     INTEGER,
    actor_username    TEXT    NOT NULL,
    actor_role        TEXT    NOT NULL,
    action            TEXT    NOT NULL,
    target_type       TEXT,
    target_id         TEXT,
    details           TEXT    NOT NULL,
    ip_address        TEXT,
    prev_hash         TEXT    NOT NULL,
    entry_hash        TEXT    NOT NULL       -- HMAC-SHA256 chain tag
);

CREATE TABLE IF NOT EXISTS login_rate_limits (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_address        TEXT    NOT NULL,
    attempted_at      TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(timestamp);
CREATE INDEX IF NOT EXISTS idx_loans_customer ON loans(customer_id);
CREATE INDEX IF NOT EXISTS idx_rate_ip ON login_rate_limits(ip_address, attempted_at);
"""


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        db_path = Path(current_app.config["DB_PATH"])
        db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        g.db = conn
    return g.db


def close_db(_exc: Any = None) -> None:
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(SCHEMA_SQL)
        conn.commit()
    finally:
        conn.close()


def create_customer_record(
    conn: sqlite3.Connection,
    keystore,
    *,
    user_id: int | None,
    full_name: str,
    cnic: str,
    phone: str,
    income_pkr: str,
    repayment_history: str,
    created_at: str,
) -> int:
    """
    Insert a customer record with row-bound AAD encryption.
    We insert placeholders first to get the autoincrement `id`, then encrypt
    each sensitive field with AAD = `customers:<id>:<field>` inside the same
    transaction. That way no ciphertext can ever be transplanted across rows.
    """
    cnic_clean = cnic.strip()
    cnic_last4 = cnic_clean.replace("-", "")[-4:]
    cnic_idx = keystore.blind_index(cnic_clean)

    cur = conn.execute(
        """
        INSERT INTO customers
            (user_id, full_name, cnic_enc, cnic_index, cnic_last4,
             phone_enc, income_pkr_enc, repayment_history_enc, created_at)
        VALUES (?, ?, 'PENDING', ?, ?, 'PENDING', 'PENDING', 'PENDING', ?)
        """,
        (user_id, full_name, cnic_idx, cnic_last4, created_at),
    )
    cid = cur.lastrowid

    conn.execute(
        """
        UPDATE customers
        SET cnic_enc = ?,
            phone_enc = ?,
            income_pkr_enc = ?,
            repayment_history_enc = ?
        WHERE id = ?
        """,
        (
            keystore.encrypt_field(cnic_clean, f"customers:{cid}:cnic"),
            keystore.encrypt_field(phone.strip(), f"customers:{cid}:phone"),
            keystore.encrypt_field(str(income_pkr).strip(), f"customers:{cid}:income_pkr"),
            keystore.encrypt_field(repayment_history.strip(), f"customers:{cid}:repayment_history"),
            cid,
        ),
    )
    return cid


def decrypt_customer_row(row: sqlite3.Row, keystore) -> dict:
    """Decrypt all sensitive fields of a customer row, verifying GCM tags + AAD."""
    cid = row["id"]
    return {
        "id": cid,
        "user_id": row["user_id"],
        "full_name": row["full_name"],
        "cnic": keystore.decrypt_field(row["cnic_enc"], f"customers:{cid}:cnic"),
        "cnic_last4": row["cnic_last4"],
        "phone": keystore.decrypt_field(row["phone_enc"], f"customers:{cid}:phone"),
        "income_pkr": keystore.decrypt_field(row["income_pkr_enc"], f"customers:{cid}:income_pkr"),
        "repayment_history": keystore.decrypt_field(
            row["repayment_history_enc"], f"customers:{cid}:repayment_history"
        ),
        "created_at": row["created_at"],
    }


def mask_customer_row(row: sqlite3.Row) -> dict:
    """
    Return a privacy-preserving view for auditors / listing screens WITHOUT
    even decrypting the customer's PII. Directly resolves the
    Confidentiality vs. Auditability trade-off.
    """
    return {
        "id": row["id"],
        "user_id": row["user_id"],
        "full_name": row["full_name"],
        "cnic_masked": f"*****-*******-{row['cnic_last4']}",
        "phone_masked": "****-******* (encrypted)",
        "income_masked": "Encrypted (PII)",
        "repayment_masked": "Encrypted (PII)",
        "created_at": row["created_at"],
    }
