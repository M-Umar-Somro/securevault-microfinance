"""
Seed realistic demo data for SecureVault Micro-Finance.

Creates 5 demo accounts covering all four stakeholder groups:
  * officer1  (loan_officer) -> TOTP enrolled
  * auditor1  (auditor)      -> TOTP enrolled
  * admin1    (admin)        -> TOTP enrolled
  * ali       (customer)     -> password-only (can enrol TOTP optionally)
  * sana      (customer)     -> password-only

All demo passwords meet the 12-char policy and are hashed with Argon2id + pepper.
All TOTP secrets and customer PII are encrypted with AES-256-GCM.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import sqlite3
from pathlib import Path

from securevault.audit import log_event, utc_now_iso
from securevault.auth import generate_totp_secret, hash_password
from securevault.config import Config
from securevault.crypto import KeyStore
from securevault.db import create_customer_record, init_db
from securevault.loans import build_decision_payload, sign_loan_decision

DEMO_USERS = [
    ("officer1", "Ayesha Khan (Loan Officer)", "ayesha@securevault.local", "loan_officer", "OfficerVault!2026", True),
    ("auditor1", "Bilal Ahmed (Compliance Auditor)", "bilal@securevault.local", "auditor", "AuditorVault!2026", True),
    ("admin1", "Usman Tariq (IT Operations)", "usman@securevault.local", "admin", "AdminVault!2026", True),
    ("ali", "Ali Raza", "ali.raza@example.com", "customer", "CustomerAli!2026", False),
    ("sana", "Sana Malik", "sana.malik@example.com", "customer", "CustomerSana!2026", False),
]


def seed_demo_data(db_path: Path, keystore: KeyStore, cfg: dict | type = Config) -> dict[str, str]:
    """
    Idempotently seed demo users, encrypted customers, and sample loans.
    Returns {username: totp_secret} for staff users (only when freshly seeded).
    """
    init_db(db_path)
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")

    existing = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if existing > 0:
        conn.close()
        return {}

    now = utc_now_iso()
    totp_secrets: dict[str, str] = {}
    user_ids: dict[str, int] = {}

    for username, full_name, email, role, password, enable_totp in DEMO_USERS:
        pw_hash = hash_password(password, keystore, cfg)
        cur = conn.execute(
            """
            INSERT INTO users
                (username, full_name, email, role, password_hash, totp_enabled, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (username, full_name, email, role, pw_hash, 1 if enable_totp else 0, now),
        )
        uid = cur.lastrowid
        user_ids[username] = uid
        if enable_totp:
            is_stateless = (
                cfg.get("STATELESS_SESSIONS", False)
                if isinstance(cfg, dict)
                else getattr(cfg, "STATELESS_SESSIONS", False)
            )
            if is_stateless:
                # Deterministic per-deployment TOTP secret so all Vercel serverless
                # containers compute the exact same 6-digit code for demo staff.
                raw_seed = hmac.new(
                    keystore.key("session_hmac"),
                    f"demo-totp:{username}".encode("utf-8"),
                    hashlib.sha256,
                ).digest()[:20]
                secret = base64.b32encode(raw_seed).decode("ascii")
            else:
                secret = generate_totp_secret()
            totp_secrets[username] = secret
            conn.execute(
                "UPDATE users SET totp_secret_enc = ? WHERE id = ?",
                (keystore.encrypt_field(secret, f"users:{uid}:totp_secret"), uid),
            )

    # Create encrypted customer records
    c_ali = create_customer_record(
        conn, keystore,
        user_id=user_ids["ali"],
        full_name="Ali Raza",
        cnic="61101-1234567-1",
        phone="0300-5551234",
        income_pkr="85000",
        repayment_history="2 previous micro-loans repaid on time (100% score)",
        created_at=now,
    )
    c_sana = create_customer_record(
        conn, keystore,
        user_id=user_ids["sana"],
        full_name="Sana Malik",
        cnic="35202-9876543-2",
        phone="0321-5559876",
        income_pkr="120000",
        repayment_history="1 previous loan repaid on time; verified salary slip",
        created_at=now,
    )

    # Sample loan 1: already approved & Ed25519-signed (good for verifying signature & tamper demo)
    cur = conn.execute(
        """
        INSERT INTO loans (customer_id, amount_pkr, tenure_months, purpose, status, applied_at, decided_by, decided_at, decision_notes)
        VALUES (?, ?, ?, ?, 'approved', ?, ?, ?, ?)
        """,
        (c_ali, 75_000, 12, "Solar inverter for small grocery shop", now, user_ids["officer1"], now, "Verified income & clean repayment history."),
    )
    l1 = cur.lastrowid
    payload1 = build_decision_payload(
        loan_id=l1, customer_id=c_ali, amount_pkr=75_000, tenure_months=12,
        status="approved", decided_by=user_ids["officer1"], decided_at=now,
        decision_notes="Verified income & clean repayment history.",
    )
    sig1 = sign_loan_decision(keystore, payload1)
    conn.execute("UPDATE loans SET decision_sig = ? WHERE id = ?", (sig1, l1))

    # Sample loan 2: pending normal loan (no step-up needed)
    conn.execute(
        """
        INSERT INTO loans (customer_id, amount_pkr, tenure_months, purpose, status, applied_at)
        VALUES (?, ?, ?, ?, 'pending', ?)
        """,
        (c_ali, 50_000, 6, "Working capital inventory restock", now),
    )

    # Sample loan 3: pending HIGH-VALUE loan (>= 200,000 PKR -> triggers step-up MFA)
    conn.execute(
        """
        INSERT INTO loans (customer_id, amount_pkr, tenure_months, purpose, status, applied_at)
        VALUES (?, ?, ?, ?, 'pending', ?)
        """,
        (c_sana, 250_000, 18, "Tailoring workshop sewing machines expansion", now),
    )

    log_event(
        conn, keystore,
        actor_user_id=user_ids["admin1"],
        actor_username="admin1",
        actor_role="admin",
        action="SYSTEM_INITIALIZED",
        target_type="system",
        target_id="seed",
        details="Initialised SecureVault database, AES-256-GCM customer records, and Ed25519 signed sample loan",
        ip_address="127.0.0.1",
        commit=True,
    )

    conn.close()
    return totp_secrets
