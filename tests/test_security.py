"""
Automated security test suite for SecureVault Micro-Finance.
Covers authentication, MFA, step-up MFA, AES-256-GCM envelope encryption + AAD,
Ed25519 decision signatures, HMAC-SHA256 audit chain, signed session cookies,
CSRF, RBAC + separation of duties, and ARP-spoofing detection thresholds.
"""
from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

import pyotp
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from network_defence.arp_detector import ArpSpoofDetector
from securevault import create_app
from securevault.audit import verify_audit_chain
from securevault.auth import hash_password, validate_password_strength, verify_password
from securevault.crypto import DecryptionError
from securevault.db import decrypt_customer_row
from securevault.loans import verify_loan_row
from securevault.seed import seed_demo_data


@pytest.fixture()
def env(tmp_path):
    app = create_app({
        "TESTING": True,
        "USE_TLS": False,
        "INSTANCE_DIR": tmp_path,
        "KEY_DIR": tmp_path / "keys",
        "DB_PATH": tmp_path / "securevault.db",
        "ARGON2_TIME_COST": 1,
        "ARGON2_MEMORY_KIB": 16 * 1024,
        "ARGON2_PARALLELISM": 1,
    })
    totp_secrets = seed_demo_data(tmp_path / "securevault.db", app.keystore, app.config)
    return app, totp_secrets, tmp_path / "securevault.db"


def _get_latest_csrf(db_path: Path) -> str:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    csrf = conn.execute("SELECT csrf_token FROM sessions ORDER BY rowid DESC LIMIT 1").fetchone()["csrf_token"]
    conn.close()
    return csrf


def _login_staff(client, db_path: Path, username: str, password: str, totp_secret: str) -> str:
    r = client.post("/login", data={"username": username, "password": password})
    assert r.status_code == 302
    csrf = _get_latest_csrf(db_path)
    code = pyotp.TOTP(totp_secret).now()
    r2 = client.post("/mfa", data={"csrf_token": csrf, "code": code})
    assert r2.status_code == 302
    return csrf


def test_password_hashing_and_policy(env):
    app, _, _ = env
    assert validate_password_strength("short") is not None
    assert validate_password_strength("alllowercase12345") is not None
    assert validate_password_strength("StrongPass!2026") is None

    h = hash_password("StrongPass!2026", app.keystore, app.config)
    assert h.startswith("$argon2id$")
    assert verify_password(h, "StrongPass!2026", app.keystore, app.config)
    assert not verify_password(h, "WrongPass!2026", app.keystore, app.config)


def test_aes_gcm_envelope_and_aad_protection(env):
    app, _, db_path = env
    ks = app.keystore
    ct = ks.encrypt_field("61101-1234567-1", "customers:1:cnic")
    assert "61101" not in ct
    assert ks.decrypt_field(ct, "customers:1:cnic") == "61101-1234567-1"

    # Wrong AAD (e.g. transplanted to another row) MUST fail
    with pytest.raises(DecryptionError):
        ks.decrypt_field(ct, "customers:2:cnic")

    # Tampered ciphertext MUST fail
    tampered = ct[:-4] + ("AAAA" if not ct.endswith("AAAA") else "BBBB")
    with pytest.raises(DecryptionError):
        ks.decrypt_field(tampered, "customers:1:cnic")

    # Confirm DB stores ciphertext, never plaintext CNIC
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    row = conn.execute("SELECT * FROM customers WHERE id = 1").fetchone()
    conn.close()
    assert "61101-1234567-1" not in row["cnic_enc"]
    assert decrypt_customer_row(row, ks)["cnic"] == "61101-1234567-1"


def test_session_cookie_tampering_rejected_and_logged(env):
    app, _, db_path = env
    client = app.test_client()
    client.set_cookie("sv_auth", "abcdef1234567890.forgedsignature")
    r = client.get("/dashboard", follow_redirects=False)
    assert r.status_code == 302 and "/login" in r.headers["Location"]

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    hit = conn.execute("SELECT * FROM audit_log WHERE action = 'SESSION_TAMPER_DETECTED'").fetchone()
    conn.close()
    assert hit is not None


def test_bruteforce_lockout_and_admin_unlock(env):
    app, secrets_map, db_path = env
    client = app.test_client()
    for _ in range(5):
        r = client.post("/login", data={"username": "ali", "password": "BadPassword!1"})
    assert r.status_code == 423

    # Correct password still blocked while locked
    assert client.post("/login", data={"username": "ali", "password": "CustomerAli!2026"}).status_code == 423

    # Admin logs in and unlocks ali
    csrf = _login_staff(client, db_path, "admin1", "AdminVault!2026", secrets_map["admin1"])
    conn = sqlite3.connect(str(db_path))
    ali_id = conn.execute("SELECT id FROM users WHERE username = 'ali'").fetchone()[0]
    conn.close()
    r_unlock = client.post("/admin/users", data={"csrf_token": csrf, "user_id": ali_id, "action": "unlock"})
    assert r_unlock.status_code == 302

    # Now ali can sign in again
    client.delete_cookie("sv_auth")
    assert client.post("/login", data={"username": "ali", "password": "CustomerAli!2026"}).status_code == 302


def test_rbac_and_separation_of_duties(env):
    app, secrets_map, db_path = env
    client = app.test_client()

    # Customer cannot access audit, other customers, or admin
    client.post("/login", data={"username": "ali", "password": "CustomerAli!2026"})
    assert client.get("/dashboard").status_code == 200
    assert client.get("/audit").status_code == 403
    assert client.get("/customers/1").status_code == 403
    assert client.get("/admin/users").status_code == 403

    # Auditor can read audit & masked customer list, but CANNOT decrypt PII or approve loans
    client.delete_cookie("sv_auth")
    csrf_aud = _login_staff(client, db_path, "auditor1", "AuditorVault!2026", secrets_map["auditor1"])
    assert client.get("/audit").status_code == 200
    assert client.get("/customers").status_code == 200
    assert client.get("/customers/1").status_code == 403
    assert client.post("/loans/2/decide", data={"csrf_token": csrf_aud, "decision": "approved"}).status_code == 403

    # Admin can manage users & audit, but CANNOT view customers or loans (separation of duties)
    client.delete_cookie("sv_auth")
    _login_staff(client, db_path, "admin1", "AdminVault!2026", secrets_map["admin1"])
    assert client.get("/admin/users").status_code == 200
    assert client.get("/security-status").status_code == 200
    assert client.get("/customers").status_code == 403
    assert client.get("/loans").status_code == 403


def test_loan_decision_ed25519_signature_and_tamper_detection(env):
    app, secrets_map, db_path = env
    client = app.test_client()
    csrf = _login_staff(client, db_path, "officer1", "OfficerVault!2026", secrets_map["officer1"])

    # Approve pending loan #2 (50,000 PKR)
    r = client.post("/loans/2/decide", data={"csrf_token": csrf, "decision": "approved", "notes": "Good credit"})
    assert r.status_code == 302

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    loan = conn.execute("SELECT * FROM loans WHERE id = 2").fetchone()
    assert verify_loan_row(loan, app.keystore)["valid"] is True

    # Tamper directly in SQLite -> signature verification MUST fail
    conn.execute("UPDATE loans SET amount_pkr = 999999 WHERE id = 2")
    conn.commit()
    tampered = conn.execute("SELECT * FROM loans WHERE id = 2").fetchone()
    conn.close()
    assert verify_loan_row(tampered, app.keystore)["valid"] is False


def test_audit_chain_integrity_and_tamper_detection(env):
    app, _, db_path = env
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    assert verify_audit_chain(conn, app.keystore)["valid"] is True

    # Modify row #1 details -> HMAC chain MUST detect it
    conn.execute("UPDATE audit_log SET details = 'altered' WHERE id = 1")
    conn.commit()
    res = verify_audit_chain(conn, app.keystore)
    conn.close()
    assert res["valid"] is False
    assert len(res["errors"]) >= 1


def test_csrf_protection(env):
    app, secrets_map, db_path = env
    client = app.test_client()
    _login_staff(client, db_path, "officer1", "OfficerVault!2026", secrets_map["officer1"])
    # Missing CSRF token on POST must return 403
    r = client.post("/loans/2/decide", data={"decision": "approved"})
    assert r.status_code == 403


def test_arp_spoof_detector_thresholds():
    det = ArpSpoofDetector(protected_ips={"192.168.10.1", "192.168.10.10"})
    base = {"192.168.10.1": "aa:00:00:00:00:01", "192.168.10.10": "aa:00:00:00:00:10", "192.168.10.21": "aa:00:00:00:00:21"}
    assert det.inspect_snapshot(base, now_ts=100.0) == []

    # Single MAC change on non-protected workstation -> NO false alarm
    roam = dict(base, **{"192.168.10.21": "aa:00:00:00:99:21"})
    assert det.inspect_snapshot(roam, now_ts=110.0) == []

    # Protected gateway spoofed -> CRITICAL alert
    spoof = dict(roam, **{"192.168.10.1": "de:ad:be:ef:00:01"})
    alerts = det.inspect_snapshot(spoof, now_ts=120.0)
    assert any(a["severity"] == "CRITICAL" and a["rule"] == "PROTECTED_HOST_MAC_CHANGE" for a in alerts)


def test_dashboard_shortcuts_by_role(env):
    app, secrets_map, db_path = env
    customer = app.test_client()
    customer.post("/login", data={"username": "ali", "password": "CustomerAli!2026"})
    page = customer.get("/dashboard").data
    assert b'/mfa/setup' in page
    assert b'/loans/apply' in page
    assert b'#loan-3' not in page

    officer = app.test_client()
    _login_staff(officer, db_path, "officer1", "OfficerVault!2026", secrets_map["officer1"])
    page = officer.get("/dashboard").data
    assert b'/loans?status=pending#loan-2' in page
    assert b'/loans?status=pending#loan-3' in page
    assert b'#loan-1' not in page

    admin = app.test_client()
    _login_staff(admin, db_path, "admin1", "AdminVault!2026", secrets_map["admin1"])
    page = admin.get("/dashboard").data
    assert b'/admin/users' in page
    assert b'/loans?' not in page
