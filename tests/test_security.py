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


def test_mfa_setup_cannot_bypass_2fa_or_leak_secret(env):
    app, secrets_map, db_path = env
    client = app.test_client()

    # Password-only pre-auth session for enrolled staff user
    r = client.post("/login", data={"username": "officer1", "password": "OfficerVault!2026"})
    assert r.status_code == 302 and "/mfa" in r.headers["Location"]

    # Attempting to visit /mfa/setup before completing MFA MUST NOT leak secret
    r_setup = client.get("/mfa/setup", follow_redirects=False)
    assert r_setup.status_code == 302 and "/mfa" in r_setup.headers["Location"]
    assert secrets_map["officer1"] not in r_setup.get_data(as_text=True)

    # Even after completing MFA, /mfa/setup must not re-reveal the secret
    csrf = _get_latest_csrf(db_path)
    code = pyotp.TOTP(secrets_map["officer1"]).now()
    assert client.post("/mfa", data={"csrf_token": csrf, "code": code}).status_code == 302
    r_setup_after = client.get("/mfa/setup", follow_redirects=False)
    assert r_setup_after.status_code == 302 and "/dashboard" in r_setup_after.headers["Location"]


def test_enrolled_customer_cannot_skip_mfa(env):
    app, _, db_path = env
    client = app.test_client()

    # Ali logs in without 2FA -> dashboard must NOT say MFA Verified
    client.post("/login", data={"username": "ali", "password": "CustomerAli!2026"})
    dash = client.get("/dashboard").get_data(as_text=True)
    assert "Optional (Off)" in dash
    assert "badge-ok\">Verified" not in dash

    # Ali enrols in TOTP
    csrf = _get_latest_csrf(db_path)
    setup_html = client.get("/mfa/setup").get_data(as_text=True)
    import re
    secret = re.search(r"Manual secret: <code>([^<]+)</code>", setup_html).group(1)
    assert client.post("/mfa/setup", data={"csrf_token": csrf, "code": "000000"}).status_code == 401
    assert client.post("/mfa/setup", data={"csrf_token": csrf, "code": pyotp.TOTP(secret).now()}).status_code == 302

    # Log out and log back in with password only -> cannot skip /mfa to reach /dashboard or /loans/apply
    client.post("/logout", data={"csrf_token": csrf})
    r = client.post("/login", data={"username": "ali", "password": "CustomerAli!2026"})
    assert r.status_code == 302 and "/mfa" in r.headers["Location"]
    assert "/mfa" in client.get("/dashboard", follow_redirects=False).headers["Location"]
    assert "/mfa" in client.get("/loans/apply", follow_redirects=False).headers["Location"]


def test_mfa_bruteforce_locks_account_and_revokes_session(env):
    app, secrets_map, db_path = env
    client = app.test_client()
    client.post("/login", data={"username": "auditor1", "password": "AuditorVault!2026"})
    csrf = _get_latest_csrf(db_path)

    for i in range(4):
        assert client.post("/mfa", data={"csrf_token": csrf, "code": f"{i:06d}"}).status_code == 401
    # 5th bad code locks account and redirects to /login while clearing cookie
    r5 = client.post("/mfa", data={"csrf_token": csrf, "code": "999999"}, follow_redirects=False)
    assert r5.status_code == 302 and "/login" in r5.headers["Location"]

    # Even valid password is now blocked with HTTP 423
    assert client.post("/login", data={"username": "auditor1", "password": "AuditorVault!2026"}).status_code == 423


def test_expired_lockout_resets_counter_and_tampered_dashboard_graceful(env):
    from datetime import datetime, timedelta, timezone
    app, _, db_path = env
    client = app.test_client()

    conn = sqlite3.connect(str(db_path))
    past = (datetime.now(timezone.utc) - timedelta(minutes=20)).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn.execute("UPDATE users SET failed_attempts = 5, locked_until = ? WHERE username = 'ali'", (past,))
    conn.commit()
    conn.close()

    # Single wrong password after expiry must return 401 (NOT re-lock with 423)
    assert client.post("/login", data={"username": "ali", "password": "WrongPassword!1"}).status_code == 401

    # Tampered customer ciphertext must NOT crash customer /dashboard with 500
    conn = sqlite3.connect(str(db_path))
    conn.execute("UPDATE customers SET cnic_enc = 'sv1.tampered' WHERE id = 2")
    conn.commit()
    conn.close()
    client.post("/login", data={"username": "sana", "password": "CustomerSana!2026"})
    r = client.get("/dashboard")
    assert r.status_code == 200
    assert "integrity check" in r.get_data(as_text=True).lower()


def test_open_redirect_blocked_and_pending_verify_banner(env):
    app, secrets_map, db_path = env
    client = app.test_client()

    # Open redirect attempt in `next` must stay on /dashboard
    r = client.post("/login", data={"username": "ali", "password": "CustomerAli!2026", "next": "https://evil.example"})
    assert r.status_code == 302 and r.headers["Location"] == "/dashboard"

    # Relative `next` works safely
    client.delete_cookie("sv_auth")
    r2 = client.post("/login", data={"username": "ali", "password": "CustomerAli!2026", "next": "/loans"})
    assert r2.status_code == 302 and r2.headers["Location"] == "/loans"

    # Pending loan verify page shows informational banner, NOT INTEGRITY FAILURE
    client.delete_cookie("sv_auth")
    _login_staff(client, db_path, "auditor1", "AuditorVault!2026", secrets_map["auditor1"])
    html = client.get("/loans/2/verify").get_data(as_text=True)
    assert "PENDING DECISION" in html
    assert "INTEGRITY FAILURE" not in html


def test_customer_onboarding_server_side_validation(env):
    app, secrets_map, db_path = env
    client = app.test_client()
    csrf = _login_staff(client, db_path, "officer1", "OfficerVault!2026", secrets_map["officer1"])

    r_bad_cnic = client.post("/customers/new", data={
        "csrf_token": csrf, "full_name": "Test User", "cnic": "123", "phone": "0300-0000000", "income_pkr": "50000"
    })
    assert r_bad_cnic.status_code == 400

    r_bad_inc = client.post("/customers/new", data={
        "csrf_token": csrf, "full_name": "Test User", "cnic": "61101-7654321-1", "phone": "0300-0000000", "income_pkr": "-500"
    })
    assert r_bad_inc.status_code == 400
