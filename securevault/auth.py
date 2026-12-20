"""
Authentication, credential security, TOTP MFA, and signed session management.

Key security controls:
  1. Password hashing: HMAC-SHA256(pepper, password) -> Argon2id (64 MiB, t=3, p=2).
     - Salt is automatically generated per-password by Argon2id (16 bytes).
     - Pepper lives in `keys/pepper.key` outside the DB.
  2. Brute-force & spraying defence:
     - Per-account lockout after 5 failed attempts (15-minute cooldown).
     - Per-IP rate limit (20 attempts/minute across all accounts).
     - Generic error message ("Invalid username or password") prevents user enumeration.
    # 3. Multi-Factor Authentication (RFC 6238 TOTP):
    #    - Mandatory for all staff roles at login (once per 8-hour shift).
    #    - Step-up MFA for high-value loan decisions (>= 200,000 PKR) if last MFA > 5 min ago.
    #    - Optional/recommended for customers; mandatory at login once enrolled.
    #    - TOTP secrets are encrypted at rest with AES-256-GCM.
  4. Signed, server-backed session cookies:
     - Cookie format: `<session_id>.<hmac_sha256_tag>`
     - Tampering with the cookie fails HMAC verification BEFORE touching the DB
       and logs a `SESSION_TAMPER_DETECTED` security event.
     - Server-side session table allows immediate logout/revocation and enforces
       role-specific idle & absolute timeouts.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import io
import json
import secrets
from datetime import datetime, timedelta, timezone

import pyotp
import qrcode
import qrcode.image.svg
from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from securevault.audit import log_event, utc_now_iso
from securevault.config import Config


def _build_hasher(cfg: dict | type = Config) -> PasswordHasher:
    get = (lambda k, d: cfg.get(k, d)) if isinstance(cfg, dict) else (lambda k, d: getattr(cfg, k, d))
    return PasswordHasher(
        time_cost=get("ARGON2_TIME_COST", 3),
        memory_cost=get("ARGON2_MEMORY_KIB", 64 * 1024),
        parallelism=get("ARGON2_PARALLELISM", 2),
        hash_len=32,
        salt_len=16,
        type=Type.ID,
    )


def _peppered(password: str, keystore) -> str:
    """Pre-hash password with server-side pepper before Argon2id."""
    digest = hmac.new(
        keystore.key("pepper"), password.encode("utf-8"), hashlib.sha256
    ).digest()
    return base64.b64encode(digest).decode("ascii")


def hash_password(password: str, keystore, cfg: dict | type = Config) -> str:
    return _build_hasher(cfg).hash(_peppered(password, keystore))


def verify_password(stored_hash: str, password: str, keystore, cfg: dict | type = Config) -> bool:
    try:
        return _build_hasher(cfg).verify(stored_hash, _peppered(password, keystore))
    except (VerifyMismatchError, InvalidHashError, VerificationError):
        return False


def validate_password_strength(password: str, min_len: int = Config.PASSWORD_MIN_LENGTH) -> str | None:
    """Return an error message if password is weak, else None."""
    if len(password) < min_len:
        return f"Password must be at least {min_len} characters long."
    classes = sum([
        any(c.islower() for c in password),
        any(c.isupper() for c in password),
        any(c.isdigit() for c in password),
        any(not c.isalnum() for c in password),
    ])
    if classes < 3:
        return "Password must include at least 3 of: lowercase, uppercase, digits, symbols."
    return None


# ------------------------------------------------------------------ TOTP MFA
def generate_totp_secret() -> str:
    return pyotp.random_base32()


def verify_totp_code(secret: str, code: str, valid_window: int = Config.TOTP_VALID_WINDOW) -> bool:
    clean = (code or "").replace(" ", "").strip()
    if not clean.isdigit() or len(clean) != 6:
        return False
    totp = pyotp.TOTP(secret)
    return bool(totp.verify(clean, valid_window=valid_window))


def totp_qr_svg(username: str, secret: str, issuer: str = "SecureVault") -> str:
    """Generate an inline SVG QR code for Google Authenticator / Authy."""
    uri = pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=issuer)
    img = qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage)
    buf = io.BytesIO()
    img.save(buf)
    return buf.getvalue().decode("utf-8")


# ------------------------------------------------ Rate limiting & Lockout
def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def check_ip_rate_limit(conn, ip_address: str, limit_per_min: int = Config.LOGIN_RATE_LIMIT_PER_MIN) -> bool:
    """Return True if IP is within rate limit, False if throttled."""
    cutoff = (datetime.now(timezone.utc) - timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn.execute("DELETE FROM login_rate_limits WHERE attempted_at < ?", (cutoff,))
    row = conn.execute(
        "SELECT COUNT(*) AS cnt FROM login_rate_limits WHERE ip_address = ? AND attempted_at >= ?",
        (ip_address, cutoff),
    ).fetchone()
    return row["cnt"] < limit_per_min


def record_ip_attempt(conn, ip_address: str) -> None:
    conn.execute(
        "INSERT INTO login_rate_limits (ip_address, attempted_at) VALUES (?, ?)",
        (ip_address, utc_now_iso()),
    )
    conn.commit()


def is_account_locked(user_row) -> tuple[bool, int]:
    """Return (locked, remaining_minutes)."""
    locked_until = _parse_iso(user_row["locked_until"])
    if not locked_until:
        return False, 0
    now = datetime.now(timezone.utc)
    if now < locked_until:
        mins = max(1, int((locked_until - now).total_seconds() // 60) + 1)
        return True, mins
    return False, 0


def record_failed_login(conn, user_row, keystore, ip_address: str, cfg: dict | type = Config) -> bool:
    """Increment failed_attempts; lock account if threshold reached. Returns True if newly locked."""
    max_fails = cfg.get("MAX_FAILED_LOGINS", 5) if isinstance(cfg, dict) else cfg.MAX_FAILED_LOGINS
    lock_mins = cfg.get("LOCKOUT_MINUTES", 15) if isinstance(cfg, dict) else cfg.LOCKOUT_MINUTES
    # If a previous temporary lockout has already expired, start counting fresh
    # so the user is not immediately re-locked on a single typo.
    base_count = user_row["failed_attempts"]
    locked_until_prev = _parse_iso(user_row["locked_until"])
    if locked_until_prev and datetime.now(timezone.utc) >= locked_until_prev:
        base_count = 0
    new_count = base_count + 1
    locked_until = None
    newly_locked = False
    if new_count >= max_fails:
        locked_until = (datetime.now(timezone.utc) + timedelta(minutes=lock_mins)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        newly_locked = True
    conn.execute(
        "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
        (new_count, locked_until, user_row["id"]),
    )
    log_event(
        conn,
        keystore,
        actor_user_id=user_row["id"],
        actor_username=user_row["username"],
        actor_role=user_row["role"],
        action="ACCOUNT_LOCKED" if newly_locked else "LOGIN_FAILED",
        target_type="user",
        target_id=user_row["id"],
        details=f"Failed password attempt #{new_count}" + (f"; locked for {lock_mins}m" if newly_locked else ""),
        ip_address=ip_address,
        commit=True,
    )
    return newly_locked


def record_failed_mfa(
    conn,
    user_row,
    keystore,
    ip_address: str,
    cfg: dict | type = Config,
    *,
    session_id: str | None = None,
    revoke_on_lock: bool = False,
    context: str = "TOTP 2FA",
) -> bool:
    """Increment failed_attempts on invalid MFA code; lock account after threshold."""
    max_fails = cfg.get("MAX_FAILED_MFA", 5) if isinstance(cfg, dict) else cfg.MAX_FAILED_MFA
    lock_mins = cfg.get("LOCKOUT_MINUTES", 15) if isinstance(cfg, dict) else cfg.LOCKOUT_MINUTES
    base_count = user_row["failed_attempts"]
    locked_until_prev = _parse_iso(user_row["locked_until"])
    if locked_until_prev and datetime.now(timezone.utc) >= locked_until_prev:
        base_count = 0
    new_count = base_count + 1
    locked_until = None
    newly_locked = False
    if new_count >= max_fails:
        locked_until = (datetime.now(timezone.utc) + timedelta(minutes=lock_mins)).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
        newly_locked = True
    conn.execute(
        "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?",
        (new_count, locked_until, user_row["id"]),
    )
    if newly_locked and revoke_on_lock and session_id:
        conn.execute("UPDATE sessions SET revoked = 1 WHERE session_id = ?", (session_id,))
    log_event(
        conn,
        keystore,
        actor_user_id=user_row["id"],
        actor_username=user_row["username"],
        actor_role=user_row["role"],
        action="ACCOUNT_LOCKED" if newly_locked else "MFA_FAILED",
        target_type="user",
        target_id=user_row["id"],
        details=(
            f"Failed {context} attempt #{new_count}"
            + (f"; locked for {lock_mins}m" if newly_locked else "")
        ),
        ip_address=ip_address,
        commit=True,
    )
    return newly_locked


def reset_failed_logins(conn, user_id: int) -> None:
    conn.execute(
        "UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?",
        (user_id,),
    )
    conn.commit()


# ------------------------------------------------ Signed Session Cookies
def make_session_cookie(session_id: str, keystore) -> str:
    tag = keystore.mac("session_hmac", session_id.encode("ascii"))
    return f"{session_id}.{tag}"


def parse_and_verify_session_cookie(cookie_value: str | None, keystore) -> tuple[str | None, bool]:
    """
    Validate cookie HMAC signature.
    Returns (session_id, tampered_flag).
    """
    if not cookie_value:
        return None, False
    parts = cookie_value.split(".")
    if len(parts) != 2:
        return None, True
    sid, tag = parts
    if not sid or not keystore.mac_ok("session_hmac", sid.encode("ascii"), tag):
        return None, True
    return sid, False


def create_session(
    conn,
    keystore,
    *,
    user_id: int,
    role: str,
    mfa_verified: bool,
    ip_address: str | None,
    user_agent: str | None,
) -> tuple[str, str]:
    """Create a server-side session and return (signed_cookie_value, csrf_token)."""
    sid = secrets.token_hex(32)       # 256-bit random session identifier
    csrf = secrets.token_hex(32)
    now = utc_now_iso()
    conn.execute(
        """
        INSERT INTO sessions
            (session_id, user_id, role, csrf_token, mfa_verified, mfa_verified_at,
             created_at, last_seen_at, ip_address, user_agent, revoked)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
        """,
        (
            sid,
            user_id,
            role,
            csrf,
            1 if mfa_verified else 0,
            now if mfa_verified else None,
            now,
            now,
            ip_address,
            (user_agent or "")[:200],
        ),
    )
    conn.commit()
    return make_session_cookie(sid, keystore), csrf


def is_session_within_timeouts(session_row, cfg: dict | type = Config, now: datetime | None = None) -> bool:
    """Check whether a non-revoked session is still within its idle/absolute/preauth timeout."""
    now = now or datetime.now(timezone.utc)
    created = _parse_iso(session_row["created_at"])
    last_seen = _parse_iso(session_row["last_seen_at"])
    if not created or not last_seen:
        return False

    get = (lambda k, d: cfg.get(k, d)) if isinstance(cfg, dict) else (lambda k, d: getattr(cfg, k, d))
    is_staff = session_row["role"] in get("STAFF_ROLES", Config.STAFF_ROLES)
    requires_mfa = is_staff or bool(session_row["totp_enabled"])

    if not session_row["mfa_verified"] and requires_mfa:
        return (now - created) <= timedelta(minutes=get("PREAUTH_TIMEOUT_MIN", 5))
    idle_min = get("STAFF_IDLE_TIMEOUT_MIN", 15) if is_staff else get("CUSTOMER_IDLE_TIMEOUT_MIN", 10)
    abs_hrs = get("STAFF_ABSOLUTE_TIMEOUT_HOURS", 8) if is_staff else get("CUSTOMER_ABSOLUTE_TIMEOUT_HOURS", 2)
    return (now - last_seen) <= timedelta(minutes=idle_min) and (now - created) <= timedelta(hours=abs_hrs)


def load_active_session(conn, session_id: str, cfg: dict | type = Config):
    """Fetch a non-revoked, non-expired session and refresh `last_seen_at`."""
    row = conn.execute(
        """
        SELECT s.*, u.username, u.full_name, u.email, u.is_active, u.totp_enabled
        FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.session_id = ? AND s.revoked = 0 AND u.is_active = 1
        """,
        (session_id,),
    ).fetchone()
    if not row:
        return None

    if not is_session_within_timeouts(row, cfg):
        revoke_session(conn, session_id)
        return None

    conn.execute(
        "UPDATE sessions SET last_seen_at = ? WHERE session_id = ?",
        (utc_now_iso(), session_id),
    )
    conn.commit()
    return row


def mark_session_mfa_verified(conn, session_id: str) -> None:
    now = utc_now_iso()
    conn.execute(
        "UPDATE sessions SET mfa_verified = 1, mfa_verified_at = ?, last_seen_at = ? WHERE session_id = ?",
        (now, now, session_id),
    )
    conn.commit()


def is_step_up_fresh(session_row, window_min: int = Config.STEP_UP_WINDOW_MIN) -> bool:
    ts = _parse_iso(session_row["mfa_verified_at"])
    if not ts:
        return False
    return (datetime.now(timezone.utc) - ts) <= timedelta(minutes=window_min)


def revoke_session(conn, session_id: str) -> None:
    conn.execute("UPDATE sessions SET revoked = 1 WHERE session_id = ?", (session_id,))
    conn.commit()


# ------------------------------------ Stateless Cookie Fallback (Vercel only)
def make_stateless_session_cookie(session_data: dict, keystore) -> str:
    """Encode signed session claims into a v1.<payload>.<hmac> cookie for stateless serverless hosts."""
    payload = {
        "sid": session_data["session_id"],
        "uid": int(session_data["user_id"]),
        "role": session_data["role"],
        "csrf": session_data["csrf_token"],
        "mfa": 1 if session_data.get("mfa_verified") else 0,
        "mfa_at": session_data.get("mfa_verified_at"),
        "created_at": session_data["created_at"],
        "last_seen_at": session_data.get("last_seen_at") or session_data["created_at"],
    }
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64 = base64.urlsafe_b64encode(raw).decode("ascii")
    body = f"v1.{b64}"
    tag = keystore.mac("session_hmac", body.encode("ascii"))
    return f"{body}.{tag}"


def parse_and_verify_stateless_session_cookie(
    cookie_value: str | None, conn, keystore, cfg: dict | type = Config
) -> tuple[dict | None, bool]:
    """Verify a v1.<payload>.<hmac> stateless cookie and hydrate user metadata from DB."""
    if not cookie_value:
        return None, False
    parts = cookie_value.split(".")
    if len(parts) != 3 or parts[0] != "v1":
        return None, True
    body = f"{parts[0]}.{parts[1]}"
    tag = parts[2]
    if not keystore.mac_ok("session_hmac", body.encode("ascii"), tag):
        return None, True
    try:
        data = json.loads(base64.urlsafe_b64decode(parts[1].encode("ascii")).decode("utf-8"))
    except Exception:
        return None, True

    user = conn.execute(
        "SELECT id, username, full_name, email, role, is_active, totp_enabled FROM users WHERE id = ? AND is_active = 1",
        (data.get("uid"),),
    ).fetchone()
    if not user:
        return None, False

    sess = {
        "session_id": data.get("sid", ""),
        "user_id": user["id"],
        "role": user["role"],
        "csrf_token": data.get("csrf", ""),
        "mfa_verified": int(data.get("mfa", 0)),
        "mfa_verified_at": data.get("mfa_at"),
        "created_at": data.get("created_at"),
        "last_seen_at": data.get("last_seen_at"),
        "username": user["username"],
        "full_name": user["full_name"],
        "email": user["email"],
        "is_active": user["is_active"],
        "totp_enabled": user["totp_enabled"],
    }
    if not is_session_within_timeouts(sess, cfg):
        return None, False
    return sess, False
