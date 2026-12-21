"""
Central security configuration for SecureVault.

Every tunable security parameter lives here so the design note can point to ONE
place, and so the trade-offs (usability vs. security, performance vs. strength)
are explicit, reviewable values rather than magic numbers scattered in code.
"""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
INSTANCE_DIR = Path(os.environ.get("SV_INSTANCE_DIR", BASE_DIR / "instance"))
KEY_DIR = INSTANCE_DIR / "keys"          # secrets live OUTSIDE the database
DB_PATH = INSTANCE_DIR / "securevault.db"


class Config:
    # ------------------------------------------------------------------ #
    # Authentication
    # ------------------------------------------------------------------ #
    # Argon2id parameters (RFC 9106 / OWASP 2024 guidance: m>=19 MiB, t>=2).
    # We chose 64 MiB / t=3 / p=2 after benchmarking on the lab hardware
    # (see scripts/benchmark_crypto.py): ~100-250 ms per login on a modest
    # PC is invisible to a human but makes offline GPU cracking very costly.
    ARGON2_TIME_COST = 3
    ARGON2_MEMORY_KIB = 64 * 1024
    ARGON2_PARALLELISM = 2

    PASSWORD_MIN_LENGTH = 12            # NIST SP 800-63B: length > complexity rules
    MAX_FAILED_LOGINS = 5               # per-account lockout threshold (password & MFA)
    MAX_FAILED_MFA = 5                  # per-account TOTP lockout threshold
    LOCKOUT_MINUTES = 15                # temporary lockout (not permanent -> avoids DoS-by-lockout)
    LOGIN_RATE_LIMIT_PER_MIN = 20       # per source IP, across all usernames (password spraying)

    # MFA policy (security vs. usability trade-off):
    #   staff     -> TOTP mandatory at every login (once per shift session)
    #   customers -> password-only login allowed for low friction; optional TOTP
    #                enrolment available (mandatory at every login once enrolled).
    #   large loan decisions -> step-up: TOTP must be re-entered if the last
    #                MFA is older than STEP_UP_WINDOW_MIN.
    STAFF_ROLES = ("loan_officer", "auditor", "admin")
    STEP_UP_AMOUNT_PKR = 200_000
    STEP_UP_WINDOW_MIN = 5
    TOTP_VALID_WINDOW = 1               # accept +/-1 step (30 s) clock drift
    DEMO_TOTP_DISPLAY = True            # show live 6-digit demo TOTP helper & dashboard (disabled in TESTING)

    # ------------------------------------------------------------------ #
    # Sessions
    # ------------------------------------------------------------------ #
    STAFF_IDLE_TIMEOUT_MIN = 15
    STAFF_ABSOLUTE_TIMEOUT_HOURS = 8    # one working shift -> one MFA prompt
    CUSTOMER_IDLE_TIMEOUT_MIN = 10
    CUSTOMER_ABSOLUTE_TIMEOUT_HOURS = 2
    PREAUTH_TIMEOUT_MIN = 5             # password OK, waiting for TOTP
    AUTH_COOKIE_NAME = "sv_auth"        # SecureVault HMAC-signed auth session cookie
    STATELESS_SESSIONS = False          # Enabled only on serverless hosts (e.g. Vercel)
    SESSION_COOKIE_NAME = "sv_flash"    # Flask's own cookie (used ONLY for flash messages)
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"

    # ------------------------------------------------------------------ #
    # Transport
    # ------------------------------------------------------------------ #
    USE_TLS = True                      # run.py serves HTTPS on 8443 by default
    HOST = "0.0.0.0"
    PORT = 8443

    # ------------------------------------------------------------------ #
    # Misc
    # ------------------------------------------------------------------ #
    TESTING = False
    INSTANCE_DIR = INSTANCE_DIR
    KEY_DIR = KEY_DIR
    DB_PATH = DB_PATH
