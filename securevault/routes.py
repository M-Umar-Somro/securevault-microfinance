"""
Web routes for SecureVault Micro-Finance.
"""
from __future__ import annotations

import time

import pyotp
from flask import (
    Blueprint,
    Response,
    abort,
    current_app,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)

from securevault.audit import log_event, utc_now_iso, verify_audit_chain
from securevault.auth import (
    check_ip_rate_limit,
    create_session,
    generate_totp_secret,
    is_account_locked,
    is_session_within_timeouts,
    is_step_up_fresh,
    make_stateless_session_cookie,
    mark_session_mfa_verified,
    record_failed_login,
    record_failed_mfa,
    record_ip_attempt,
    reset_failed_logins,
    revoke_session,
    totp_qr_svg,
    verify_password,
    verify_totp_code,
)
from securevault.crypto import DecryptionError
from securevault.db import (
    create_customer_record,
    decrypt_customer_row,
    get_db,
    mask_customer_row,
)
from securevault.loans import build_decision_payload, sign_loan_decision, verify_loan_row
from securevault.rbac import csrf_protect, has_permission, login_required, permission_required

bp = Blueprint("main", __name__)


def _set_session_cookie(resp: Response, cookie_val: str) -> Response:
    resp.set_cookie(
        current_app.config["AUTH_COOKIE_NAME"],
        cookie_val,
        httponly=True,
        samesite="Lax",
        secure=bool(current_app.config.get("USE_TLS", False) and not current_app.config.get("TESTING", False)),
        path="/",
    )
    return resp


def _safe_next_url(raw: str | None) -> str:
    """Allow only local relative redirects (prevents open-redirect attacks)."""
    if raw and raw.startswith("/") and not raw.startswith("//") and "\\" not in raw:
        return raw
    return url_for("main.dashboard")


def _demo_totp_enabled() -> bool:
    return bool(
        current_app.config.get("DEMO_TOTP_DISPLAY", False)
        and not current_app.config.get("TESTING", False)
    )


def _current_user_totp(ks, user_row) -> dict | None:
    """Return live 6-digit TOTP code + remaining seconds for demo UI (never exposes Base32 secret)."""
    if not _demo_totp_enabled() or not user_row or not user_row["totp_enabled"] or not user_row["totp_secret_enc"]:
        return None
    try:
        secret = ks.decrypt_field(user_row["totp_secret_enc"], f"users:{user_row['id']}:totp_secret")
    except DecryptionError:
        return None
    remaining = 30 - (int(time.time()) % 30)
    return {
        "username": user_row["username"],
        "code": pyotp.TOTP(secret).now(),
        "remaining": remaining,
    }


def _all_demo_totp_entries(db, ks) -> tuple[list[dict], int]:
    """Return live 6-digit demo TOTP codes for all enrolled accounts (never exposes Base32 secrets)."""
    remaining = 30 - (int(time.time()) % 30)
    rows = db.execute(
        """
        SELECT id, username, full_name, role, totp_secret_enc
        FROM users
        WHERE totp_enabled = 1 AND is_active = 1 AND totp_secret_enc IS NOT NULL
        ORDER BY id ASC
        """
    ).fetchall()
    entries = []
    for r in rows:
        try:
            secret = ks.decrypt_field(r["totp_secret_enc"], f"users:{r['id']}:totp_secret")
            code = pyotp.TOTP(secret).now()
        except DecryptionError:
            code = "ERROR"
        entries.append({
            "username": r["username"],
            "full_name": r["full_name"],
            "role": r["role"],
            "code": code,
        })
    return entries, remaining


# ------------------------------------------------------------------ Index
@bp.route("/")
def index():
    if getattr(g, "session", None):
        return redirect(url_for("main.dashboard"))
    return redirect(url_for("main.login"))


# ------------------------------------------------------- Authentication
@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html")

    db = get_db()
    ks = current_app.keystore
    ip = request.remote_addr or "unknown"

    if not check_ip_rate_limit(db, ip, current_app.config["LOGIN_RATE_LIMIT_PER_MIN"]):
        log_event(
            db, ks,
            actor_user_id=None, actor_username=request.form.get("username", "?"),
            actor_role="anonymous", action="RATE_LIMIT_BLOCKED",
            details="Exceeded per-IP login rate limit", ip_address=ip,
        )
        flash("Too many login attempts from your IP. Please wait 1 minute.", "danger")
        return render_template("login.html"), 429

    record_ip_attempt(db, ip)
    username = (request.form.get("username") or "").strip().lower()
    password = request.form.get("password") or ""

    user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if not user or not user["is_active"]:
        # Equalize Argon2id response timing to reduce username-enumeration side channel
        dummy_hash = getattr(current_app, "dummy_password_hash", None)
        if dummy_hash:
            verify_password(dummy_hash, password, ks, current_app.config)
        log_event(
            db, ks,
            actor_user_id=None, actor_username=username or "(blank)",
            actor_role="anonymous", action="LOGIN_FAILED",
            details="Unknown or inactive username", ip_address=ip,
        )
        flash("Invalid username or password.", "danger")
        return render_template("login.html"), 401

    locked, mins = is_account_locked(user)
    if locked:
        log_event(
            db, ks,
            actor_user_id=user["id"], actor_username=user["username"],
            actor_role=user["role"], action="LOGIN_BLOCKED_LOCKOUT",
            target_type="user", target_id=user["id"],
            details=f"Attempt during lockout ({mins}m remaining)", ip_address=ip,
        )
        flash(f"Account temporarily locked due to failed attempts. Try again in ~{mins} minute(s).", "danger")
        return render_template("login.html"), 423

    if not verify_password(user["password_hash"], password, ks, current_app.config):
        newly_locked = record_failed_login(db, user, ks, ip, current_app.config)
        if newly_locked:
            flash("Too many failed attempts. Account locked for 15 minutes.", "danger")
            return render_template("login.html"), 423
        flash("Invalid username or password.", "danger")
        return render_template("login.html"), 401

    # Password verified!
    reset_failed_logins(db, user["id"])
    # Revoke any pre-existing session if the user re-authenticated without signing out
    prev_sess = getattr(g, "session", None)
    if prev_sess:
        revoke_session(db, prev_sess["session_id"])
    is_staff = user["role"] in current_app.config["STAFF_ROLES"]
    needs_mfa = is_staff or bool(user["totp_enabled"])

    # Always store mfa_verified=False until the user ACTUALLY completes TOTP.
    # (Previously `not needs_mfa` falsely marked password-only customers as "MFA Verified".)
    cookie_val, csrf_tok = create_session(
        db, ks,
        user_id=user["id"],
        role=user["role"],
        mfa_verified=False,
        ip_address=ip,
        user_agent=request.headers.get("User-Agent"),
    )
    if current_app.config.get("STATELESS_SESSIONS"):
        now_iso = utc_now_iso()
        cookie_val = make_stateless_session_cookie(
            {
                "session_id": cookie_val.split(".")[0],
                "user_id": user["id"],
                "role": user["role"],
                "csrf_token": csrf_tok,
                "mfa_verified": False,
                "mfa_verified_at": None,
                "created_at": now_iso,
                "last_seen_at": now_iso,
            },
            ks,
        )
    log_event(
        db, ks,
        actor_user_id=user["id"], actor_username=user["username"],
        actor_role=user["role"], action="LOGIN_PASSWORD_OK",
        target_type="user", target_id=user["id"],
        details="Password verified" + ("; MFA challenge required" if needs_mfa else "; password-only customer session"),
        ip_address=ip,
    )

    next_url = _safe_next_url(request.form.get("next") or request.args.get("next"))
    if needs_mfa:
        target = url_for("main.mfa_challenge") if user["totp_enabled"] else url_for("main.mfa_setup")
    else:
        target = next_url

    resp = redirect(target)
    return _set_session_cookie(resp, cookie_val)


@bp.route("/mfa", methods=["GET", "POST"])
@csrf_protect
def mfa_challenge():
    sess = getattr(g, "session", None)
    if not sess:
        return redirect(url_for("main.login"))

    db = get_db()
    ks = current_app.keystore
    user = db.execute("SELECT * FROM users WHERE id = ?", (sess["user_id"],)).fetchone()
    if not user or not user["is_active"]:
        return redirect(url_for("main.login"))
    if not user["totp_enabled"]:
        return redirect(url_for("main.mfa_setup"))
    if sess["mfa_verified"]:
        return redirect(url_for("main.dashboard"))

    locked, mins = is_account_locked(user)
    if locked:
        revoke_session(db, sess["session_id"])
        resp = redirect(url_for("main.login"))
        resp.delete_cookie(current_app.config["AUTH_COOKIE_NAME"])
        flash(f"Account temporarily locked due to failed attempts. Try again in ~{mins} minute(s).", "danger")
        return resp

    demo_totp = _current_user_totp(ks, user)

    if request.method == "POST":
        ip = request.remote_addr or "unknown"
        if not check_ip_rate_limit(db, ip, current_app.config["LOGIN_RATE_LIMIT_PER_MIN"]):
            log_event(
                db, ks,
                actor_user_id=user["id"], actor_username=user["username"],
                actor_role=user["role"], action="RATE_LIMIT_BLOCKED",
                details="Exceeded per-IP rate limit on /mfa", ip_address=ip,
            )
            flash("Too many attempts from your IP. Please wait 1 minute.", "danger")
            return render_template("mfa.html", demo_totp=demo_totp), 429
        record_ip_attempt(db, ip)

        code = request.form.get("code", "")
        try:
            secret = ks.decrypt_field(user["totp_secret_enc"], f"users:{user['id']}:totp_secret")
        except DecryptionError:
            log_event(
                db, ks,
                actor_user_id=user["id"], actor_username=user["username"],
                actor_role=user["role"], action="DECRYPTION_TAMPER_DETECTED",
                target_type="user", target_id=user["id"],
                details="AES-256-GCM verification failed while decrypting TOTP secret on /mfa",
                ip_address=ip,
            )
            flash("SECURITY ALERT: Authenticator secret integrity check failed. Contact IT Operations.", "danger")
            return render_template("mfa.html"), 500

        if verify_totp_code(secret, code, current_app.config["TOTP_VALID_WINDOW"]):
            reset_failed_logins(db, user["id"])
            mark_session_mfa_verified(db, sess["session_id"])
            log_event(
                db, ks,
                actor_user_id=user["id"], actor_username=user["username"],
                actor_role=user["role"], action="MFA_VERIFIED",
                target_type="user", target_id=user["id"],
                details="TOTP 2FA succeeded", ip_address=ip,
            )
            flash("Multi-factor authentication verified.", "success")
            resp = redirect(url_for("main.dashboard"))
            if current_app.config.get("STATELESS_SESSIONS"):
                now_iso = utc_now_iso()
                updated = make_stateless_session_cookie(
                    {
                        "session_id": sess["session_id"],
                        "user_id": sess["user_id"],
                        "role": sess["role"],
                        "csrf_token": sess["csrf_token"],
                        "mfa_verified": True,
                        "mfa_verified_at": now_iso,
                        "created_at": sess["created_at"],
                        "last_seen_at": now_iso,
                    },
                    ks,
                )
                return _set_session_cookie(resp, updated)
            return resp

        newly_locked = record_failed_mfa(
            db, user, ks, ip, current_app.config,
            session_id=sess["session_id"], revoke_on_lock=True, context="TOTP 2FA",
        )
        if newly_locked:
            resp = redirect(url_for("main.login"))
            resp.delete_cookie(current_app.config["AUTH_COOKIE_NAME"])
            flash("Too many failed MFA attempts. Account locked for 15 minutes.", "danger")
            return resp
        flash("Invalid 6-digit authenticator code. Try again.", "danger")
        return render_template("mfa.html", demo_totp=demo_totp), 401

    return render_template("mfa.html", demo_totp=demo_totp)


@bp.route("/mfa/demo-dashboard")
def mfa_demo_dashboard():
    if not _demo_totp_enabled():
        abort(404)
    db = get_db()
    entries, remaining = _all_demo_totp_entries(db, current_app.keystore)
    return render_template("mfa_dashboard.html", entries=entries, remaining=remaining)


@bp.route("/mfa/demo-codes.json")
def mfa_demo_codes_json():
    if not _demo_totp_enabled():
        abort(404)
    db = get_db()
    entries, remaining = _all_demo_totp_entries(db, current_app.keystore)
    return jsonify({"entries": entries, "remaining": remaining})


@bp.route("/mfa/setup", methods=["GET", "POST"])
@csrf_protect
def mfa_setup():
    sess = getattr(g, "session", None)
    if not sess:
        return redirect(url_for("main.login"))

    db = get_db()
    ks = current_app.keystore
    user = db.execute("SELECT * FROM users WHERE id = ?", (sess["user_id"],)).fetchone()
    if not user or not user["is_active"]:
        return redirect(url_for("main.login"))

    # CRITICAL SECURITY FIX: Never expose an already-enrolled user's TOTP secret/QR code.
    # Doing so allowed anyone with a password-only pre-auth session to bypass 2FA completely.
    if user["totp_enabled"]:
        if not sess["mfa_verified"]:
            log_event(
                db, ks,
                actor_user_id=user["id"], actor_username=user["username"],
                actor_role=user["role"], action="ACCESS_DENIED",
                target_type="endpoint", target_id="/mfa/setup",
                details="Blocked attempt to view TOTP secret on enrolled account before MFA verification",
                ip_address=request.remote_addr,
            )
            flash("Authenticator is already enrolled. Enter your 6-digit code to continue.", "warning")
            return redirect(url_for("main.mfa_challenge"))
        flash("Two-factor authentication is already enabled on your account.", "info")
        return redirect(url_for("main.dashboard"))

    if user["totp_secret_enc"]:
        try:
            secret = ks.decrypt_field(user["totp_secret_enc"], f"users:{user['id']}:totp_secret")
        except DecryptionError:
            log_event(
                db, ks,
                actor_user_id=user["id"], actor_username=user["username"],
                actor_role=user["role"], action="DECRYPTION_TAMPER_DETECTED",
                target_type="user", target_id=user["id"],
                details="AES-256-GCM verification failed while decrypting pending TOTP secret",
                ip_address=request.remote_addr,
            )
            flash("SECURITY ALERT: Pending authenticator secret integrity check failed.", "danger")
            return redirect(url_for("main.dashboard"))
    else:
        secret = generate_totp_secret()
        db.execute(
            "UPDATE users SET totp_secret_enc = ? WHERE id = ?",
            (ks.encrypt_field(secret, f"users:{user['id']}:totp_secret"), user["id"]),
        )
        db.commit()

    if request.method == "POST":
        code = request.form.get("code", "")
        if verify_totp_code(secret, code, current_app.config["TOTP_VALID_WINDOW"]):
            db.execute("UPDATE users SET totp_enabled = 1 WHERE id = ?", (user["id"],))
            mark_session_mfa_verified(db, sess["session_id"])
            log_event(
                db, ks,
                actor_user_id=user["id"], actor_username=user["username"],
                actor_role=user["role"], action="MFA_ENROLLED",
                target_type="user", target_id=user["id"],
                details="User enrolled TOTP authenticator", ip_address=request.remote_addr,
            )
            flash("Authenticator enrolled and verified!", "success")
            resp = redirect(url_for("main.dashboard"))
            if current_app.config.get("STATELESS_SESSIONS"):
                now_iso = utc_now_iso()
                updated = make_stateless_session_cookie(
                    {
                        "session_id": sess["session_id"],
                        "user_id": sess["user_id"],
                        "role": sess["role"],
                        "csrf_token": sess["csrf_token"],
                        "mfa_verified": True,
                        "mfa_verified_at": now_iso,
                        "created_at": sess["created_at"],
                        "last_seen_at": now_iso,
                    },
                    ks,
                )
                return _set_session_cookie(resp, updated)
            return resp
        flash("Code did not match. Scan the QR code and enter the current 6-digit code.", "danger")
        qr_svg = totp_qr_svg(user["username"], secret)
        return render_template("mfa_setup.html", secret=secret, qr_svg=qr_svg), 401

    qr_svg = totp_qr_svg(user["username"], secret)
    return render_template("mfa_setup.html", secret=secret, qr_svg=qr_svg)


@bp.route("/logout", methods=["POST"])
@csrf_protect
def logout():
    sess = getattr(g, "session", None)
    if sess:
        db = get_db()
        revoke_session(db, sess["session_id"])
        log_event(
            db, current_app.keystore,
            actor_user_id=sess["user_id"], actor_username=sess["username"],
            actor_role=sess["role"], action="LOGOUT",
            details="Session revoked by user", ip_address=request.remote_addr,
        )
    resp = redirect(url_for("main.login"))
    resp.delete_cookie(current_app.config["AUTH_COOKIE_NAME"])
    flash("You have been signed out safely.", "info")
    return resp


# --------------------------------------------------------------- Dashboard
@bp.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    ks = current_app.keystore
    sess = g.session
    role = sess["role"]

    stats = {}
    if role == "customer":
        cust = db.execute("SELECT * FROM customers WHERE user_id = ?", (sess["user_id"],)).fetchone()
        loans = db.execute(
            "SELECT * FROM loans WHERE customer_id = ? ORDER BY id DESC", (cust["id"],)
        ).fetchall() if cust else []
        customer_data = None
        if cust:
            try:
                customer_data = decrypt_customer_row(cust, ks)
            except DecryptionError:
                log_event(
                    db, ks,
                    actor_user_id=sess["user_id"], actor_username=sess["username"],
                    actor_role=sess["role"], action="DECRYPTION_TAMPER_DETECTED",
                    target_type="customer", target_id=cust["id"],
                    details="AES-256-GCM tag/AAD verification failed on customer dashboard",
                    ip_address=request.remote_addr,
                )
                flash("SECURITY ALERT: Your profile failed its AES-GCM integrity check. Please contact support.", "danger")
        stats = {"customer": customer_data, "loans": loans}
    else:
        stats["total_customers"] = db.execute("SELECT COUNT(*) FROM customers").fetchone()[0]
        stats["pending_loans"] = db.execute("SELECT COUNT(*) FROM loans WHERE status = 'pending'").fetchone()[0]
        stats["approved_loans"] = db.execute("SELECT COUNT(*) FROM loans WHERE status = 'approved'").fetchone()[0]
        stats["rejected_loans"] = db.execute("SELECT COUNT(*) FROM loans WHERE status = 'rejected'").fetchone()[0]
        if has_permission(role, "loan:decide"):
            stats["queue"] = db.execute(
                """
                SELECT l.id, c.full_name, l.amount_pkr, l.tenure_months, l.purpose
                FROM loans l JOIN customers c ON c.id = l.customer_id
                WHERE l.status = 'pending' ORDER BY l.id LIMIT 5
                """
            ).fetchall()
        if role in ("auditor", "admin"):
            stats["chain"] = verify_audit_chain(db, ks)
            stats["recent_audit"] = db.execute(
                "SELECT * FROM audit_log ORDER BY id DESC LIMIT 8"
            ).fetchall()

    return render_template("dashboard.html", stats=stats)


# --------------------------------------------------------------- Customers
@bp.route("/customers")
@login_required
def customers_list():
    sess = g.session
    role = sess["role"]
    db = get_db()

    if role == "customer":
        return redirect(url_for("main.dashboard"))

    if not (has_permission(role, "customer:list") or has_permission(role, "customer:list_masked")):
        log_event(
            db, current_app.keystore,
            actor_user_id=sess["user_id"], actor_username=sess["username"],
            actor_role=role, action="ACCESS_DENIED",
            target_type="endpoint", target_id="/customers",
            details=f"Role '{role}' cannot access customer records (separation of duties)",
            ip_address=request.remote_addr,
        )
        abort(403)

    rows = db.execute("SELECT * FROM customers ORDER BY id DESC").fetchall()
    # Even loan officers see masked list by default; decrypt happens per-customer
    # on detail view so every PII access is individually audit-logged!
    customers = [mask_customer_row(r) for r in rows]
    return render_template(
        "customers.html",
        customers=customers,
        can_decrypt=has_permission(role, "customer:read_pii"),
        can_create=has_permission(role, "customer:create"),
    )


@bp.route("/customers/<int:customer_id>")
@permission_required("customer:read_pii")
def customer_detail(customer_id: int):
    db = get_db()
    ks = current_app.keystore
    sess = g.session

    row = db.execute("SELECT * FROM customers WHERE id = ?", (customer_id,)).fetchone()
    if not row:
        abort(404)

    try:
        customer = decrypt_customer_row(row, ks)
    except DecryptionError:
        log_event(
            db, ks,
            actor_user_id=sess["user_id"], actor_username=sess["username"],
            actor_role=sess["role"], action="DECRYPTION_TAMPER_DETECTED",
            target_type="customer", target_id=customer_id,
            details="AES-256-GCM tag/AAD verification failed while decrypting customer PII",
            ip_address=request.remote_addr,
        )
        flash("SECURITY ALERT: Customer record failed AES-GCM integrity check (possible DB tampering)!", "danger")
        return redirect(url_for("main.customers_list"))

    log_event(
        db, ks,
        actor_user_id=sess["user_id"], actor_username=sess["username"],
        actor_role=sess["role"], action="CUSTOMER_PII_ACCESSED",
        target_type="customer", target_id=customer_id,
        details=f"Decrypted PII for customer #{customer_id} ({row['full_name']})",
        ip_address=request.remote_addr,
    )

    loans = db.execute(
        "SELECT * FROM loans WHERE customer_id = ? ORDER BY id DESC", (customer_id,)
    ).fetchall()
    return render_template("customer_detail.html", customer=customer, loans=loans)


@bp.route("/customers/new", methods=["GET", "POST"])
@permission_required("customer:create")
@csrf_protect
def customer_new():
    if request.method == "POST":
        db = get_db()
        ks = current_app.keystore
        sess = g.session

        full_name = (request.form.get("full_name") or "").strip()
        cnic = (request.form.get("cnic") or "").strip()
        phone = (request.form.get("phone") or "").strip()
        income = (request.form.get("income_pkr") or "").strip()
        history = (request.form.get("repayment_history") or "New customer - no prior loans").strip()

        if not (full_name and cnic and phone and income):
            flash("All customer fields are required.", "danger")
            return render_template("customer_new.html"), 400

        cnic_digits = "".join(ch for ch in cnic if ch.isdigit())
        if len(cnic_digits) != 13:
            flash("CNIC must contain 13 digits (e.g. 61101-1234567-1).", "danger")
            return render_template("customer_new.html"), 400

        try:
            income_val = int(income)
        except ValueError:
            flash("Monthly income must be a valid number.", "danger")
            return render_template("customer_new.html"), 400
        if income_val < 1_000:
            flash("Monthly income must be at least PKR 1,000.", "danger")
            return render_template("customer_new.html"), 400
        income = str(income_val)

        # Check duplicate CNIC via blind index (without decrypting existing rows!)
        idx = ks.blind_index(cnic)
        if db.execute("SELECT id FROM customers WHERE cnic_index = ?", (idx,)).fetchone():
            flash("A customer with this CNIC is already registered.", "warning")
            return render_template("customer_new.html"), 409

        cid = create_customer_record(
            db, ks,
            user_id=None,
            full_name=full_name,
            cnic=cnic,
            phone=phone,
            income_pkr=income,
            repayment_history=history,
            created_at=utc_now_iso(),
        )
        log_event(
            db, ks,
            actor_user_id=sess["user_id"], actor_username=sess["username"],
            actor_role=sess["role"], action="CUSTOMER_CREATED",
            target_type="customer", target_id=cid,
            details=f"Onboarded customer #{cid} ({full_name}) with AES-256-GCM envelope encryption",
            ip_address=request.remote_addr,
        )
        flash(f"Customer #{cid} created and encrypted at rest.", "success")
        return redirect(url_for("main.customer_detail", customer_id=cid))

    return render_template("customer_new.html")


# ------------------------------------------------------------------ Loans
@bp.route("/loans")
@login_required
def loans_list():
    db = get_db()
    ks = current_app.keystore
    sess = g.session
    role = sess["role"]

    if role == "customer":
        cust = db.execute("SELECT id FROM customers WHERE user_id = ?", (sess["user_id"],)).fetchone()
        rows = db.execute(
            """
            SELECT l.*, c.full_name AS customer_name, c.cnic_last4, u.username AS officer_name
            FROM loans l
            JOIN customers c ON c.id = l.customer_id
            LEFT JOIN users u ON u.id = l.decided_by
            WHERE l.customer_id = ?
            ORDER BY l.id DESC
            """,
            (cust["id"],),
        ).fetchall() if cust else []
    elif has_permission(role, "loan:list_all"):
        rows = db.execute(
            """
            SELECT l.*, c.full_name AS customer_name, c.cnic_last4, u.username AS officer_name
            FROM loans l
            JOIN customers c ON c.id = l.customer_id
            LEFT JOIN users u ON u.id = l.decided_by
            ORDER BY l.id DESC
            """
        ).fetchall()
    else:
        log_event(
            db, ks,
            actor_user_id=sess["user_id"], actor_username=sess["username"],
            actor_role=role, action="ACCESS_DENIED",
            target_type="endpoint", target_id="/loans",
            details=f"Role '{role}' cannot list loan applications",
            ip_address=request.remote_addr,
        )
        abort(403)

    verifications = {r["id"]: verify_loan_row(r, ks) for r in rows}
    step_up_needed = not is_step_up_fresh(sess, current_app.config["STEP_UP_WINDOW_MIN"])
    demo_totp = None
    if has_permission(role, "loan:decide") and _demo_totp_enabled():
        cur_user = db.execute("SELECT * FROM users WHERE id = ?", (sess["user_id"],)).fetchone()
        demo_totp = _current_user_totp(ks, cur_user)
    return render_template(
        "loans.html",
        loans=rows,
        verifications=verifications,
        can_decide=has_permission(role, "loan:decide"),
        can_apply=has_permission(role, "loan:apply"),
        step_up_threshold=current_app.config["STEP_UP_AMOUNT_PKR"],
        step_up_needed=step_up_needed,
        demo_totp=demo_totp,
    )


@bp.route("/loans/apply", methods=["GET", "POST"])
@permission_required("loan:apply")
@csrf_protect
def loan_apply():
    db = get_db()
    ks = current_app.keystore
    sess = g.session
    cust = db.execute("SELECT * FROM customers WHERE user_id = ?", (sess["user_id"],)).fetchone()
    if not cust:
        flash("No customer profile linked to your account.", "warning")
        return redirect(url_for("main.dashboard"))

    if request.method == "POST":
        try:
            amount = int(request.form.get("amount_pkr", "0"))
            tenure = int(request.form.get("tenure_months", "0"))
        except ValueError:
            flash("Amount and tenure must be valid numbers.", "danger")
            return render_template("loan_apply.html"), 400

        purpose = (request.form.get("purpose") or "").strip()
        if amount < 5_000 or amount > 1_000_000 or tenure < 1 or tenure > 60 or not purpose:
            flash("Loan amount must be 5,000–1,000,000 PKR, tenure 1–60 months, and purpose required.", "danger")
            return render_template("loan_apply.html"), 400

        cur = db.execute(
            """
            INSERT INTO loans (customer_id, amount_pkr, tenure_months, purpose, status, applied_at)
            VALUES (?, ?, ?, ?, 'pending', ?)
            """,
            (cust["id"], amount, tenure, purpose, utc_now_iso()),
        )
        lid = cur.lastrowid
        log_event(
            db, ks,
            actor_user_id=sess["user_id"], actor_username=sess["username"],
            actor_role=sess["role"], action="LOAN_APPLIED",
            target_type="loan", target_id=lid,
            details=f"Applied for PKR {amount:,} over {tenure} months ({purpose})",
            ip_address=request.remote_addr,
        )
        flash(f"Loan application #{lid} submitted for review.", "success")
        return redirect(url_for("main.loans_list"))

    return render_template("loan_apply.html")


@bp.route("/loans/<int:loan_id>/decide", methods=["POST"])
@permission_required("loan:decide")
@csrf_protect
def loan_decide(loan_id: int):
    db = get_db()
    ks = current_app.keystore
    sess = g.session

    loan = db.execute("SELECT * FROM loans WHERE id = ?", (loan_id,)).fetchone()
    if not loan:
        abort(404)
    if loan["status"] != "pending":
        flash(f"Loan #{loan_id} has already been {loan['status']}.", "warning")
        return redirect(url_for("main.loans_list"))

    decision = request.form.get("decision")
    notes = (request.form.get("notes") or "").strip()
    if decision not in ("approved", "rejected"):
        abort(400)

    # Step-up MFA for high-value loans (>= 200,000 PKR)
    if loan["amount_pkr"] >= current_app.config["STEP_UP_AMOUNT_PKR"]:
        if not is_step_up_fresh(sess, current_app.config["STEP_UP_WINDOW_MIN"]):
            totp_code = request.form.get("step_up_totp", "")
            user = db.execute("SELECT * FROM users WHERE id = ?", (sess["user_id"],)).fetchone()
            try:
                secret = ks.decrypt_field(user["totp_secret_enc"], f"users:{user['id']}:totp_secret")
            except DecryptionError:
                log_event(
                    db, ks,
                    actor_user_id=sess["user_id"], actor_username=sess["username"],
                    actor_role=sess["role"], action="DECRYPTION_TAMPER_DETECTED",
                    target_type="user", target_id=sess["user_id"],
                    details="AES-256-GCM verification failed during step-up MFA check",
                    ip_address=request.remote_addr,
                )
                flash("SECURITY ALERT: Authenticator secret integrity check failed.", "danger")
                return redirect(url_for("main.loans_list"))
            if not verify_totp_code(secret, totp_code, current_app.config["TOTP_VALID_WINDOW"]):
                if totp_code.strip():
                    newly_locked = record_failed_mfa(
                        db, user, ks, request.remote_addr or "unknown", current_app.config,
                        session_id=sess["session_id"], revoke_on_lock=True, context="step-up TOTP",
                    )
                    if newly_locked:
                        resp = redirect(url_for("main.login"))
                        resp.delete_cookie(current_app.config["AUTH_COOKIE_NAME"])
                        flash("Too many failed step-up MFA attempts. Account locked for 15 minutes.", "danger")
                        return resp
                else:
                    log_event(
                        db, ks,
                        actor_user_id=sess["user_id"], actor_username=sess["username"],
                        actor_role=sess["role"], action="STEP_UP_MFA_REQUIRED",
                        target_type="loan", target_id=loan_id,
                        details=f"High-value loan (PKR {loan['amount_pkr']:,}) requires fresh TOTP",
                        ip_address=request.remote_addr,
                    )
                flash(
                    f"Step-up MFA required: loan >= PKR {current_app.config['STEP_UP_AMOUNT_PKR']:,}. "
                    "Enter a fresh 6-digit TOTP code to sign this decision.",
                    "warning",
                )
                return redirect(url_for("main.loans_list"))
            reset_failed_logins(db, user["id"])
            mark_session_mfa_verified(db, sess["session_id"])

    decided_at = utc_now_iso()
    payload = build_decision_payload(
        loan_id=loan["id"],
        customer_id=loan["customer_id"],
        amount_pkr=loan["amount_pkr"],
        tenure_months=loan["tenure_months"],
        status=decision,
        decided_by=sess["user_id"],
        decided_at=decided_at,
        decision_notes=notes,
    )
    sig = sign_loan_decision(ks, payload)

    db.execute(
        """
        UPDATE loans
        SET status = ?, decided_by = ?, decided_at = ?, decision_notes = ?, decision_sig = ?
        WHERE id = ?
        """,
        (decision, sess["user_id"], decided_at, notes, sig, loan_id),
    )
    log_event(
        db, ks,
        actor_user_id=sess["user_id"], actor_username=sess["username"],
        actor_role=sess["role"], action=f"LOAN_{decision.upper()}",
        target_type="loan", target_id=loan_id,
        details=f"Loan #{loan_id} (PKR {loan['amount_pkr']:,}) {decision}; Ed25519 sig={sig[:16]}...",
        ip_address=request.remote_addr,
    )
    flash(f"Loan #{loan_id} {decision} and cryptographically signed (Ed25519).", "success")
    return redirect(url_for("main.loans_list"))


@bp.route("/loans/<int:loan_id>/verify")
@permission_required("loan:verify_sig")
def loan_verify(loan_id: int):
    db = get_db()
    ks = current_app.keystore
    loan = db.execute(
        """
        SELECT l.*, c.full_name AS customer_name, c.cnic_last4, u.username AS officer_name
        FROM loans l
        JOIN customers c ON c.id = l.customer_id
        LEFT JOIN users u ON u.id = l.decided_by
        WHERE l.id = ?
        """,
        (loan_id,),
    ).fetchone()
    if not loan:
        abort(404)
    result = verify_loan_row(loan, ks)
    return render_template("loan_verify.html", loan=loan, result=result, pubkey_pem=ks.public_key_pem())


# --------------------------------------------------------- Audit & Admin
@bp.route("/audit")
@permission_required("audit:read")
def audit_view():
    db = get_db()
    ks = current_app.keystore
    chain = verify_audit_chain(db, ks)
    entries = db.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT 200").fetchall()
    return render_template("audit.html", entries=entries, chain=chain, pubkey_pem=ks.public_key_pem())


@bp.route("/audit/public-key.pem")
@permission_required("audit:read")
def audit_public_key():
    return Response(
        current_app.keystore.public_key_pem(),
        mimetype="application/x-pem-file",
        headers={"Content-Disposition": "attachment; filename=securevault_ed25519_pub.pem"},
    )


@bp.route("/admin/users", methods=["GET", "POST"])
@permission_required("admin:users")
@csrf_protect
def admin_users():
    db = get_db()
    ks = current_app.keystore
    sess = g.session

    if request.method == "POST":
        action = request.form.get("action")
        target_id = request.form.get("user_id", type=int)
        target = db.execute("SELECT * FROM users WHERE id = ?", (target_id,)).fetchone()
        if not target:
            abort(404)

        if action == "unlock":
            reset_failed_logins(db, target_id)
            log_event(
                db, ks,
                actor_user_id=sess["user_id"], actor_username=sess["username"],
                actor_role=sess["role"], action="USER_UNLOCKED",
                target_type="user", target_id=target_id,
                details=f"Admin unlocked account '{target['username']}'",
                ip_address=request.remote_addr,
            )
            flash(f"Account '{target['username']}' unlocked.", "success")
        elif action == "revoke_sessions":
            db.execute("UPDATE sessions SET revoked = 1 WHERE user_id = ?", (target_id,))
            db.commit()
            log_event(
                db, ks,
                actor_user_id=sess["user_id"], actor_username=sess["username"],
                actor_role=sess["role"], action="SESSIONS_REVOKED",
                target_type="user", target_id=target_id,
                details=f"Admin revoked all sessions for '{target['username']}'",
                ip_address=request.remote_addr,
            )
            flash(f"Revoked all active sessions for '{target['username']}'.", "info")
        else:
            flash("Unknown admin action.", "warning")
        return redirect(url_for("main.admin_users"))

    users = db.execute("SELECT * FROM users ORDER BY id ASC").fetchall()
    lock_states = {u["id"]: is_account_locked(u) for u in users}
    return render_template("admin_users.html", users=users, lock_states=lock_states)


@bp.route("/security-status")
@permission_required("admin:security_status")
def security_status():
    db = get_db()
    ks = current_app.keystore
    chain = verify_audit_chain(db, ks)
    all_unrevoked = db.execute(
        """
        SELECT s.*, u.username, u.totp_enabled FROM sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.revoked = 0 AND u.is_active = 1
        ORDER BY s.last_seen_at DESC
        """
    ).fetchall()
    active_sessions = [s for s in all_unrevoked if is_session_within_timeouts(s, current_app.config)]
    alerts = db.execute(
        """
        SELECT * FROM audit_log
        WHERE action IN (
            'LOGIN_FAILED', 'ACCOUNT_LOCKED', 'RATE_LIMIT_BLOCKED',
            'ACCESS_DENIED', 'CSRF_BLOCKED', 'SESSION_TAMPER_DETECTED',
            'DECRYPTION_TAMPER_DETECTED', 'MFA_FAILED'
        )
        ORDER BY id DESC LIMIT 30
        """
    ).fetchall()
    return render_template(
        "security_status.html",
        chain=chain,
        active_sessions=active_sessions,
        alerts=alerts,
        staff_roles=current_app.config["STAFF_ROLES"],
    )
