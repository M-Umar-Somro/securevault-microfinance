"""
Hybrid Access Control: RBAC + Resource Ownership + Separation of Duties.

Role-to-Stakeholder Mapping:
  * customer      -> Customers: view own profile, apply for loans, view own loans.
  * loan_officer  -> Loan Officers: onboard customers, view/decrypt customer PII
                     (each decrypt is audit-logged), approve/reject pending loans.
                     CANNOT edit/delete audit logs or manage user accounts.
  * auditor       -> Compliance / Audit: read-only access to the full audit log,
                     chain-integrity verifier, Ed25519 loan-decision verifier,
                     and MASKED customer records (never sees raw CNIC/income).
                     CANNOT approve loans or modify any data.
  * admin         -> IT Operations: manage accounts (unlock/deactivate), view
                     security health dashboard and audit logs.
                     CANNOT approve loans or decrypt customer financial PII
                     (enforces separation of duties!).

Every denied access attempt is logged to the tamper-evident audit chain so
privilege-escalation probes leave an immediate forensic trail.
"""
from __future__ import annotations

import hmac
from functools import wraps

from flask import abort, current_app, flash, g, redirect, request, url_for

from securevault.audit import log_event
from securevault.db import get_db

# Explicit, inspectable permission matrix (also referenced in the Design Note)
ROLE_PERMISSIONS: dict[str, set[str]] = {
    "customer": {
        "customer:read_own",
        "loan:apply",
        "loan:read_own",
    },
    "loan_officer": {
        "customer:list",
        "customer:create",
        "customer:read_pii",
        "loan:list_all",
        "loan:decide",
        "loan:verify_sig",
    },
    "auditor": {
        "customer:list_masked",
        "loan:list_all",
        "loan:verify_sig",
        "audit:read",
        "audit:verify",
    },
    "admin": {
        "admin:users",
        "admin:security_status",
        "audit:read",
        "audit:verify",
    },
}


def has_permission(role: str | None, permission: str) -> bool:
    if not role:
        return False
    return permission in ROLE_PERMISSIONS.get(role, set())


def login_required(fn):
    """Require an authenticated session (and completed MFA for staff or MFA-enrolled customers)."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        sess = getattr(g, "session", None)
        if not sess:
            flash("Please sign in to continue.", "warning")
            return redirect(url_for("main.login", next=request.path))
        is_staff = sess["role"] in current_app.config["STAFF_ROLES"]
        needs_mfa = is_staff or bool(sess["totp_enabled"])
        if needs_mfa and not sess["mfa_verified"]:
            target = "main.mfa_challenge" if sess["totp_enabled"] else "main.mfa_setup"
            return redirect(url_for(target))
        return fn(*args, **kwargs)
    return wrapper


def permission_required(permission: str):
    """Enforce RBAC permission; log any unauthorized access attempt."""
    def decorator(fn):
        @wraps(fn)
        @login_required
        def wrapper(*args, **kwargs):
            sess = g.session
            if not has_permission(sess["role"], permission):
                log_event(
                    get_db(),
                    current_app.keystore,
                    actor_user_id=sess["user_id"],
                    actor_username=sess["username"],
                    actor_role=sess["role"],
                    action="ACCESS_DENIED",
                    target_type="endpoint",
                    target_id=request.path,
                    details=f"Missing permission '{permission}' for role '{sess['role']}'",
                    ip_address=request.remote_addr,
                )
                abort(403)
            return fn(*args, **kwargs)
        return wrapper
    return decorator


def csrf_protect(fn):
    """Validate per-session CSRF token on state-changing POST requests."""
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if request.method == "POST":
            sess = getattr(g, "session", None)
            if sess:
                submitted = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token", "")
                if not hmac.compare_digest(submitted, sess["csrf_token"]):
                    log_event(
                        get_db(),
                        current_app.keystore,
                        actor_user_id=sess["user_id"],
                        actor_username=sess["username"],
                        actor_role=sess["role"],
                        action="CSRF_BLOCKED",
                        target_type="endpoint",
                        target_id=request.path,
                        details="Missing or invalid CSRF token on POST request",
                        ip_address=request.remote_addr,
                    )
                    abort(403)
        return fn(*args, **kwargs)
    return wrapper
