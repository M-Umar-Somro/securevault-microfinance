"""
Flask application factory for SecureVault Micro-Finance.
"""
from __future__ import annotations

from pathlib import Path

from flask import Flask, current_app, g, render_template, request

from securevault.audit import log_event
from securevault.auth import (
    hash_password,
    load_active_session,
    parse_and_verify_session_cookie,
    parse_and_verify_stateless_session_cookie,
)
from securevault.config import Config
from securevault.crypto import KeyStore
from securevault.db import close_db, get_db, init_db
from securevault.rbac import has_permission
from securevault.routes import bp


def create_app(config_override: dict | None = None) -> Flask:
    app = Flask(__name__, template_folder="templates", static_folder="static")
    app.config.from_object(Config)
    if config_override:
        app.config.update(config_override)

    # Flask's flash() needs a secret key for its client-side flash cookie;
    # auth sessions themselves are NOT stored in Flask's cookie (see auth.py).
    key_dir = Path(app.config["KEY_DIR"])
    db_path = Path(app.config["DB_PATH"])
    app.keystore = KeyStore(key_dir).load()
    app.secret_key = app.keystore.key("session_hmac")
    app.config["SESSION_COOKIE_SECURE"] = bool(
        app.config.get("USE_TLS", False) and not app.config.get("TESTING", False)
    )
    # Pre-computed dummy Argon2id hash used to equalize timing on unknown usernames
    app.dummy_password_hash = hash_password("dummy-timing-equalizer-2026!", app.keystore, app.config)

    init_db(db_path)

    app.teardown_appcontext(close_db)
    app.register_blueprint(bp)

    @app.before_request
    def _load_session():
        g.session = None
        g.cookie_tampered = False
        cookie_val = request.cookies.get(current_app.config["AUTH_COOKIE_NAME"])
        if not cookie_val:
            return
        if current_app.config.get("STATELESS_SESSIONS") and cookie_val.startswith("v1."):
            sess, tampered = parse_and_verify_stateless_session_cookie(
                cookie_val, get_db(), current_app.keystore, current_app.config
            )
            if tampered:
                g.cookie_tampered = True
                log_event(
                    get_db(),
                    current_app.keystore,
                    actor_user_id=None,
                    actor_username="unknown",
                    actor_role="anonymous",
                    action="SESSION_TAMPER_DETECTED",
                    target_type="cookie",
                    target_id=current_app.config["AUTH_COOKIE_NAME"],
                    details=f"Modified/forged session cookie rejected on {request.path}",
                    ip_address=request.remote_addr,
                )
                return
            g.session = sess
            return
        sid, tampered = parse_and_verify_session_cookie(cookie_val, current_app.keystore)
        if tampered:
            g.cookie_tampered = True
            log_event(
                get_db(),
                current_app.keystore,
                actor_user_id=None,
                actor_username="unknown",
                actor_role="anonymous",
                action="SESSION_TAMPER_DETECTED",
                target_type="cookie",
                target_id=current_app.config["AUTH_COOKIE_NAME"],
                details=f"Modified/forged session cookie rejected on {request.path}",
                ip_address=request.remote_addr,
            )
            return
        g.session = load_active_session(get_db(), sid, current_app.config)

    @app.after_request
    def _security_headers(resp):
        # Defence-in-depth HTTP response headers
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        resp.headers["Cache-Control"] = "no-store, max-age=0"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:;"
        )
        if current_app.config.get("USE_TLS") and not current_app.config.get("TESTING"):
            resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if getattr(g, "cookie_tampered", False):
            resp.delete_cookie(current_app.config["AUTH_COOKIE_NAME"])
        return resp

    @app.context_processor
    def _inject_helpers():
        return {
            "current_session": getattr(g, "session", None),
            "has_permission": has_permission,
            "demo_totp_enabled": bool(
                current_app.config.get("DEMO_TOTP_DISPLAY", False)
                and not current_app.config.get("TESTING", False)
            ),
        }

    @app.errorhandler(403)
    def _forbidden(_err):
        return render_template("error.html", code=403, title="Access Denied",
                               message="Your role does not have permission for this action. This attempt has been logged."), 403

    @app.errorhandler(404)
    def _not_found(_err):
        return render_template("error.html", code=404, title="Not Found",
                               message="The requested resource does not exist."), 404

    return app
