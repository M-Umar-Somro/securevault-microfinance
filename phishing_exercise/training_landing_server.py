"""
Safe, Ethical Local Phishing-Awareness Simulation Server.

STRICT ETHICAL SAFEGUARDS:
  * Binds to 127.0.0.1:9000 by default (local lab only).
  * NEVER reads, logs, prints, or stores any password/OTP submitted in the form.
  * Records ONLY: participant ID (`uid`), timestamp, and event type
    (`LINK_CLICKED` or `FORM_SUBMITTED`) to `phishing_exercise/results.jsonl`.
  * Immediately shows an educational debrief explaining the 4 red flags.

Usage:
  python phishing_exercise/training_landing_server.py
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, render_template_string, request

app = Flask(__name__)
LOG_PATH = Path(__file__).resolve().parent / "results.jsonl"

LANDING_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><title>SecureVault IT — MFA Sync</title>
<style>
  body{font-family:Segoe UI,sans-serif;background:#f4f6f9;margin:0;padding:40px;}
  .box{max-width:420px;margin:auto;background:#fff;border:1px solid #cbd5e1;border-radius:10px;padding:24px;}
  h2{margin-top:0;color:#0f172a;}
  label{display:block;font-weight:600;margin:10px 0 4px;font-size:0.9rem;}
  input{width:100%;padding:8px;border:1px solid #cbd5e1;border-radius:6px;box-sizing:border-box;}
  button{margin-top:14px;width:100%;padding:10px;background:#1d4ed8;color:#fff;border:none;border-radius:6px;font-weight:600;cursor:pointer;}
</style></head>
<body><div class="box">
  <h2>SecureVault MFA Token Sync</h2>
  <p style="color:#64748b;font-size:0.9rem;">Please confirm your staff credentials to sync your authenticator before the 5:00 PM audit.</p>
  <form method="post">
    <input type="hidden" name="uid" value="{{ uid }}">
    <label>Username</label><input name="username" type="text" required>
    <label>Password</label><input name="password" type="password" required>
    <button type="submit">Sync Authenticator Now</button>
  </form>
</div></body></html>"""

DEBRIEF_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><title>Phishing Awareness Debrief</title>
<style>
  body{font-family:Segoe UI,sans-serif;background:#fef3c7;margin:0;padding:40px;}
  .box{max-width:600px;margin:auto;background:#fff;border:2px solid #d97706;border-radius:10px;padding:28px;}
  h1{color:#b45309;margin-top:0;}
  li{margin-bottom:8px;}
</style></head>
<body><div class="box">
  <h1>This Was a Consented Phishing-Awareness Simulation</h1>
  <p><strong>Relax — no credentials were saved or logged.</strong> This exercise is part of our CSC232 SecureVault lab project.</p>
  <h3>4 Red Flags to Spot Next Time:</h3>
  <ol>
    <li><strong>Lookalike Sender Domain:</strong> The email came from <code>securevault-support.local</code> instead of <code>securevault.local</code>.</li>
    <li><strong>Insecure URL &amp; Wrong Port:</strong> This page is running on plain <code>http://...:9000</code> instead of the official HTTPS portal on port <code>8443</code>.</li>
    <li><strong>Artificial Urgency:</strong> Threatening account lockout before "5:00 PM" is a classic social-engineering pressure tactic.</li>
    <li><strong>Unsolicited Credential Prompt:</strong> IT Operations will never ask you to re-enter your password via an emailed link to "sync MFA".</li>
  </ol>
  <p style="color:#475569;font-size:0.9rem;">If this had been a real phish, even a stolen password would still be blocked by our mandatory TOTP 2FA — unless you also typed a live 6-digit code into the fake site (which is why phishing-resistant FIDO2/WebAuthn is our long-term recommendation).</p>
</div></body></html>"""


def _record(uid: str, event: str) -> None:
    entry = {
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "participant": uid,
        "event": event,
    }
    with LOG_PATH.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry) + "\n")


@app.route("/verify-mfa", methods=["GET", "POST"])
def verify_mfa():
    uid = request.values.get("uid", "anonymous_participant")
    if request.method == "POST":
        # INTENTIONALLY ignore request.form['password'] and ['username'] — NEVER store credentials!
        _record(uid, "FORM_SUBMITTED_NO_CREDS_STORED")
        return render_template_string(DEBRIEF_HTML)
    _record(uid, "LINK_CLICKED")
    return render_template_string(LANDING_HTML, uid=uid)


if __name__ == "__main__":
    print("[*] Starting SAFE Phishing-Awareness Simulation Server on http://127.0.0.1:9000/verify-mfa")
    print("[*] Safeguard active: zero credentials are ever logged or stored.")
    app.run(host="127.0.0.1", port=9000, debug=False)
