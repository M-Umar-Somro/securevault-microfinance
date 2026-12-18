"""
Entry point to run SecureVault Micro-Finance web server.

Usage:
  python run.py                # HTTPS on https://127.0.0.1:8443 (recommended)
  python run.py --http         # HTTP on http://127.0.0.1:5000 (local dev only)
  python run.py --lan-ip 192.168.10.10  # include server LAN IP in TLS cert
"""
from __future__ import annotations

import argparse
import ssl
from pathlib import Path

from securevault import create_app
from securevault.config import Config
from securevault.seed import DEMO_USERS, seed_demo_data
from scripts.generate_tls_cert import ensure_tls_certs


def main():
    parser = argparse.ArgumentParser(description="Run SecureVault Micro-Finance web application")
    parser.add_argument("--http", action="store_true", help="Run over plain HTTP (port 5000) instead of HTTPS")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (use 0.0.0.0 on the lab server)")
    parser.add_argument("--port", type=int, default=None, help="Bind port (default 8443 HTTPS, 5000 HTTP)")
    parser.add_argument("--lan-ip", action="append", default=[], help="Server LAN IP for TLS SAN")
    args = parser.parse_args()

    use_tls = not args.http
    port = args.port or (8443 if use_tls else 5000)

    app = create_app({"USE_TLS": use_tls})
    totp_secrets = seed_demo_data(Path(app.config["DB_PATH"]), app.keystore, app.config)

    print("\n=== SecureVault Micro-Finance ===")
    print("Demo accounts:")
    for username, _full, _email, role, pw, _mfa in DEMO_USERS:
        extra = f" | TOTP secret: {totp_secrets[username]}" if username in totp_secrets else ""
        print(f"  - {username:10s} ({role:12s}) password={pw}{extra}")
    if not totp_secrets:
        print("  (Database already seeded; run `python scripts/show_demo_totp.py` for live 6-digit staff codes.)")

    if use_tls:
        tls_dir = Path(app.config["INSTANCE_DIR"]) / "tls"
        cert_path, key_path = ensure_tls_certs(tls_dir, lan_ips=args.lan_ip)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
        print(f"\n[+] Serving HTTPS (TLS 1.2+/1.3) at https://{args.host}:{port}\n")
        app.run(host=args.host, port=port, ssl_context=ctx, debug=False)
    else:
        print(f"\n[!] Serving plain HTTP at http://{args.host}:{port} (use HTTPS for demo/production)\n")
        app.run(host=args.host, port=port, debug=False)


if __name__ == "__main__":
    main()
