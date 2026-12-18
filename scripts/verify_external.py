"""
Standalone External Auditor / Regulator Verification Tool.

Demonstrates why Ed25519 (asymmetric cryptography) was chosen for loan decisions:
  * This script receives ONLY the public key (`signing_ed25519.pub.pem`) and
    the database file — ZERO private/symmetric keys.
  * It independently verifies every approved/rejected loan decision.
"""
from __future__ import annotations

import argparse
import sqlite3
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from securevault.config import Config
from securevault.crypto import verify_with_public_key
from securevault.loans import build_decision_payload


def main():
    parser = argparse.ArgumentParser(description="Verify SecureVault loan decisions using ONLY the Ed25519 public key")
    parser.add_argument("--db", type=Path, default=Config.DB_PATH)
    parser.add_argument("--pubkey", type=Path, default=Config.KEY_DIR / "signing_ed25519.pub.pem")
    args = parser.parse_args()

    pub = serialization.load_pem_public_key(args.pubkey.read_bytes())
    conn = sqlite3.connect(str(args.db))
    conn.row_factory = sqlite3.Row
    loans = conn.execute("SELECT * FROM loans WHERE status != 'pending' ORDER BY id").fetchall()
    conn.close()

    if not loans:
        print("No decided loans found.")
        return

    all_ok = True
    for l in loans:
        payload = build_decision_payload(
            loan_id=l["id"], customer_id=l["customer_id"], amount_pkr=l["amount_pkr"],
            tenure_months=l["tenure_months"], status=l["status"],
            decided_by=l["decided_by"], decided_at=l["decided_at"],
            decision_notes=l["decision_notes"] or "",
        )
        ok = bool(l["decision_sig"]) and verify_with_public_key(pub, payload, l["decision_sig"])
        status_txt = "VALID  " if ok else "TAMPERED"
        print(f"Loan #{l['id']:3d} | PKR {l['amount_pkr']:9,} | {l['status']:8s} | Ed25519: [{status_txt}]")
        if not ok:
            all_ok = False

    sys.exit(0 if all_ok else 1)


if __name__ == "__main__":
    main()
