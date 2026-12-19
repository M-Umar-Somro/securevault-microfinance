"""
Loan decision signing & verification (asymmetric integrity with Ed25519).

Why Ed25519 here instead of HMAC?
  * Compliance/audit or an external regulator (e.g. SBP / SECP) may need to
    verify that a loan approval was genuinely issued by SecureVault's server
    and was NOT altered afterwards — WITHOUT being given the secret signing key.
  * Ed25519 gives 128-bit security with compact 64-byte signatures and fast
    sub-millisecond signing/verification.
"""
from __future__ import annotations
 
from securevault.crypto import KeyStore, verify_with_public_key


def build_decision_payload(
    *,
    loan_id: int,
    customer_id: int,
    amount_pkr: int,
    tenure_months: int,
    status: str,
    decided_by: int,
    decided_at: str,
    decision_notes: str,
) -> dict:
    """Canonical dictionary signed for every approved/rejected loan decision."""
    return {
        "loan_id": int(loan_id),
        "customer_id": int(customer_id),
        "amount_pkr": int(amount_pkr),
        "tenure_months": int(tenure_months),
        "status": status,
        "decided_by": int(decided_by),
        "decided_at": decided_at,
        "decision_notes": decision_notes or "",
    }


def sign_loan_decision(keystore: KeyStore, payload: dict) -> str:
    return keystore.sign(payload)


def verify_loan_row(loan_row, keystore: KeyStore) -> dict:
    """Verify the Ed25519 signature on a decided loan row."""
    if loan_row["status"] == "pending" or not loan_row["decision_sig"]:
        return {"signed": False, "valid": None, "reason": "Loan is still pending decision."}
    payload = build_decision_payload(
        loan_id=loan_row["id"],
        customer_id=loan_row["customer_id"],
        amount_pkr=loan_row["amount_pkr"],
        tenure_months=loan_row["tenure_months"],
        status=loan_row["status"],
        decided_by=loan_row["decided_by"],
        decided_at=loan_row["decided_at"],
        decision_notes=loan_row["decision_notes"] or "",
    )
    ok = verify_with_public_key(keystore.public_key, payload, loan_row["decision_sig"])
    return {
        "signed": True,
        "valid": ok,
        "payload": payload,
        "signature": loan_row["decision_sig"],
        "reason": "Ed25519 signature valid — decision is authentic and untampered."
        if ok
        else "SIGNATURE INVALID — loan record was tampered with after signing!",
    }
