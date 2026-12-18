"""
Benchmark SecureVault's cryptographic primitives on the actual lab hardware.

Produces concrete latency measurements to justify our "Performance vs. strength
of cryptography" trade-offs in the Design Note (e.g., why Argon2id 64 MiB t=3
was chosen over 256 MiB, why AES-256-GCM is negligible for 500 customers, and
why Ed25519 is preferred over RSA-4096).
"""
from __future__ import annotations

import platform
import statistics
import sys
import tempfile
import time
from pathlib import Path

from argon2 import PasswordHasher, Type
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from securevault.crypto import KeyStore


def bench(fn, runs: int = 20) -> tuple[float, float]:
    times = []
    for _ in range(runs):
        t0 = time.perf_counter()
        fn()
        times.append((time.perf_counter() - t0) * 1000.0)
    return statistics.mean(times), statistics.median(times)


def main():
    print(f"Hardware: {platform.processor() or platform.machine()} | OS: {platform.platform()}")
    print("-" * 72)

    # 1. Password hashing: compare Argon2id tiers
    for label, m_kib, t_cost in [
        ("Argon2id (19 MiB, t=2, p=1) [OWASP min]", 19 * 1024, 2),
        ("Argon2id (64 MiB, t=3, p=2) [CHOSEN]   ", 64 * 1024, 3),
        ("Argon2id (256 MiB, t=4, p=2) [Heavy]   ", 256 * 1024, 4),
    ]:
        ph = PasswordHasher(time_cost=t_cost, memory_cost=m_kib, parallelism=2 if m_kib >= 64 * 1024 else 1, type=Type.ID)
        mean_ms, med_ms = bench(lambda: ph.hash("OfficerVault!2026"), runs=5)
        print(f"{label}: mean={mean_ms:7.2f} ms  median={med_ms:7.2f} ms")

    with tempfile.TemporaryDirectory() as td:
        ks = KeyStore(Path(td)).load()

        # 2. AES-256-GCM envelope encryption + decryption
        ct_holder = [None]
        enc_mean, _ = bench(lambda: ct_holder.__setitem__(0, ks.encrypt_field("61101-1234567-1", "customers:1:cnic")), runs=200)
        dec_mean, _ = bench(lambda: ks.decrypt_field(ct_holder[0], "customers:1:cnic"), runs=200)
        print(f"AES-256-GCM envelope encrypt (per field) : mean={enc_mean:7.3f} ms")
        print(f"AES-256-GCM envelope decrypt (per field) : mean={dec_mean:7.3f} ms")

        # 3. HMAC-SHA256 audit entry
        hmac_mean, _ = bench(lambda: ks.mac("audit_hmac", b"sample-audit-entry-payload"), runs=500)
        print(f"HMAC-SHA256 (audit chain / session tag)  : mean={hmac_mean:7.4f} ms")

        # 4. Ed25519 vs RSA-2048 signing
        sample_payload = {"loan_id": 1, "amount_pkr": 75000, "status": "approved"}
        ed_sig = [None]
        ed_sign_ms, _ = bench(lambda: ed_sig.__setitem__(0, ks.sign(sample_payload)), runs=200)
        ed_ver_ms, _ = bench(lambda: ks.verify(sample_payload, ed_sig[0]), runs=200)
        print(f"Ed25519 sign  [CHOSEN]                   : mean={ed_sign_ms:7.3f} ms")
        print(f"Ed25519 verify [CHOSEN]                  : mean={ed_ver_ms:7.3f} ms")

        rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        rsa_sig = [None]
        rsa_sign_ms, _ = bench(
            lambda: rsa_sig.__setitem__(0, rsa_key.sign(b"loan-decision-payload", padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256())),
            runs=50,
        )
        rsa_ver_ms, _ = bench(
            lambda: rsa_key.public_key().verify(rsa_sig[0], b"loan-decision-payload", padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256()),
            runs=50,
        )
        print(f"RSA-2048 PSS sign (rejected alternative) : mean={rsa_sign_ms:7.3f} ms")
        print(f"RSA-2048 PSS verify (rejected alt.)      : mean={rsa_ver_ms:7.3f} ms")


if __name__ == "__main__":
    main()
