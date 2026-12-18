"""
Generate an internal ECDSA P-256 TLS certificate for SecureVault HTTPS.

Why ECDSA P-256 (prime256v1) instead of RSA-2048/4096?
  * 128-bit security with ~3x faster TLS handshakes and smaller certs on
    modest office hardware.
  * For a 3-machine internal office network, we create a lightweight local
    Root CA (`instance/tls/ca.crt`) that workstations can import into
    Windows Trusted Root Certification Authorities, plus a server certificate
    (`instance/tls/server.crt` + `server.key`) valid for localhost, 127.0.0.1,
    and any supplied LAN IP (e.g. --ip 192.168.10.10).
"""
from __future__ import annotations

import argparse
import ipaddress
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def ensure_tls_certs(tls_dir: Path, lan_ips: list[str] | None = None, force: bool = False) -> tuple[Path, Path]:
    tls_dir.mkdir(parents=True, exist_ok=True)
    ca_cert_path = tls_dir / "ca.crt"
    ca_key_path = tls_dir / "ca.key"
    srv_cert_path = tls_dir / "server.crt"
    srv_key_path = tls_dir / "server.key"

    if srv_cert_path.exists() and srv_key_path.exists() and not force:
        return srv_cert_path, srv_key_path

    now = datetime.now(timezone.utc)

    # 1. Internal Root CA (ECDSA P-256)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "PK"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SecureVault Micro-Finance"),
        x509.NameAttribute(NameOID.COMMON_NAME, "SecureVault Internal Root CA"),
    ])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365 * 3))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )

    # 2. Server Certificate signed by Internal CA
    srv_key = ec.generate_private_key(ec.SECP256R1())
    srv_name = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "PK"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SecureVault Micro-Finance"),
        x509.NameAttribute(NameOID.COMMON_NAME, "securevault.local"),
    ])
    san_list: list[x509.GeneralName] = [
        x509.DNSName("localhost"),
        x509.DNSName("securevault.local"),
        x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
    ]
    for ip in lan_ips or []:
        san_list.append(x509.IPAddress(ipaddress.ip_address(ip)))

    srv_cert = (
        x509.CertificateBuilder()
        .subject_name(srv_name)
        .issuer_name(ca_name)
        .public_key(srv_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectAlternativeName(san_list), critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )

    ca_key_path.write_bytes(
        ca_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    ca_cert_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    srv_key_path.write_bytes(
        srv_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    srv_cert_path.write_bytes(srv_cert.public_bytes(serialization.Encoding.PEM))
    return srv_cert_path, srv_key_path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Generate ECDSA P-256 TLS certs for SecureVault")
    parser.add_argument("--ip", action="append", default=[], help="Extra LAN IP to include in SAN (repeatable)")
    parser.add_argument("--force", action="store_true", help="Overwrite existing certificates")
    args = parser.parse_args()
    out_dir = Path(__file__).resolve().parent.parent / "instance" / "tls"
    cert, key = ensure_tls_certs(out_dir, lan_ips=args.ip, force=args.force)
    print(f"[+] TLS server cert: {cert}")
    print(f"[+] TLS server key : {key}")
    print(f"[+] Internal Root CA: {out_dir / 'ca.crt'}  (import on Windows workstations to remove browser warnings)")
