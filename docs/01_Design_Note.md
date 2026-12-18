# SecureVault Micro-Finance — Security Architecture & Design Note

**Course:** CSC232 – Information Security (Fall 2026), COMSATS University Islamabad  
**System:** SecureVault Micro-Finance Internal Web Portal (3-Machine Windows Office LAN)  
**Target Scale:** Seed-stage fintech (~500 customers, small internal staff, modest office hardware)  

---

## 1. Executive Summary & Stakeholder Alignment

SecureVault Micro-Finance must balance four competing stakeholder priorities on a modest three-machine Windows network (one Windows server running the Python/Flask + SQLite application, two Windows staff workstations):

| Stakeholder | Primary Need | Key Controls Serving Them |
|---|---|---|
| **Loan Officers** | Fast, low-friction access to customer records and loan approvals | Once-per-shift TOTP (8-hour shift session, 15-min idle), step-up MFA only for loans >= PKR 200,000, sub-millisecond AES-GCM decryption |
| **Customers** | Confidentiality of CNIC, income, repayment history; account takeover protection | AES-256-GCM envelope encryption at rest, Argon2id + pepper passwords, per-account lockout, TLS 1.2+/1.3 in transit |
| **Compliance / Audit** | Complete, tamper-evident trail of all decisions & PII access | HMAC-SHA256 hash-chained audit log, Ed25519 digitally signed loan decisions (verifiable with public key alone), masked auditor view |
| **IT Operations** | Availability, resilience against LAN/web attacks, low maintenance | Windows Defender Firewall default-deny policy, PowerShell hardening, zero-driver Windows ARP-spoof detector, admin account-unlock & session revocation |

---

## 2. Cryptographic Architecture & Algorithm Choices

### 2.1 Why One Algorithm Was Not Used Everywhere

Different security goals require fundamentally different mathematical properties:

| Data Class | Algorithm & Parameters | Why Chosen | Main Alternative Rejected & Why |
|---|---|---|---|
| **Passwords at rest** (`securevault/auth.py`) | **HMAC-SHA256 pepper + Argon2id** (`m=64 MiB`, `t=3`, `p=2`, 16-byte random salt) | Deliberately slow and *memory-hard*, resisting GPU/ASIC offline cracking; pepper in `instance/keys/pepper.key` protects hashes even if SQLite is leaked. | **SHA-256** (too fast — billions of guesses/sec on a GPU) and **bcrypt** (72-byte password truncation and weaker memory-hardness than Argon2id). |
| **Customer PII at rest** (`securevault/crypto.py`) | **AES-256-GCM Envelope Encryption** (per-field 256-bit DEK wrapped by 256-bit KEK; 96-bit random nonce; row-bound AAD `customers:<id>:<col>`) | Fast authenticated encryption (AEAD): provides confidentiality AND detects bit-flipping or cross-row ciphertext transplants via AAD. Envelope structure allows KEK rotation without re-encrypting every record. | **AES-256-CBC** (no built-in authentication — vulnerable to padding oracle & silent tampering) and **RSA-2048** (cannot encrypt arbitrary lengths efficiently; ~100x slower). |
| **Searchable CNIC index** | **HMAC-SHA256 blind index** (`cnic_index`) | Enables duplicate-CNIC checks without storing plaintext CNICs or decrypting every row. | **Plain SHA-256** (Pakistan CNIC space is only ~10^13 values and would be brute-forceable offline without a secret key). |
| **Traffic in transit** (`scripts/generate_tls_cert.py`) | **TLS 1.2+ / TLS 1.3** with **ECDSA P-256** internal CA & server certificate | Encrypts credentials, cookies, and PII over the office LAN against passive sniffing and MITM; ECDSA P-256 is faster and smaller than RSA-2048. | **Plain HTTP** (exposes cookies and TOTP codes to any LAN sniffer) and **RSA-4096 TLS** (unnecessary handshake latency on modest hardware). |
| **Loan decision integrity** (`securevault/loans.py`) | **Ed25519 Digital Signatures** (asymmetric) | Non-repudiation & external verifiability: regulators or auditors holding *only* the public key (`signing_ed25519.pub.pem`) can verify decisions offline (`scripts/verify_external.py`) without ever touching a secret key. | **HMAC-SHA256** (requires sharing the secret key with verifiers, which would let a verifier forge decisions) and **RSA-2048 PSS** (~20x slower signing, larger 256-byte signatures vs. 64 bytes). |
| **Audit log & Session cookies** (`securevault/audit.py`, `auth.py`) | **HMAC-SHA256** (keyed hash chain & cookie tag) | High-speed symmetric integrity verified solely by the server. Keyed HMAC prevents an attacker with SQLite write access from recomputing a plain SHA-256 chain. | **Plain SHA-256 chain** (anyone with DB write access can edit row 2 and recompute hashes 2..N). |

### 2.2 Symmetric vs. Asymmetric Cryptography

* **Symmetric cryptography** (AES-256-GCM, HMAC-SHA256) is used for bulk data protection at rest, session cookies, blind indexing, and the internal audit chain because both encryption/signing and decryption/verification happen on the SecureVault server, where symmetric primitives deliver sub-millisecond performance.
* **Asymmetric cryptography** (Ed25519 for loan decisions; ECDSA P-256 + ECDHE in TLS) is used wherever *trust separation* is required: TLS authenticates the server to workstations without pre-shared passwords, and Ed25519 allows compliance/regulators to verify loan approvals using only the public key.

### 2.3 Performance vs. Strength of Cryptography (Hardware Benchmarks)

Benchmarked directly on our lab Windows 11 Intel host (`scripts/benchmark_crypto.py`):

| Primitive | Mean Latency | Design Justification |
|---|---|---|
| Argon2id (19 MiB, t=2, p=1) — OWASP min | 103.58 ms | Acceptable, but leaves headroom on our CPU. |
| **Argon2id (64 MiB, t=3, p=2) — CHOSEN** | **309.80 ms** | ~0.3 s at login is imperceptible to staff yet ~3x stronger memory-hardness than the minimum. |
| Argon2id (256 MiB, t=4, p=2) — Rejected | 1,910.18 ms | ~2 s per login + 256 MiB RAM per concurrent login risks DoS on a modest office server. |
| **AES-256-GCM envelope encrypt / decrypt** | **0.049 ms / 0.064 ms** | Negligible overhead (<0.3 ms to decrypt all 4 PII fields of a customer). |
| **HMAC-SHA256** | **0.0396 ms** | Auditing 1,000 events takes <40 ms. |
| **Ed25519 sign / verify — CHOSEN** | **0.254 ms / 0.699 ms** | **21x faster signing** than RSA-2048 PSS (5.433 ms) with equivalent 128-bit security. |

---

## 3. Authentication, MFA & Session Security (Security vs. Usability)

* **Password Policy:** Minimum 12 characters with at least 3 character classes (aligned with NIST SP 800-63B — length over arcane forced rotation).
* **Brute-Force & Password-Spraying Defence:** Per-account lockout after 5 failures for 15 minutes (temporary, avoiding permanent DoS-by-lockout) plus a per-IP rate limit of 20 attempts/minute. Generic login error messages prevent username enumeration.
* **Security vs. Usability Trade-Off (MFA):**
  * Requiring TOTP on *every* loan approval would cripple loan officers' workflow.
  * Conversely, password-only staff login leaves customer records one phished password away from compromise.
  * **Line drawn:** Staff (`loan_officer`, `auditor`, `admin`) complete TOTP once per 8-hour shift (15-minute idle timeout), with **step-up TOTP** required only for high-value loan decisions (**>= PKR 200,000**) if their last MFA check is older than 5 minutes. Customers log in with password only (optional 2FA enrolment available) so mobile/phone-based onboarding stays frictionless.
* **Session Security:** Random 256-bit server-side session IDs stored in SQLite, sent in an `HttpOnly`, `SameSite=Lax`, `Secure` (under TLS) cookie signed with HMAC-SHA256 (`<sid>.<hmac>`). Modified cookies are rejected *before* querying the database and logged as `SESSION_TAMPER_DETECTED`. All state-changing POST routes enforce per-session CSRF tokens.

---

## 4. Access Control & Confidentiality vs. Auditability

### 4.1 Hybrid Access Control Model

We rejected pure **DAC** (loan officers should never be able to delegate PII access arbitrarily) and pure **MAC** (overly rigid for a 5-person fintech team). Instead, we implemented **Hybrid RBAC + Resource Ownership + Separation of Duties** (`securevault/rbac.py`):

| Role | Permissions | Explicit Restrictions (Separation of Duties) |
|---|---|---|
| `customer` | View own decrypted profile; apply for loans; view own loans | Cannot view other customers, staff queues, or audit logs. |
| `loan_officer` | Onboard customers; view masked list; decrypt individual customer PII (audit-logged); approve/reject loans | Cannot view/edit audit logs or manage user accounts. |
| `auditor` | Read-only full audit log; verify HMAC chain & Ed25519 signatures; view **masked** customer list (`*****-*******-1234`) | Cannot decrypt raw CNIC/income; cannot approve/reject loans. |
| `admin` (IT Ops) | Unlock locked accounts; revoke sessions; view security health dashboard & audit log | **Cannot** decrypt customer PII or approve loans (prevents rogue IT fraud). |

### 4.2 Resolving Confidentiality vs. Auditability

Strong encryption often blinds auditors. SecureVault satisfies *both* stakeholders simultaneously by:
1. Keeping raw CNIC, phone, income, and repayment history AES-256-GCM encrypted in SQLite.
2. Providing auditors a **masked directory view** (`*****-*******-1234`, `"Encrypted (PII)"`) so they can correlate every loan decision and audit event to a customer ID without ever exposing plaintext financial PII.
3. Logging every single `CUSTOMER_PII_ACCESSED` decryption by a loan officer into the tamper-evident HMAC audit chain.
4. Signing every loan decision with Ed25519 so auditors can cryptographically prove decision integrity offline.

### 4.3 Prevention vs. Tamper Detection (Why Both Are Needed)

* **Prevention** (RBAC, CSRF, TLS, NTFS ACLs, Windows Firewall) stops unauthorized users from reaching data or endpoints in the first place.
* **Tamper detection** (AES-GCM auth tags + AAD, Ed25519 signatures, HMAC audit chain, signed session cookies) assumes a *breach of prevention* — e.g., a rogue insider or attacker who obtains direct SQLite file access or modifies a cookie in transit. Prevention alone fails silently if bypassed; detection alone cannot stop an active theft. Together they provide defence-in-depth.

---

## 5. Network & Endpoint Defence (Detection vs. False Alarms)

* **Windows Defender Firewall (`network_defence/Configure-Firewall-Server.ps1`):** Default-deny inbound across Domain, Private, and Public profiles; allows TCP `8443` (HTTPS) *only* from the office LAN subnet (`192.168.10.0/24`); explicitly blocks cleartext HTTP (`80`, `5000`), Telnet (`23`), SMB (`445`), and RDP (`3389`); enables dropped-packet logging.
* **Windows Hardening (`network_defence/Harden-Windows.ps1`):** Locks down NTFS ACLs on `instance/keys/` (removing `Users`/`Everyone`), disables SMBv1 and LLMNR (preventing LAN Responder credential poisoning), verifies Windows Defender real-time protection and BitLocker status.
* **ARP-Spoofing Detection & Threshold Tuning (`network_defence/arp_detector.py`):**
  * Polling `arp -a` natively on Windows requires zero kernel drivers (low IT maintenance).
  * **Threshold line (Detection vs. False Alarms):** A single MAC change on a dynamic workstation (e.g., switching from Wi-Fi to a USB-Ethernet dock) is logged as `INFO` only — preventing alert fatigue. Immediate `CRITICAL` alerts fire *only* on: (1) any MAC change on **protected static infrastructure** (default gateway or SecureVault server), (2) **duplicate unicast MAC** claiming >= 2 IPs (classic MITM), or (3) **>= 2 MAC flips** for the same dynamic IP within 60 seconds.

---

## 6. Deliberately Out-of-Scope Risks (Accepted for Iteration 1)

| Risk Not Defended Against Now | Why Acceptable for Seed Stage (500 Customers, 3-Machine LAN) | Planned Future Mitigation |
|---|---|---|
| **Volumetric DDoS attacks** | The portal is an internal LAN web app behind an office router, not exposed to the public internet. | Move customer portal behind a cloud WAF/CDN (e.g., Cloudflare) before public launch. |
| **Hardware Security Module (HSM) / Cloud KMS** | Key files stored outside the DB with strict NTFS ACLs + BitLocker provide strong cost-effective protection at seed stage; an HSM costs thousands of dollars. | Migrate KEK and Ed25519 signing key to AWS KMS / Azure Key Vault when customer volume scales past 5,000. |
| **FIDO2 / WebAuthn Hardware Keys** | TOTP authenticator apps cost \$0 and work on existing staff phones, though TOTP can be phished in real time. | Roll out FIDO2 security keys for loan officers and IT admins in Series A. |
| **Physical / Cold-Boot / Side-Channel Attacks** | Office is physically access-controlled for 3 machines; full-disk BitLocker covers theft of powered-off hardware. | Migrate server to a locked server rack or managed cloud VM. |
