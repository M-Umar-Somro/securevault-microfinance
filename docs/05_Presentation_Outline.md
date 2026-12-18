# SecureVault Micro-Finance — Presentation Outline (10 Slides)

**Audience:** Class, Course Instructor, and Cluster Head / Focal Person  
**Target Duration:** 8–10 minutes (+ live demo & Q&A)

---

### Slide 1 — Title Slide
* **Title:** End-to-End Security Architecture for SecureVault Micro-Finance
* **Subtitle:** CSC232 Information Security — Final Capstone Project (Fall 2026)
* **Team Members:** `[Names & Registration Numbers]`
* **Scope:** Internal Web App (Python/Flask + SQLite) on a 3-Machine Windows Office LAN

### Slide 2 — The Problem & Four Competing Stakeholders
* Visual 2×2 grid showing the 4 stakeholders and their built-in tensions:
  * **Loan Officers** (speed, low friction) vs. **Customers** (PII confidentiality, anti-takeover)
  * **Compliance / Audit** (complete tamper-evident trail) vs. **IT Operations** (availability, low maintenance)
* *Speaker note:* "Security isn't maximizing every dial to 10; it's engineering defensible trade-offs for a 500-customer seed-stage fintech."

### Slide 3 — System Architecture Overview
* Diagram: `[2 Windows Staff Workstations]` --(TLS 1.2+/1.3 :8443 + Defender Firewall)--> `[Windows Server: Flask App]` --> `[SQLite DB (Ciphertext Only)]` + `[instance/keys/ (NTFS ACL Locked)]`.
* Highlight separation of secrets (`instance/keys/`) from data (`securevault.db`).

### Slide 4 — Cryptographic Design (Right Tool for Each Job)
* Clean table:
  * **Passwords:** Argon2id (64 MiB, t=3, p=2) + HMAC pepper -> memory-hard, defeats GPU cracking.
  * **Records at Rest:** AES-256-GCM envelope encryption + row-bound AAD + HMAC blind index -> fast AEAD, stops cross-row swapping.
  * **In Transit:** TLS 1.2+/1.3 (ECDSA P-256).
  * **Integrity:** Ed25519 signatures (asymmetric — external regulator verification) + HMAC-SHA256 audit chain (symmetric — server speed).

### Slide 5 — Performance vs. Strength (Measured on Our Hardware)
* Show actual benchmark chart/numbers from `scripts/benchmark_crypto.py`:
  * Argon2id: 19 MiB = `104 ms` | **64 MiB (Chosen) = `310 ms`** | 256 MiB (Rejected) = `1,910 ms`
  * AES-256-GCM decrypt: `0.064 ms` | Ed25519 sign: `0.254 ms` vs. RSA-2048: `5.433 ms` (**21× faster**).
* *Speaker note:* "We didn't guess our parameters — we benchmarked them on our actual Windows hardware."

### Slide 6 — Trade-Offs: Security vs. Usability & Confidentiality vs. Auditability
* **Security vs. Usability:**
  * Staff TOTP once per 8-hour shift (15-min idle); step-up TOTP *only* for loans >= PKR 200,000.
  * Customers use password-only login (optional 2FA) for fast mobile onboarding.
* **Confidentiality vs. Auditability:**
  * Auditors see masked PII (`*****-*******-5671`), full HMAC-verified audit log, and Ed25519 loan signatures — full regulatory proof without exposing customer CNICs.

### Slide 7 — Hybrid Access Control & Prevention vs. Detection
* Role matrix: `customer`, `loan_officer`, `auditor`, `admin` (highlight **Separation of Duties**: IT Admin cannot decrypt PII or approve loans).
* **Why both Prevention and Detection?**
  * Prevention (RBAC, CSRF, TLS, Firewall) stops unauthorized entry.
  * Detection (AES-GCM AAD, Ed25519, HMAC chain, signed cookies) catches insiders or post-compromise DB edits.

### Slide 8 — Windows Network & Endpoint Defence (Detection vs. False Alarms)
* **Windows Defender Firewall:** Default-deny inbound, allow TCP 8443 from office LAN only, block ports 80/5000/23/445/3389.
* **Endpoint Hardening:** NTFS ACLs on keys, disable SMBv1 & LLMNR, verify Defender & BitLocker.
* **ARP-Spoofing Detector Thresholds:**
  * Single dynamic workstation MAC change -> `INFO` (0 false alarms on Wi-Fi/dock roaming).
  * Protected Gateway/Server MAC change or duplicate MAC -> immediate `CRITICAL` alert.

### Slide 9 — Human-Layer Defence (Consented Phishing Exercise)
* Ethical scope: written consent from teammates only, local server (`127.0.0.1:9000`), **zero credentials stored**.
* Lure: *"Urgent MFA Sync Before 5:00 PM Audit"* with 4 embedded red flags.
* Results summary (`[insert your team's click/report numbers]`) + Countermeasures: SPF/DKIM/DMARC, trusted bookmarks + internal CA, FIDO2 roadmap, no-links IT policy.

### Slide 10 — Top 3 Threats, Accepted Risks & Live Demo Transition
* Condensed Top-3 Threat & Mitigation summary:
  1. Phishing / Credential Theft (High / Critical)
  2. Insider / DB Tampering & Exfiltration (Medium / Critical)
  3. LAN MITM / ARP Spoofing / Session Hijacking (Medium / High)
* **Deliberately Accepted Risks (Iteration 1):** Volumetric DDoS (internal LAN only), HSM (NTFS + BitLocker suffices for 500 customers), FIDO2 hardware keys (Phase 2).
* *Transition:* "Now let's run the live web app and our 6-attack simulation."
