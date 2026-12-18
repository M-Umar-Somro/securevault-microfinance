# SecureVault Micro-Finance — Live Demonstration Runbook (8 Minutes)

Use this step-by-step script during your live evaluation so every rubric requirement — including adverse attack/failure handling — is demonstrated smoothly and visibly.

---

## Pre-Demo Setup (2 Minutes Before Presenting)

Open **two PowerShell terminals** in the project folder:

**Terminal 1 (Start HTTPS Server):**
```powershell
.\.venv\Scripts\python.exe run.py
```
*(Wait until you see `Serving HTTPS (TLS 1.2+/1.3) at https://127.0.0.1:8443`. Open `https://127.0.0.1:8443` in your browser and accept the internal CA cert, or import `instance\tls\ca.crt` into Windows Trusted Root CA beforehand.)*

**Terminal 2 (Live TOTP Codes & Scripts):**
```powershell
.\.venv\Scripts\python.exe scripts\show_demo_totp.py
```

---

## Live Demo Flow

### 1. Authentication, TOTP MFA & Encryption at Rest (2 min)
1. **Login as Loan Officer:** Enter `officer1` / `OfficerVault!2026`.
2. **Show TOTP MFA:** Enter the live 6-digit code from Terminal 2 (`show_demo_totp.py`). Point out that staff only enter TOTP once per 8-hour shift (usability vs. security).
3. **Show Customer PII Encryption:**
   * Click **Customers** -> point out that CNICs are masked (`*****-*******-5671`) even in the directory list.
   * Click **Decrypt & View PII** on Ali Raza -> AES-256-GCM decrypts CNIC, phone, income, and repayment history, and logs `CUSTOMER_PII_ACCESSED`.
   * *(Optional terminal proof)* Run:
     ```powershell
     .\.venv\Scripts\python.exe -c "import sqlite3; c=sqlite3.connect('instance/securevault.db'); print(c.execute('SELECT full_name, cnic_enc FROM customers LIMIT 1').fetchone())"
     ```
     Show the examiner that the database contains only `sv1....` AES-256-GCM ciphertext — zero plaintext CNICs!

### 2. Loan Approval & Ed25519 Digital Signature (1.5 min)
1. Go to **Loans** as `officer1`.
2. Approve Loan #2 (PKR 50,000) with a short note -> show the green **Signature Valid** badge.
3. Click **Inspect Signature** -> show the canonical JSON payload, the 64-byte Ed25519 signature, and the public key.
4. Point out Loan #3 (PKR 250,000) marked **High-Value (Step-up MFA)** (>= PKR 200,000 requires a fresh TOTP code if > 5 minutes old).
5. In Terminal 2, run the standalone external regulator verifier (uses ONLY the public key):
   ```powershell
   .\.venv\Scripts\python.exe scripts\verify_external.py
   ```

### 3. RBAC, Separation of Duties & Confidentiality vs. Auditability (1.5 min)
1. **Logout** and sign in as `auditor1` / `AuditorVault!2026` (+ TOTP code).
2. Click **Customers** -> show that the auditor sees **masked** CNICs and `"Encrypted (PII)"`, with no decrypt button.
3. Try visiting `https://127.0.0.1:8443/customers/1` directly in the address bar -> **HTTP 403 Access Denied** (logged as `ACCESS_DENIED`!).
4. Click **Audit Trail** -> show:
   * Green **CHAIN INTACT** banner (HMAC-SHA256 hash chain verified from GENESIS).
   * The `CUSTOMER_PII_ACCESSED`, `LOAN_APPROVED`, and `ACCESS_DENIED` entries just generated!

### 4. Adverse Conditions / Live Attack Simulation (2 min)
Run the automated 6-attack verification suite in Terminal 2:
```powershell
.\.venv\Scripts\python.exe scripts\simulate_attacks.py
```
Walk the examiner through the 6 attacks handled gracefully without crashing:
1. **Modified/Forged Session Cookie** -> rejected by HMAC, logged `SESSION_TAMPER_DETECTED`.
2. **Brute-Force Attack** -> 5 failures trigger HTTP 423 lockout; other customers unaffected.
3. **RBAC Escalation** -> Customer & Auditor blocked with HTTP 403.
4. **SQLite Loan Tampering** (`75,000 -> 750,000`) -> Ed25519 signature immediately flags `TAMPERED`.
5. **SQLite Audit Tampering** -> HMAC-SHA256 chain pinpoints exact altered row (#2).
6. **Ciphertext Transplant** -> AES-256-GCM AAD verification rejects cross-row CNIC swap.

### 5. Network Defence & Ethical Phishing Kit (1 min)
1. Run the ARP-spoofing detector simulation in Terminal 2:
   ```powershell
   .\.venv\Scripts\python.exe network_defence\arp_detector.py --simulate-spoof
   ```
   Highlight: **0 false alarms** when a workstation switches Wi-Fi/Ethernet, **immediate CRITICAL alerts** when a rogue MAC spoofs the Gateway + Server.
2. Briefly show `network_defence/Configure-Firewall-Server.ps1` (default-deny inbound, allow TCP 8443 from office LAN only) and `phishing_exercise/training_landing_server.py` (zero-credential-capture debrief server).
