# SecureVault Micro-Finance — CSC232 Final Lab Project

End-to-end security design, working internal web application, Windows network/endpoint defence suite, ethical phishing-awareness kit, and full written deliverables for **SecureVault Micro-Finance** (COMSATS University Islamabad — CSC232 Information Security, Fall 2026).

---

## Web Portal

SecureVault pairs a bank vault image and navy-and-brass palette with serif headings and clear forms. The responsive layout turns record tables into stacked rows on phones.

| Role | What you can do |
|---|---|
| Customer | Apply for a loan, track its status, view your profile, and set up optional two-factor sign-in. |
| Loan officer | Review the pending queue, search customer records, and approve or reject applications. |
| Auditor | Review masked customer records, inspect loan signatures, and check the audit trail. |
| IT administrator | Manage accounts and sessions, check security status, and review the audit trail. |

## Project Structure

```text
Final Lab Project/
├── run.py                                  # HTTPS (TLS 1.2+/1.3) server entry point
├── requirements.txt                        # Python dependencies
├── securevault/                            # Flask web application
│   ├── config.py                           # Centralised, documented security parameters
│   ├── crypto.py                           # AES-256-GCM envelope + AAD, Ed25519, HMAC, blind index
│   ├── auth.py                             # Argon2id + pepper, TOTP MFA, lockout, signed cookies
│   ├── audit.py                            # Tamper-evident HMAC-SHA256 hash-chained audit log
│   ├── rbac.py                             # Hybrid RBAC + ownership + separation of duties + CSRF
│   ├── loans.py                            # Ed25519 loan-decision signing & verification
│   ├── db.py                               # Parameterised SQLite layer & encrypted PII helpers
│   ├── routes.py                           # Web routes for all 4 stakeholder roles
│   ├── seed.py                             # Realistic demo accounts, encrypted PII & sample loans
│   ├── static/                             # Styles, record filters, and vault imagery
│   └── templates/                          # Responsive sign-in and role-based pages
├── scripts/
│   ├── generate_tls_cert.py                # ECDSA P-256 internal Root CA + server TLS cert
│   ├── show_demo_totp.py                   # Prints live 6-digit TOTP codes for demo staff
│   ├── verify_external.py                  # Standalone regulator verifier (public key ONLY)
│   ├── simulate_attacks.py                 # Automated 6-attack simulation & graceful handling
│   └── benchmark_crypto.py                 # Hardware latency benchmarks for the Design Note
├── network_defence/
│   ├── Configure-Firewall-Server.ps1       # Windows Defender Firewall default-deny policy
│   ├── Harden-Windows.ps1                  # NTFS key ACLs, SMBv1/LLMNR disable, Defender/BitLocker
│   └── arp_detector.py                     # Windows ARP-spoofing detector with tuned thresholds
├── phishing_exercise/
│   ├── consent_form.md                     # Written team consent form
│   ├── phishing_email_template.txt         # Controlled internal lure with 4 embedded red flags
│   └── training_landing_server.py          # Safe local debrief server (zero credential capture)
├── tests/
│   └── test_security.py                    # Security and role-based dashboard tests
└── docs/
    ├── 01_Design_Note.md                   # 2–4 page architecture, alternatives & trade-offs
    ├── 02_Threat_and_Mitigation_Table.md   # Top 3 threats, likelihood/impact & mitigations
    ├── 03_Phishing_Exercise_Report.md      # Ethics, results template & countermeasures
    ├── 04_Live_Demo_Script.md              # Step-by-step 8-minute live demo runbook
    └── 05_Presentation_Outline.md          # 10-slide presentation deck outline
```

---

## Run the Portal Locally

Use Python 3.11 or newer and run these commands from the project directory. The first launch seeds the demo accounts and sample loans.

**macOS or Linux**

~~~bash
python3 -m venv .venv
./.venv/bin/python -m pip install -r requirements.txt
./.venv/bin/python run.py --http
~~~

**Windows PowerShell**

```powershell
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe run.py --http
```
Open the [local sign-in page](http://127.0.0.1:5000). For the HTTPS lab demo, omit `--http` and open the [HTTPS portal](https://127.0.0.1:8443).

### Preview the customer and staff dashboards

1. Sign in as `ali` and select **Apply for a loan**. Submitted applications appear under **Loans**.
2. Open the same URL in a private window or a separate browser profile and sign in as `officer1`. This keeps both roles signed in at the same time.
3. Use the current six-digit code for `officer1` when prompted. Then select **Review pending loans** to find the customer's application.

### Demo accounts

| Username | Role | Password | MFA |
|---|---|---|---|
| `officer1` | `loan_officer` | `OfficerVault!2026` | Mandatory TOTP |
| `auditor1` | `auditor` | `AuditorVault!2026` | Mandatory TOTP |
| `admin1` | `admin` | `AdminVault!2026` | Mandatory TOTP |
| `ali` | `customer` | `CustomerAli!2026` | Optional |
| `sana` | `customer` | `CustomerSana!2026` | Optional |

Get a current six-digit code for a demo account in a second terminal.

~~~bash
./.venv/bin/python scripts/show_demo_totp.py
~~~

On Windows PowerShell, run the following command.
```powershell
.\.venv\Scripts\python.exe scripts\show_demo_totp.py
```

## Lab Tools (Windows PowerShell)

### Run Automated Tests & Lab Checks
```powershell
# Install test dependencies and run the suite
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
.\.venv\Scripts\python.exe -m pytest -v

# Run all 6 adverse-condition attack simulations
.\.venv\Scripts\python.exe scripts\simulate_attacks.py

# Benchmark cryptography on your hardware
.\.venv\Scripts\python.exe scripts\benchmark_crypto.py
```

### Run Windows Network & Endpoint Defence Tools
```powershell
# Safe read-only endpoint security audit
powershell -ExecutionPolicy Bypass -File .\network_defence\Harden-Windows.ps1 -CheckOnly

# Preview Windows Defender Firewall policy (use without -WhatIf in Admin PowerShell to apply)
powershell -ExecutionPolicy Bypass -File .\network_defence\Configure-Firewall-Server.ps1 -OfficeSubnet "192.168.10.0/24" -WhatIf

# Run ARP-spoofing detection simulation (0 false alarms on roaming, CRITICAL on gateway/server spoof)
.\.venv\Scripts\python.exe network_defence\arp_detector.py --simulate-spoof
```

### Run the Ethical Phishing-Awareness Exercise (Consented Teammates Only)
```powershell
.\.venv\Scripts\python.exe phishing_exercise\training_landing_server.py
```
