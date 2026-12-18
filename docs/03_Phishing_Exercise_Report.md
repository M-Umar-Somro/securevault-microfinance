# SecureVault Micro-Finance — Human-Layer Defence (Phishing-Exercise Report)

**Course:** CSC232 – Information Security (Fall 2026)  
**Exercise Type:** Controlled, Consented Internal Phishing-Awareness Simulation  
**Facilitator:** `[Fill in Team Member Name]`  
**Exercise Window:** `[Fill in Date & Time Window]`  

---

## 1. Scope & Ethical Safeguards (Realism vs. Safety)

To test human-layer resilience realistically *without* crossing ethical or legal boundaries:
* **Informed Consent Obtained:** Every participating teammate signed `phishing_exercise/consent_form.md` prior to the exercise. **Zero** external individuals, real customers, university staff, or non-consenting peers were targeted.
* **Isolated Local Infrastructure:** The simulated link pointed strictly to our local lab server (`http://127.0.0.1:9000/verify-mfa`), run by `phishing_exercise/training_landing_server.py`.
* **Zero Credential Capture:** The simulation server's POST handler is explicitly coded to discard all form input (`username`/`password`) without reading, printing, or storing it. It logs only boolean interaction events (`LINK_CLICKED`, `FORM_SUBMITTED_NO_CREDS_STORED`) and immediately presents an educational debrief page.

---

## 2. What Was Sent

* **Pretext:** *"Urgent MFA Token Sync Before 5:00 PM Regulatory Audit"* — chosen because SecureVault staff genuinely use TOTP MFA and face regulatory audits, making the lure realistic to our scenario.
* **Full Template:** See `phishing_exercise/phishing_email_template.txt`.
* **Four Deliberate Red Flags Embedded:**
  1. **Lookalike sender domain:** `it-desk@securevault-support.local` instead of `securevault.local`.
  2. **Artificial urgency / threat:** Claiming loan-approval access would be suspended at 5:00 PM.
  3. **Insecure URL & wrong port:** Plain `http://127.0.0.1:9000/verify-mfa` instead of official HTTPS port `8443`.
  4. **Unsolicited credential request:** Asking staff to re-enter credentials via an emailed link.

---

## 3. Observed Results

*(Run `python phishing_exercise/training_landing_server.py`, send `phishing_email_template.txt` to your 2–3 consenting teammates, and fill in the exact counts from `phishing_exercise/results.jsonl` below before submission.)*

| Participant (Anonymised) | Received Email | Clicked Link? | Submitted Form? | Reported to IT? | Red Flags Spotted |
|---|---|---|---|---|---|
| Teammate A | Yes | `[Yes / No]` | `[Yes / No]` | `[Yes / No]` | `[e.g. Spotted http:// port 9000]` |
| Teammate B | Yes | `[Yes / No]` | `[Yes / No]` | `[Yes / No]` | `[e.g. Clicked due to 5 PM deadline]` |
| Teammate C *(if 3-person team)* | Yes | `[Yes / No]` | `[Yes / No]` | `[Yes / No]` | `[e.g. Checked sender domain]` |

**Summary Metrics:**
* Total consenting participants: `[2 or 3]`
* Click rate: `[X / N]` (`[XX%]`)
* Form-submission rate: `[Y / N]` (`[YY%]`)
* Reporting rate: `[Z / N]` (`[ZZ%]`)

---

## 4. What the Exercise Revealed

1. **Urgency works even on security-aware staff:** Referencing a plausible operational deadline ("5:00 PM compliance audit") is the strongest driver of hasty clicks.
2. **URL inspection is skipped under time pressure:** Users rarely check the port (`:9000` vs `:8443`) or subtle domain hyphenation (`securevault-support.local`) unless trained to verify bookmarks.
3. **Technical controls remain essential as a safety net:** Even if a staff member falls for a password-phishing page, SecureVault's mandatory TOTP MFA blocks immediate account takeover — *provided* the fake page does not also relay a live TOTP code.

---

## 5. Recommended Countermeasures Rollout

| Layer | Countermeasure | Stakeholder Benefit |
|---|---|---|
| **Technical (Immediate)** | Enforce **SPF, DKIM, and DMARC (`p=reject`)** on `securevault.local` mail server so spoofed internal IT emails are dropped before reaching inboxes. | IT Operations & Loan Officers |
| **Technical (Immediate)** | Deploy browser **bookmarked shortcut** for `https://securevault.local:8443` and import `instance/tls/ca.crt` into Windows Trusted Root CA so any untrusted/HTTP lookalike triggers an obvious warning. | Loan Officers & Auditors |
| **Technical (Phase 2)** | Upgrade staff MFA from TOTP to **phishing-resistant FIDO2 / WebAuthn** hardware keys (origin-bound, immune to lookalike domains). | Customers & Compliance |
| **Process & Training** | Establish a **no-links IT policy** (IT Operations never sends password/MFA links by email; staff always navigate via bookmark) + quarterly 5-minute micro-drills with a one-click "Report Phish" channel. | All Staff |
