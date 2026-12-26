# BlastRadius KYC & Banking Data Protection Policy (Synthetic Reference)

## [POL-01] Aadhaar Number Storage and Email Prohibition
Aadhaar numbers (12-digit UIDAI identifiers) must never be transmitted in plain email bodies or stored unmasked in shared folders. Whenever an Aadhaar reference is detected in an employee mailbox, the employee must delete the mail copy, purge trash, and move KYC verification records into the masked Aadhaar Data Vault keeping only the last 4 digits (`XXXX-XXXX-1234`) for customer service lookup.

## [POL-02] PAN Card and Tax Identifier Retention
Permanent Account Number (PAN) identifiers (`ABCDE****F`) constitute sensitive financial PII. Employees must not forward unmasked PANs over internal or external email threads. Remediation requires deleting the unencrypted email attachment or masking the PAN in downstream CRM tickets before closing the task.

## [POL-03] Exposed Passwords and Shared Credentials
Plaintext passwords, temporary onboarding credentials, or API secrets found in emails (`password:`, `pwd -`, `pass hai`) carry maximum blast-radius severity because a single credential allows lateral movement across banking portals. Immediate remediation requires rotating the exposed password across all connected systems first, and only then deleting the email containing the old credential.

## [POL-04] Human-in-the-Loop Remediation Approval and Verification
Security admins must review and approve generated remediation tasks before execution. Approval alone does not close risk: a remediation task moves from `approved` to `verified` only after a subsequent mailbox rescan confirms the sensitive finding is absent. If the finding persists in a rescan, the task automatically reopens as `pending`.

## [POL-05] Scanned KYC Document OCR Hygiene
Scanned images and PDFs containing Aadhaar or PAN cards attached to emails bypass simple text filters. Employees must upload scanned customer KYC documents directly through the encrypted KYC intake portal rather than mailing photos to branch inboxes. OCR scanners must discard raw extracted text immediately after classification.

## [POL-06] Blast Radius Minimization and Least Privilege
To limit the impact of a single compromised employee mailbox (such as branch phishing incidents), employees must not retain standing access to bulk customer export folders or shared KYC drives beyond their active assignment window. Reducing downstream edges in the access graph directly lowers customer record exposure.

## [POL-07] Tamper-Evident Audit Logging and Incident Review
All authentication, scan, risk-read, and remediation-approval actions must be written to an append-only audit trail linked by sequential HMAC-SHA256 hashes (`seq`, `prev`, `hash`). Request bodies containing raw emails or PII must never enter the audit log. Security admins should verify log integrity regularly via `/audit/verify`.

## [POL-08] Zero Raw PII to External LLMs
External language models used for drafting polite employee remediation reminders must receive only aggregated finding counts and policy citations (for example `{"PAN": 1}`), never raw Aadhaar numbers, PAN strings, passwords, or email body excerpts.

## [POL-09] Leaked API Tokens and Cloud Secrets
API tokens, cloud access keys (`AKIA...`), and high-entropy service credentials (`sk-...`, `ghp_...`) exposed in mailboxes grant automated programmatic access. Remediation requires immediate key revocation in the provider console, secret rotation via a vault, and email deletion before rescan verification.

## [POL-10] Payment Cards (PCI-DSS) and Banking Contact Hygiene
Unmasked payment card numbers (13–19 digit Luhn-validated PANs), customer mobile numbers, UPI handles (`@okaxis`, `@ybl`), and bank IFSC routing details must never sit in plaintext mailbox threads. Card numbers require immediate deletion and payment-gateway tokenization (PCI-DSS v4.0 Req. 3.5), while customer contact/UPI/IFSC details must reside strictly inside the core CRM rather than email attachments.

## [POL-11] Passport KYC Identifiers and DPDP Act 2023 Safeguards
Indian passport numbers and cross-border KYC documents captured during customer onboarding fall under the Digital Personal Data Protection (DPDP) Act 2023 Section 8(5) reasonable security safeguards and RBI KYC Master Direction. Unencrypted passport identifiers in employee mailboxes must be moved to the encrypted KYC vault, redacted from email threads, and verified by a dual-control security review within 24 hours.
