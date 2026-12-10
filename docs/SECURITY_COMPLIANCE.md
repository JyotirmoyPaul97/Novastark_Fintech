# Security, Privacy & Regulatory Compliance Design

## Indian & US Regulatory Alignment
- **DPDP Act (India)**: Explicit consent recording (`ConsentRecord`), purpose limitation, PII minimization, and citizen self-service erasure (`DELETE /api/v1/auth/privacy/erase-my-history`).
- **RBI / NPCI / I4C**: Strict separation between sandbox analysis and authorized PSP rail interception; PII-free ML training datasets via salted SHA-256 pseudonymization (`anonymize_identifier`).
- **US Interagency (CISA / FinCEN)**: Cross-border threat intelligence schema supporting country-tagged fraud infrastructure & liaison RBAC roles.

## Cryptographic & Access Controls
- **Encryption at Rest**: Sensitive report identifiers and evidence descriptions encrypted using `cryptography.fernet` (`encrypt_sensitive_text`).
- **RBAC + MFA**: Government SOC endpoints enforce role checks (`bank_analyst`, `soc_investigator`, `gov_admin`) and `mfa_verified=True`.
- **Immutable Audit Logs**: Every sensitive login, report submission, verification decision, export, and model retraining action appends to `AuditLog` with SHA-256 hash chaining (`prev_hash` -> `entry_hash`), verifiable via `verify_audit_chain`.
- **Credential Guardrail**: Both `assistant.py` and `multilingual_nlp.py` detect and redact accidental UPI PIN, ATM PIN, OTP, CVV, or password disclosures before persistence.
