# API Specification Summary (v1)

Interactive OpenAPI / Swagger UI is available at `/docs` when running the backend.

## Key Endpoints
- `GET /health` — Service health & integration mode (`simulated_psp_sandbox`).
- `GET /api/v1/public/threat-pulse` — Aggregate telemetry counts (zero PII).
- `POST /api/v1/auth/citizen/request-otp` & `POST /api/v1/auth/citizen/verify-otp` — Citizen mobile OTP login (sandbox OTP: `123456`).
- `POST /api/v1/auth/staff/login` — Government/Bank SOC login with mandatory MFA (`246810` in sandbox).
- `DELETE /api/v1/auth/privacy/erase-my-history` — DPDP Act personal scan erasure.
- `POST /api/v1/analyze/transaction` — Real-time UPI risk scoring & explainability.
- `POST /api/v1/simulate/psp-stream` — Generate simulated authorized PSP sandbox events.
- `POST /api/v1/analyze/message` — Consent-gated 17-language scam message analysis.
- `POST /api/v1/analyze/url` — Phishing domain, shortener, redirect & `.apk` download inspection.
- `POST /api/v1/analyze/qr` — `upi://pay` URI & QR link analyzer.
- `POST /api/v1/analyze/screenshot` — Image receipt metadata/tampering & caption check.
- `GET /api/v1/upi/check/{upi_id}` — Masked UPI ID community & graph reputation lookup.
- `POST /api/v1/reports` — Submit encrypted fraud report with duplicate suppression.
- `GET /api/v1/reports/investigations` — RBAC+MFA protected full investigation queue.
- `PATCH /api/v1/reports/{report_id}/review` — Analyst verification & retraining gate update.
- `GET /api/v1/reports/export` — RBAC+MFA protected CSV export.
- `GET /api/v1/admin/dashboard/overview` — SOC KPIs, state/district geo breakdown, time-series & forecast.
- `GET /api/v1/admin/models/governance` — Held-out metrics, PSI drift, quarantined candidates.
- `POST /api/v1/admin/models/retrain-verified` — Retrain strictly excluding unverified citizen reports.
- `GET /api/v1/admin/audit-logs` — Hash-chained audit log viewer + cryptographic chain verifier.
- `GET /api/v1/graph/network` & `POST /api/v1/graph/link` — Fraud network graph & GNN propagation.
- `POST /api/v1/assistant/chat` — AI Cybersecurity Assistant with credential leakage redaction.
- `WS /ws/alerts` — Real-time WebSocket fraud alert stream.
