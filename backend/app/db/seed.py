"""Database seeder for initial synthetic threat intelligence, regional analytics, graph rings, and RBAC accounts."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.core.security import (
    anonymize_identifier,
    append_audit_log,
    encrypt_sensitive_text,
    hash_secret,
    mask_phone,
    mask_upi,
)
from app.db.models import (
    AlertEvent,
    FraudEntity,
    FraudReport,
    GraphEdge,
    MessageAnalysis,
    RetrainingCandidate,
    TransactionAnalysis,
    UrlAnalysis,
    User,
)


def seed_database(db: Session) -> None:
    if db.query(User).count() > 0:
        return

    now = datetime.now(timezone.utc)

    # 1. Seed RBAC Users (Citizens + Government / Bank SOC Staff)
    users = [
        User(
            user_uid="usr-gov-meity-01",
            email="admin@meity-soc.gov.in",
            full_name="Dr. Arjun Kulkarni (MeitY / I4C Director)",
            role="gov_admin",
            agency="MeitY / I4C",
            password_hash=hash_secret("SentinelGov!2026"),
            mfa_secret="246810",
            preferred_language="en",
            sms_scan_consent=False,
        ),
        User(
            user_uid="usr-soc-i4c-02",
            email="investigator@i4c.gov.in",
            full_name="Priya Sharma (I4C Cyber Investigator)",
            role="soc_investigator",
            agency="I4C / MHA",
            password_hash=hash_secret("Investigate!2026"),
            mfa_secret="246810",
            preferred_language="hi",
            sms_scan_consent=False,
        ),
        User(
            user_uid="usr-bank-npci-03",
            email="analyst@npci-fraud.org.in",
            full_name="Rohan Deshmukh (NPCI / RBI Risk Analyst)",
            role="bank_analyst",
            agency="NPCI / RBI",
            password_hash=hash_secret("Analyst!2026"),
            mfa_secret="246810",
            preferred_language="en",
            sms_scan_consent=False,
        ),
        User(
            user_uid="usr-us-cisa-04",
            email="liaison@cisa-fincen.gov",
            full_name="Elena Vance (US CISA / FinCEN Liaison)",
            role="soc_investigator",
            agency="CISA / FinCEN (USA)",
            password_hash=hash_secret("UsLiaison!2026"),
            mfa_secret="246810",
            preferred_language="en",
            sms_scan_consent=False,
        ),
        User(
            user_uid="usr-citizen-demo-01",
            phone_hash=anonymize_identifier("9876543210"),
            phone_masked=mask_phone("9876543210"),
            full_name="Aarav Patel (Citizen)",
            role="citizen",
            agency="Citizen",
            preferred_language="en",
            sms_scan_consent=True,
        ),
    ]
    db.add_all(users)
    db.commit()

    # 2. Seed Regional Synthetic Fraud Reports (for Heatmaps, Time-Series, Investigation Queue)
    sample_reports = [
        ("RPT-2026-1001", "bank_kyc_scam", "upi_id", "kyc.verify.sbi99@ybl", "Fake SBI YONO KYC suspension SMS demanding Rs 12,500", 12500.0, "Maharashtra", "Mumbai", "IN", "Verified Fraud", "Escalated to I4C/FinCEN", 92.4, 7, 1),
        ("RPT-2026-1002", "electricity_bill_scam", "phone", "+919811223344", "Threatening power disconnection at 9:30 PM unless paid via quickpay link", 18400.0, "Delhi", "New Delhi", "IN", "Verified Fraud", "Active", 89.1, 5, 2),
        ("RPT-2026-1003", "lottery_prize_scam", "upi_id", "kbc.winner.claim@okaxis", "Claimed Rs 25L lottery win and asked Rs 4,999 processing fee", 4999.0, "Uttar Pradesh", "Noida", "IN", "Under Investigation", "Active", 84.5, 4, 2),
        ("RPT-2026-1004", "govt_scheme_scam", "url", "http://pm-kisan-claim.top/bonus", "Fake PM-Kisan bonus link harvesting UPI collect approvals", 9500.0, "Rajasthan", "Jaipur", "IN", "Verified Fraud", "Escalated to I4C/FinCEN", 94.0, 9, 3),
        ("RPT-2026-1005", "job_employment_scam", "upi_id", "hr.taskbonus.pay@ibl", "Telegram YouTube-like task scam requesting refundable deposit", 32000.0, "Karnataka", "Bengaluru", "IN", "Verified Fraud", "Active", 88.2, 6, 4),
        ("RPT-2026-1006", "loan_scam", "url", "http://fastcash-instant-loan.xyz/FastCash.apk", "Malicious APK sideload loan app extortion", 15000.0, "Telangana", "Hyderabad", "IN", "Under Investigation", "Active", 91.0, 3, 5),
        ("RPT-2026-1007", "investment_crypto_scam", "bank_account", "50100482910092", "Guaranteed 300% crypto return mule bank account", 75000.0, "Tamil Nadu", "Chennai", "IN", "Pending Verification", "Queued", 76.4, 2, 6),
        ("RPT-2026-1008", "fake_customer_care", "customer_care", "+919001122334", "Spoofed bank helpline asking to install AnyDesk remote access", 24500.0, "Gujarat", "Ahmedabad", "IN", "Verified Fraud", "Active", 90.6, 5, 7),
        ("RPT-2026-1009", "upi_collect_phishing", "qr", "upi://pay?pa=refund.desk77@axl&am=14999", "Fake OLX buyer sent debit QR code claiming buyer payment", 14999.0, "West Bengal", "Kolkata", "IN", "Under Investigation", "Active", 86.0, 4, 8),
        ("RPT-2026-1010", "bank_kyc_scam", "url", "http://irs-tax-refund-claim.xyz/verify", "Cross-border IRS/FedNow phishing portal collecting card & bank credentials", 42000.0, "California", "San Jose", "US", "Verified Fraud", "Escalated to I4C/FinCEN", 93.2, 3, 9),
        ("RPT-2026-1011", "electricity_bill_scam", "upi_id", "msedcl.desk02@ybl", "Fake MSEDCL evening bill warning", 6200.0, "Maharashtra", "Pune", "IN", "Pending Verification", "Queued", 79.5, 2, 10),
        ("RPT-2026-1012", "job_employment_scam", "phone", "+918800119922", "Part-time hotel rating task scam", 11000.0, "Kerala", "Kochi", "IN", "Rejected / False Report", "Closed", 24.0, 1, 11),
    ]

    for idx, (rid, cat, etype, eval_raw, ev_text, loss, st, dist, ctry, vstat, istat, rscore, corr, days_ago) in enumerate(sample_reports):
        ts = now - timedelta(days=days_ago, hours=idx % 12)
        masked = mask_upi(eval_raw) if etype == "upi_id" else (mask_phone(eval_raw) if etype in ("phone", "customer_care") else eval_raw[:64])
        rpt = FraudReport(
            report_id=rid,
            reporter_uid_hash=anonymize_identifier(f"citizen-{idx}"),
            fraud_category=cat,
            entity_type=etype,
            entity_value_encrypted=encrypt_sensitive_text(eval_raw),
            entity_value_masked=masked,
            entity_hash=anonymize_identifier(eval_raw),
            evidence_encrypted=encrypt_sensitive_text(ev_text),
            evidence_hash=anonymize_identifier(ev_text),
            amount_lost_inr=loss,
            state=st,
            district=dist,
            country=ctry,
            verification_status=vstat,
            investigation_status=istat,
            risk_score=rscore,
            corroboration_count=corr,
            created_at=ts,
            updated_at=ts,
        )
        db.add(rpt)

        # Quarantine one unverified report in RetrainingCandidate to demonstrate analyst gate
        if vstat == "Pending Verification":
            db.add(
                RetrainingCandidate(
                    candidate_id=f"CAND-{rid}",
                    source_report_id=rid,
                    domain_type="transaction" if etype == "upi_id" else "message",
                    anonymized_features_json=json.dumps({"entity_type": etype, "category": cat, "risk_score": rscore}),
                    proposed_label=1,
                    verified_by_analyst=False,
                )
            )
    db.commit()

    # 3. Seed Fraud Network Graph Entities & Edges (Verified Evidence vs Suspected Correlation)
    entities = [
        FraudEntity(entity_id="ENT-UPI-01", entity_type="upi_id", display_label="kyc.verify.sbi99@ybl", entity_hash=anonymize_identifier("kyc.verify.sbi99@ybl"), base_risk_score=92.0, propagated_risk_score=92.0, report_count=7, verified_malicious=True, country="IN"),
        FraudEntity(entity_id="ENT-PHN-01", entity_type="phone", display_label="+91-****3344", entity_hash=anonymize_identifier("+919811223344"), base_risk_score=89.0, propagated_risk_score=89.0, report_count=5, verified_malicious=True, country="IN"),
        FraudEntity(entity_id="ENT-URL-01", entity_type="url", display_label="sbi-kyc-update.xyz", entity_hash=anonymize_identifier("sbi-kyc-update.xyz"), base_risk_score=94.0, propagated_risk_score=94.0, report_count=8, verified_malicious=True, country="IN"),
        FraudEntity(entity_id="ENT-BNK-01", entity_type="bank_account", display_label="Mule-Acct-XXXX0092", entity_hash=anonymize_identifier("50100482910092"), base_risk_score=85.0, propagated_risk_score=85.0, report_count=4, verified_malicious=True, country="IN"),
        FraudEntity(entity_id="ENT-CMP-01", entity_type="campaign", display_label="KYC-PowerCut Ring A", entity_hash=anonymize_identifier("ring-a"), base_risk_score=90.0, propagated_risk_score=90.0, report_count=12, verified_malicious=True, country="IN"),
        FraudEntity(entity_id="ENT-UPI-02", entity_type="upi_id", display_label="msedcl.desk02@ybl", entity_hash=anonymize_identifier("msedcl.desk02@ybl"), base_risk_score=74.0, propagated_risk_score=74.0, report_count=2, verified_malicious=False, country="IN"),

        FraudEntity(entity_id="ENT-UPI-03", entity_type="upi_id", display_label="hr.taskbonus.pay@ibl", entity_hash=anonymize_identifier("hr.taskbonus.pay@ibl"), base_risk_score=88.0, propagated_risk_score=88.0, report_count=6, verified_malicious=True, country="IN"),
        FraudEntity(entity_id="ENT-URL-02", entity_type="url", display_label="pm-kisan-claim.top", entity_hash=anonymize_identifier("pm-kisan-claim.top"), base_risk_score=93.0, propagated_risk_score=93.0, report_count=9, verified_malicious=True, country="IN"),
        FraudEntity(entity_id="ENT-URL-03", entity_type="url", display_label="irs-tax-refund-claim.xyz", entity_hash=anonymize_identifier("irs-tax-refund-claim.xyz"), base_risk_score=91.0, propagated_risk_score=91.0, report_count=3, verified_malicious=True, country="US"),
        FraudEntity(entity_id="ENT-PHN-02", entity_type="phone", display_label="+91-****2334", entity_hash=anonymize_identifier("+919001122334"), base_risk_score=87.0, propagated_risk_score=87.0, report_count=5, verified_malicious=True, country="IN"),
    ]
    db.add_all(entities)

    edges = [
        GraphEdge(source_entity_id="ENT-UPI-01", target_entity_id="ENT-CMP-01", relation_type="campaign_member", evidence_status="verified_evidence", confidence=0.96),
        GraphEdge(source_entity_id="ENT-URL-01", target_entity_id="ENT-CMP-01", relation_type="phishing_lure", evidence_status="verified_evidence", confidence=0.95),
        GraphEdge(source_entity_id="ENT-PHN-01", target_entity_id="ENT-CMP-01", relation_type="caller_callback", evidence_status="verified_evidence", confidence=0.92),
        GraphEdge(source_entity_id="ENT-UPI-01", target_entity_id="ENT-BNK-01", relation_type="payout_settlement", evidence_status="verified_evidence", confidence=0.94),
        GraphEdge(source_entity_id="ENT-UPI-02", target_entity_id="ENT-PHN-01", relation_type="shared_device_subnet", evidence_status="suspected_correlation", confidence=0.68),
        GraphEdge(source_entity_id="ENT-UPI-03", target_entity_id="ENT-PHN-02", relation_type="telegram_handler", evidence_status="verified_evidence", confidence=0.89),
        GraphEdge(source_entity_id="ENT-URL-02", target_entity_id="ENT-UPI-03", relation_type="collect_redirect", evidence_status="suspected_correlation", confidence=0.71),
        GraphEdge(source_entity_id="ENT-URL-03", target_entity_id="ENT-URL-02", relation_type="shared_registrar_template", evidence_status="suspected_correlation", confidence=0.64),
    ]
    db.add_all(edges)
    db.commit()

    # 4. Seed Initial Transactions, Messages, URLs, and Alerts for live analytics
    for i in range(18):
        is_risky = i % 3 == 0
        amt = 19500.0 + i * 750 if is_risky else 420.0 + i * 110
        prob = 86.4 - (i % 4) * 3 if is_risky else 11.5 + (i % 5) * 3
        lvl = "Critical" if prob >= 82 else ("High Risk" if prob >= 62 else "Safe")
        st = ["Maharashtra", "Delhi", "Karnataka", "Telangana", "Tamil Nadu", "Uttar Pradesh"][i % 6]
        dist = ["Mumbai", "New Delhi", "Bengaluru", "Hyderabad", "Chennai", "Noida"][i % 6]
        db.add(
            TransactionAnalysis(
                analysis_id=f"TX-SEED-{100+i}",
                user_uid="usr-citizen-demo-01",
                payer_pseudonym=anonymize_identifier(f"payer-{i}"),
                payee_upi_masked="ky***@ybl" if is_risky else "gr***@okicici",
                payee_upi_hash=anonymize_identifier("kyc.verify.sbi99@ybl" if is_risky else f"grocer{i}@okicici"),
                amount_inr=amt,
                channel="collect_request" if is_risky else "qr_scan",
                integration_mode="simulated_psp_sandbox",
                fraud_probability=prob,
                risk_level=lvl,
                model_confidence=0.91,
                indicators_json=json.dumps(["Matched threat graph VPA" if is_risky else "Normal baseline velocity"]),
                explanation="Seeded historical sandbox analysis record.",
                recommended_action="Block and verify" if is_risky else "Low risk advisory",
                latency_ms=8.4 + (i % 4),
                state_code=st,
                district=dist,
                analyst_label="confirmed_fraud" if (is_risky and i < 6) else None,
                created_at=now - timedelta(hours=i * 6),
            )
        )

    db.add_all([
        MessageAnalysis(
            analysis_id="MSG-SEED-01",
            user_uid="usr-citizen-demo-01",
            source_channel="sms",
            detected_language="Hindi",
            scam_category="bank_kyc_scam",
            fraud_probability=93.5,
            risk_level="Critical",
            model_confidence=0.94,
            extracted_urls_json=json.dumps(["http://sbi-kyc-update.xyz"]),
            extracted_indicators_json=json.dumps(["Urgency framing", "Brand impersonation: SBI"]),
            explanation="Multilingual scam classification on Hindi KYC phishing lure.",
            redacted_preview="तत्काल चेतावनी: आपका SBI खाता आज बंद हो जाएगा...",
            latency_ms=6.2,
        ),
        UrlAnalysis(
            analysis_id="URL-SEED-01",
            user_uid="usr-citizen-demo-01",
            normalized_url="http://sbi-kyc-update.xyz",
            domain="sbi-kyc-update.xyz",
            fraud_probability=95.0,
            risk_level="Critical",
            is_shortener=False,
            spoofed_brand="SBI",
            indicators_json=json.dumps(["Watchlist hit", "Spoofs SBI", "Insecure HTTP", "Suspicious .xyz TLD"]),
            ssl_summary_json=json.dumps({"tls": False}),
            explanation="Phishing domain spoofing State Bank of India.",
            latency_ms=2.1,
        ),
        AlertEvent(
            alert_id=f"ALT-{uuid.uuid4().hex[:8].upper()}",
            severity="Critical",
            title="Coordinated KYC & Power-Disconnection Scam Ring Detected",
            message="Graph intelligence linked 7 verified reports across Mumbai, Delhi, and Noida to sbi-kyc-update.xyz and kyc.verify.sbi99@ybl.",
            source_module="graph_intelligence",
            reference_id="RING-001",
        ),
        AlertEvent(
            alert_id=f"ALT-{uuid.uuid4().hex[:8].upper()}",
            severity="High",
            title="Cross-Border Tax/Refund Phishing Infrastructure Spike",
            message="Shared registrar template detected between pm-kisan-claim.top (IN) and irs-tax-refund-claim.xyz (US).",
            source_module="url_scanner",
            reference_id="URL-SEED-01",
        ),
    ])
    db.commit()

    append_audit_log(
        db,
        actor_id="system-bootstrap",
        actor_role="system",
        action="SYSTEM_SEED_INITIALIZED",
        target="database",
        details={"mode": "simulated_psp_sandbox", "reports_seeded": len(sample_reports)},
    )
