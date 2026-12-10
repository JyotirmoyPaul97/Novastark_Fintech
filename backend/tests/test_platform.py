"""Comprehensive integration and unit tests for SentinelUPI backend."""

from __future__ import annotations

import io
import os
import sys
from pathlib import Path

from fastapi.testclient import TestClient
from PIL import Image

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

os.environ.setdefault("SENTINEL_ENV", "test")

from app.ai.multilingual_nlp import detect_language  # noqa: E402
from app.main import app  # noqa: E402


def test_health_and_public_pulse():
    with TestClient(app) as client:
        r = client.get("/health")
        assert r.status_code == 200
        assert r.json()["psp_integration_mode"] == "simulated_psp_sandbox"

        pulse = client.get("/api/v1/public/threat-pulse")
        assert pulse.status_code == 200
        assert pulse.json()["transactions_screened"] >= 1


def test_transaction_fraud_scoring_and_safe_disclaimer():
    with TestClient(app) as client:
        # High-risk collect scam
        scam_resp = client.post(
            "/api/v1/analyze/transaction",
            json={
                "payee_upi": "kyc.verify.sbi99@ybl",
                "amount_inr": 19500,
                "channel": "collect_request",
                "hour_of_day": 2,
                "velocity_1h": 7,
                "velocity_24h": 15,
                "recipient_age_days": 2,
                "device_changed": True,
                "geo_anomaly": True,
                "behavioral_hesitation_score": 0.85,
            },
        )
        assert scam_resp.status_code == 200
        data = scam_resp.json()
        assert data["fraud_probability"] >= 62.0
        assert data["risk_level"] in ("High Risk", "Critical")
        assert len(data["explainability"]) >= 3
        assert "submodel_breakdown" in data

        # Low/Safe transaction must STILL include non-guarantee disclaimer
        safe_resp = client.post(
            "/api/v1/analyze/transaction",
            json={
                "payee_upi": "freshmart.grocer@okicici",
                "amount_inr": 240,
                "channel": "qr_scan",
                "hour_of_day": 14,
                "velocity_1h": 1,
                "velocity_24h": 2,
                "recipient_age_days": 540,
                "device_changed": False,
                "geo_anomaly": False,
                "behavioral_hesitation_score": 0.05,
            },
        )
        assert safe_resp.status_code == 200
        sdata = safe_resp.json()
        assert sdata["risk_level"] in ("Safe", "Low Risk")
        assert "NOT a guarantee" in sdata["recommended_action"]


def test_multilingual_scam_detection_and_consent_gate():
    # Verify language detection across Indian & International scripts
    assert detect_language("तत्काल चेतावनी: आपका SBI खाता आज बंद हो जाएगा") == "hi"
    assert detect_language("तातडीचे: तुमचे बँक खाते आज बंद होईल") == "mr"
    assert detect_language("জরুরি বিজ্ঞপ্তি: আপনার ব্যাংক অ্যাকাউন্ট") == "bn"
    assert detect_language("அவசரம்: உங்கள் வங்கி கணக்கு") == "ta"
    assert detect_language("అత్యవసరం: మీ బ్యాంక్ ఖాతా") == "te"
    assert detect_language("તાત્કાલિક: તમારું બેંક ખાતું") == "gu"
    assert detect_language("ತುರ್ತು ಸೂಚನೆ: ನಿಮ್ಮ ಬ್ಯಾಂಕ್ ಖಾತೆ") == "kn"
    assert detect_language("അടിയന്തിരം: നിങ്ങളുടെ ബാങ്ക് അക്കൗണ്ട്") == "ml"
    assert detect_language("紧急通知：您的银行账户存在异常") == "zh"
    assert detect_language("【緊急】お客様の銀行口座は本日停止されます") == "ja"
    assert detect_language("긴급 안내: 귀하의 계좌가 오늘 정지됩니다") == "ko"
    assert detect_language("DRINGEND: Ihr Bankkonto wird heute gesperrt!") == "de"
    assert detect_language("URGENTE: Su cuenta bancaria será bloqueada hoy") == "es"
    assert detect_language("URGENT : Votre compte bancaire sera suspendu aujourd'hui") == "fr"
    assert detect_language("URGENTE: Il tuo conto bancario verrà bloccato oggi") == "it"
    assert detect_language("СРОЧНО: Ваш банковский счёт будет заблокирован") == "ru"

    with TestClient(app) as client:
        # Consent gate enforcement
        denied = client.post(
            "/api/v1/analyze/message",
            json={"message_text": "test", "source_channel": "sms", "consent_confirmed": False},
        )
        assert denied.status_code == 403

        # Hindi phishing message
        hi_res = client.post(
            "/api/v1/analyze/message",
            json={
                "message_text": "तत्काल चेतावनी: आपका SBI खाता आज बंद हो जाएगा। अभी KYC अपडेट करें http://sbi-kyc-update.xyz",
                "source_channel": "sms",
                "consent_confirmed": True,
            },
        )
        assert hi_res.status_code == 200
        assert hi_res.json()["detected_language_code"] == "hi"
        assert hi_res.json()["fraud_probability"] >= 62.0


def test_url_scanner_qr_and_screenshot():
    with TestClient(app) as client:
        phish = client.post("/api/v1/analyze/url", json={"url": "http://sbi-kyc-update.xyz/login.apk"})
        assert phish.status_code == 200
        assert phish.json()["risk_level"] == "Critical"
        assert phish.json()["spoofed_brand"] == "SBI"

        legit = client.post("/api/v1/analyze/url", json={"url": "https://www.npci.org.in"})
        assert legit.status_code == 200
        assert legit.json()["is_official_domain"] is True
        assert legit.json()["risk_level"] in ("Safe", "Low Risk")

        qr = client.post("/api/v1/analyze/qr", json={"qr_payload": "upi://pay?pa=refund.desk77@axl&pn=RefundDesk&am=14999"})
        assert qr.status_code == 200
        assert qr.json()["qr_type"] == "upi_payment_uri"

        img = Image.new("RGB", (600, 1100), color="white")
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        buf.seek(0)
        ss = client.post(
            "/api/v1/analyze/screenshot",
            files={"file": ("receipt.png", buf, "image/png")},
            data={"extracted_caption": "Payment successful Rs 5000"},
        )
        assert ss.status_code == 200
        assert "NEVER trust a payment screenshot alone" in ss.json()["recommended_action"]


def test_rbac_reporting_graph_and_audit_chain():
    with TestClient(app) as client:
        # Unauthenticated admin access rejected
        unauth = client.get("/api/v1/admin/dashboard/overview")
        assert unauth.status_code == 401

        # Submit duplicate detection test
        r1 = client.post(
            "/api/v1/reports",
            json={
                "fraud_category": "upi_collect_phishing",
                "entity_type": "upi_id",
                "entity_value": "scam.test999@ybl",
                "evidence_description": "Asked me to enter UPI PIN to receive cashback",
                "amount_lost_inr": 2500,
                "state": "Karnataka",
                "district": "Bengaluru",
            },
        )
        assert r1.status_code == 200
        r1_id = r1.json()["report_id"]

        r_dup = client.post(
            "/api/v1/reports",
            json={
                "fraud_category": "upi_collect_phishing",
                "entity_type": "upi_id",
                "entity_value": "scam.test999@ybl",
                "evidence_description": "Asked me to enter UPI PIN to receive cashback",
                "amount_lost_inr": 2500,
                "state": "Karnataka",
                "district": "Bengaluru",
            },
        )
        assert r_dup.status_code == 200
        assert r_dup.json()["status"] == "duplicate_detected"

        # Staff login with MFA
        login = client.post(
            "/api/v1/auth/staff/login",
            json={
                "email": "admin@meity-soc.gov.in",
                "password": "SentinelGov!2026",
                "mfa_code": "246810",
            },
        )
        assert login.status_code == 200
        token = login.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        # Verify SOC overview & model governance
        soc = client.get("/api/v1/admin/dashboard/overview", headers=headers)
        assert soc.status_code == 200
        assert soc.json()["kpis"]["total_fraud_reports"] >= 12

        gov = client.get("/api/v1/admin/models/governance", headers=headers)
        assert gov.status_code == 200
        assert "STRICT_ANALYST_VERIFICATION_GATE" in gov.json()["retraining_policy"]

        # Verify graph distinguishes verified_evidence vs suspected_correlation
        net = client.get("/api/v1/graph/network", headers=headers)
        assert net.status_code == 200
        statuses = {e["evidence_status"] for e in net.json()["edges"]}
        assert "verified_evidence" in statuses
        assert "suspected_correlation" in statuses

        # Review report & check immutable audit chain
        rev = client.patch(
            f"/api/v1/reports/{r1_id}/review",
            headers=headers,
            json={
                "verification_status": "Verified Fraud",
                "investigation_status": "Active",
                "analyst_notes": "Verified via test",
            },
        )
        assert rev.status_code == 200

        audit = client.get("/api/v1/admin/audit-logs", headers=headers)
        assert audit.status_code == 200
        assert audit.json()["chain_integrity"]["valid"] is True


def test_assistant_credential_guardrail():
    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/assistant/chat",
            json={"message": "Caller asked my UPI PIN: 4829 and OTP 991234 for http://sbi-kyc-update.xyz"},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["credential_policy_enforced"] is True
        assert len(data["credentials_detected_and_redacted"]) >= 1
        assert "Never share your UPI PIN" in data["reply"]
