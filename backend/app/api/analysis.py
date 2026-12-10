"""Modules 1, 2, 3, 6: Real-time Transaction, Message, URL, QR, UPI Reputation & Screenshot Analysis APIs."""

from __future__ import annotations

import io
import json
import random
import re
import uuid
from typing import Any
from urllib.parse import parse_qs, urlparse

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from PIL import Image
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.ai.multilingual_nlp import SUPPORTED_LANGUAGES, MultilingualScamEngine
from app.ai.risk_utils import classify_risk
from app.ai.transaction_engine import TransactionFraudEngine
from app.ai.url_scanner import ScamUrlScanner
from app.api.alerts import create_and_broadcast_alert
from app.core.security import (
    anonymize_identifier,
    detect_and_redact_credentials,
    get_current_user,
    get_current_user_optional,
    mask_upi,
)
from app.db.database import get_db
from app.db.models import (
    FraudEntity,
    FraudReport,
    MessageAnalysis,
    TransactionAnalysis,
    UrlAnalysis,
)

router = APIRouter(tags=["Real-Time Detection Engines"])

tx_engine = TransactionFraudEngine()
nlp_engine = MultilingualScamEngine()
url_scanner = ScamUrlScanner()


class TransactionRequest(BaseModel):
    payer_id: str = Field(default="citizen-sandbox-01")
    payee_upi: str = Field(..., min_length=3, max_length=128)
    amount_inr: float = Field(..., gt=0, le=10_000_000)
    channel: str = Field(default="p2p", pattern="^(p2p|collect_request|qr_scan|intent_link)$")
    hour_of_day: int = Field(default=14, ge=0, le=23)
    velocity_1h: int = Field(default=1, ge=0, le=200)
    velocity_24h: int = Field(default=2, ge=0, le=1000)
    user_avg_amount_inr: float = Field(default=1800.0, gt=0)
    recipient_age_days: float = Field(default=180.0, ge=0)
    recipient_report_count: int = Field(default=0, ge=0)
    device_changed: bool = False
    geo_anomaly: bool = False
    behavioral_hesitation_score: float = Field(default=0.1, ge=0.0, le=1.0)
    qr_payload: str | None = None
    payment_link: str | None = None
    device_id: str | None = "android-sandbox-01"
    state_code: str = Field(default="Maharashtra")
    district: str = Field(default="Mumbai")


class MessageRequest(BaseModel):
    message_text: str = Field(..., min_length=2, max_length=5000)
    source_channel: str = Field(default="sms", pattern="^(sms|whatsapp|email|telegram|other)$")
    consent_confirmed: bool = Field(
        default=True,
        description="Permission-based scanning gate: private messages are only analyzed with explicit user consent.",
    )


class UrlRequest(BaseModel):
    url: str = Field(..., min_length=4, max_length=1000)


class QrAnalyzeRequest(BaseModel):
    qr_payload: str = Field(..., min_length=5, max_length=1500)
    user_avg_amount_inr: float = Field(default=1800.0, gt=0)


@router.post("/analyze/transaction")
async def analyze_transaction(
    payload: TransactionRequest,
    user: dict[str, Any] | None = Depends(get_current_user_optional),
    db: Session = Depends(get_db),
):
    payee_hash = anonymize_identifier(payload.payee_upi)
    report_hits = db.query(FraudReport).filter(
        FraudReport.entity_hash == payee_hash,
        FraudReport.verification_status != "Rejected / False Report",
    ).count()
    entity_row = db.query(FraudEntity).filter(FraudEntity.entity_hash == payee_hash).first()
    db_reports = max(report_hits, entity_row.report_count if entity_row else 0)

    result = tx_engine.analyze(payload.model_dump(), db_report_count=db_reports)

    # Also check embedded payment link if provided
    if payload.payment_link:
        url_res = url_scanner.analyze(payload.payment_link)
        if url_res["fraud_probability"] > result["fraud_probability"]:
            result["fraud_probability"] = round(0.55 * result["fraud_probability"] + 0.45 * url_res["fraud_probability"], 2)
            result["risk_level"], result["alert_headline"], result["recommended_action"] = classify_risk(result["fraud_probability"])
        result["indicators"].append(f"Attached payment link risk: {url_res['risk_level']} ({url_res['fraud_probability']}/100)")

    analysis_id = f"TX-{uuid.uuid4().hex[:10].upper()}"
    user_uid = user["sub"] if user else None
    record = TransactionAnalysis(
        analysis_id=analysis_id,
        user_uid=user_uid,
        payer_pseudonym=anonymize_identifier(payload.payer_id),
        payee_upi_masked=mask_upi(payload.payee_upi),
        payee_upi_hash=payee_hash,
        amount_inr=payload.amount_inr,
        channel=payload.channel,
        integration_mode=result["psp_context"]["psp_rail_mode"],
        fraud_probability=result["fraud_probability"],
        risk_level=result["risk_level"],
        model_confidence=result["model_confidence"],
        indicators_json=json.dumps(result["indicators"]),
        explanation=result["explanation"],
        recommended_action=result["recommended_action"],
        latency_ms=result["latency_ms"],
        state_code=payload.state_code,
        district=payload.district,
    )
    db.add(record)
    db.commit()

    if result["risk_level"] in ("Critical", "High Risk"):
        await create_and_broadcast_alert(
            db,
            severity=result["risk_level"].replace(" Risk", ""),
            title=f"{result['risk_level']} UPI Payment Blocked/Flagged ({mask_upi(payload.payee_upi)})",
            message=result["alert_headline"],
            source_module="transaction_engine",
            reference_id=analysis_id,
            target_user_uid=user_uid,
        )

    return {"analysis_id": analysis_id, "payee_upi_masked": mask_upi(payload.payee_upi), **result}


@router.post("/simulate/psp-stream")
async def simulate_psp_transaction_batch(
    count: int = 5,
    db: Session = Depends(get_db),
):
    """Simulate authorized Bank/PSP sandbox transaction feed events for live testing."""
    count = max(1, min(15, count))
    results = []
    sample_upis = [
        ("freshmart.grocer@okicici", "qr_scan", 380.0, 14, 1, 2, 420.0, 0, False, False, 0.05),
        ("kyc.verify.sbi99@ybl", "collect_request", 19500.0, 2, 6, 14, 4.0, 7, True, True, 0.82),
        ("pmkisan.bonus@axl", "intent_link", 4999.0, 1, 4, 9, 2.0, 2, True, False, 0.74),
        ("apollo.pharmacy@paytm", "qr_scan", 1240.0, 18, 1, 3, 610.0, 0, False, False, 0.08),
        ("refund.desk77@axl", "collect_request", 14999.0, 23, 5, 11, 5.0, 4, False, True, 0.78),
    ]
    states = [("Maharashtra", "Mumbai"), ("Delhi", "New Delhi"), ("Karnataka", "Bengaluru"), ("Telangana", "Hyderabad")]

    for _ in range(count):
        vpa, chan, amt, hr, v1, v24, age, rep, dev, geo, hes = random.choice(sample_upis)
        st, dist = random.choice(states)
        req = TransactionRequest(
            payer_id=f"sim-payer-{random.randint(100,999)}",
            payee_upi=vpa,
            amount_inr=round(amt * random.uniform(0.85, 1.15), 2),
            channel=chan,
            hour_of_day=hr,
            velocity_1h=v1,
            velocity_24h=v24,
            recipient_age_days=age,
            recipient_report_count=rep,
            device_changed=dev,
            geo_anomaly=geo,
            behavioral_hesitation_score=hes,
            state_code=st,
            district=dist,
        )
        analyzed = await analyze_transaction(req, user=None, db=db)
        results.append(analyzed)

    return {"mode": "simulated_psp_sandbox", "processed": len(results), "transactions": results}


@router.post("/analyze/message")
async def analyze_message(
    payload: MessageRequest,
    user: dict[str, Any] | None = Depends(get_current_user_optional),
    db: Session = Depends(get_db),
):
    if not payload.consent_confirmed:
        raise HTTPException(
            status_code=403,
            detail="Explicit user consent is required before scanning private messages.",
        )

    res = nlp_engine.analyze(payload.message_text, source_channel=payload.source_channel)

    # Cross-check any extracted URLs with Module 3 URL Scanner
    url_findings = []
    max_url_score = 0.0
    for u in res["extracted_urls"][:3]:
        u_res = url_scanner.analyze(u)
        url_findings.append({
            "url": u,
            "domain": u_res["domain"],
            "risk_level": u_res["risk_level"],
            "fraud_probability": u_res["fraud_probability"],
            "spoofed_brand": u_res["spoofed_brand"],
        })
        max_url_score = max(max_url_score, u_res["fraud_probability"])

    if max_url_score > res["fraud_probability"]:
        res["fraud_probability"] = round(0.5 * res["fraud_probability"] + 0.5 * max_url_score, 2)
        res["risk_level"], res["alert_headline"], res["recommended_action"] = classify_risk(res["fraud_probability"])

    analysis_id = f"MSG-{uuid.uuid4().hex[:10].upper()}"
    user_uid = user["sub"] if user else None
    db.add(
        MessageAnalysis(
            analysis_id=analysis_id,
            user_uid=user_uid,
            source_channel=payload.source_channel,
            detected_language=res["detected_language_name"],
            scam_category=res["scam_category"],
            fraud_probability=res["fraud_probability"],
            risk_level=res["risk_level"],
            model_confidence=res["model_confidence"],
            extracted_urls_json=json.dumps(res["extracted_urls"]),
            extracted_indicators_json=json.dumps(res["indicators"]),
            explanation=res["explanation"],
            redacted_preview=res["redacted_preview"],
            latency_ms=res["latency_ms"],
        )
    )
    db.commit()

    if res["risk_level"] in ("Critical", "High Risk"):
        await create_and_broadcast_alert(
            db,
            severity=res["risk_level"].replace(" Risk", ""),
            title=f"{res['risk_level']} Scam Message ({res['detected_language_name']} • {res['scam_category']})",
            message=res["alert_headline"],
            source_module="multilingual_nlp",
            reference_id=analysis_id,
            target_user_uid=user_uid,
        )

    return {"analysis_id": analysis_id, "url_findings": url_findings, "supported_languages": SUPPORTED_LANGUAGES, **res}


@router.post("/analyze/url")
async def analyze_url(
    payload: UrlRequest,
    user: dict[str, Any] | None = Depends(get_current_user_optional),
    db: Session = Depends(get_db),
):
    parsed = urlparse(payload.url if "://" in payload.url else f"http://{payload.url}")
    dom = (parsed.hostname or "").lower()
    db_hit = db.query(FraudReport).filter(
        FraudReport.entity_type == "url",
        FraudReport.entity_hash == anonymize_identifier(payload.url),
        FraudReport.verification_status != "Rejected / False Report",
    ).count() > 0 or db.query(FraudEntity).filter(
        FraudEntity.entity_type == "url",
        FraudEntity.entity_hash == anonymize_identifier(dom),
    ).count() > 0

    res = url_scanner.analyze(payload.url, db_watchlist_hit=db_hit)
    analysis_id = f"URL-{uuid.uuid4().hex[:10].upper()}"
    user_uid = user["sub"] if user else None
    db.add(
        UrlAnalysis(
            analysis_id=analysis_id,
            user_uid=user_uid,
            normalized_url=res["normalized_url"][:512],
            domain=res["domain"][:256],
            fraud_probability=res["fraud_probability"],
            risk_level=res["risk_level"],
            is_shortener=res["is_shortener"],
            spoofed_brand=res["spoofed_brand"],
            indicators_json=json.dumps(res["indicators"]),
            ssl_summary_json=json.dumps(res["ssl_summary"]),
            explanation=res["explanation"],
            latency_ms=res["latency_ms"],
        )
    )
    db.commit()

    if res["risk_level"] in ("Critical", "High Risk"):
        await create_and_broadcast_alert(
            db,
            severity=res["risk_level"].replace(" Risk", ""),
            title=f"{res['risk_level']} Malicious Link Detected ({res['domain']})",
            message=res["alert_headline"],
            source_module="url_scanner",
            reference_id=analysis_id,
            target_user_uid=user_uid,
        )

    return {"analysis_id": analysis_id, **res}


@router.post("/analyze/qr")
async def analyze_qr_payload(
    payload: QrAnalyzeRequest,
    user: dict[str, Any] | None = Depends(get_current_user_optional),
    db: Session = Depends(get_db),
):
    """Parse and evaluate a decoded UPI QR string (upi://pay?pa=...&pn=...&am=...) or URL QR."""
    raw = payload.qr_payload.strip()
    if raw.lower().startswith("http://") or raw.lower().startswith("https://"):
        url_res = await analyze_url(UrlRequest(url=raw), user=user, db=db)
        return {"qr_type": "web_url", **url_res}

    if not raw.lower().startswith("upi://"):
        return {
            "qr_type": "unknown_text",
            "fraud_probability": 48.0,
            "risk_level": "Medium Risk",
            "indicators": ["QR code is neither standard 'upi://pay' URI nor HTTPS link"],
            "recommended_action": "Verify the origin of this QR code before taking action.",
        }

    parsed = urlparse(raw)
    qs = parse_qs(parsed.query)
    payee_vpa = qs.get("pa", [""])[0]
    payee_name = qs.get("pn", ["Unknown Merchant"])[0]
    amount = float(qs.get("am", ["0"])[0] or 0.0)
    mode = qs.get("mode", [""])[0]
    note = qs.get("tn", [""])[0]

    tx_req = TransactionRequest(
        payee_upi=payee_vpa or "unknown@invalid",
        amount_inr=amount if amount > 0 else 500.0,
        channel="qr_scan",
        user_avg_amount_inr=payload.user_avg_amount_inr,
        qr_payload=raw,
    )
    tx_res = await analyze_transaction(tx_req, user=user, db=db)
    if amount > 0:
        tx_res["indicators"].insert(0, f"QR locks debit amount to INR {amount:,.2f} (mode={mode or 'default'})")
    if note:
        nlp_note = nlp_engine.analyze(note, source_channel="other")
        if nlp_note["fraud_probability"] >= 60:
            tx_res["indicators"].append(f"Suspicious QR transaction note: {nlp_note['scam_category']}")

    return {
        "qr_type": "upi_payment_uri",
        "parsed_upi": {
            "payee_vpa_masked": mask_upi(payee_vpa) if payee_vpa else "missing",
            "payee_name": payee_name,
            "preset_amount_inr": amount if amount > 0 else None,
            "note": note,
        },
        **tx_res,
    }


@router.get("/upi/check/{upi_id}")
def check_upi_reputation(upi_id: str, db: Session = Depends(get_db)):
    upi_hash = anonymize_identifier(upi_id)
    reports = db.query(FraudReport).filter(
        FraudReport.entity_hash == upi_hash,
        FraudReport.verification_status != "Rejected / False Report",
    ).all()
    entity = db.query(FraudEntity).filter(FraudEntity.entity_hash == upi_hash).first()

    verified_reports = sum(1 for r in reports if r.verification_status == "Verified Fraud")
    total_reports = max(len(reports), entity.report_count if entity else 0)

    # Combine with handle structural check
    tx_res = tx_engine.analyze({"payee_upi": upi_id, "amount_inr": 1000.0, "channel": "p2p"}, db_report_count=total_reports)
    return {
        "upi_id_masked": mask_upi(upi_id),
        "total_community_reports": total_reports,
        "verified_fraud_reports": verified_reports,
        "graph_propagated_risk": entity.propagated_risk_score if entity else tx_res["fraud_probability"],
        "fraud_probability": tx_res["fraud_probability"],
        "risk_level": tx_res["risk_level"],
        "alert_headline": tx_res["alert_headline"],
        "indicators": tx_res["indicators"],
        "recommended_action": tx_res["recommended_action"],
        "privacy_note": "Reporter identities and unverified allegation details are protected under privacy rules.",
    }


@router.post("/analyze/screenshot")
async def analyze_payment_screenshot(
    file: UploadFile = File(...),
    extracted_caption: str = Form(default=""),
):
    """
    Analyze uploaded payment screenshot for metadata anomalies (editing software signatures, aspect/format checks)
    plus optional extracted caption/OCR text for scam phrasing.
    """
    raw_bytes = await file.read()
    if len(raw_bytes) > 8 * 1024 * 1024:
        raise HTTPException(status_code=413, detail="Screenshot file exceeds 8 MB limit")

    try:
        img = Image.open(io.BytesIO(raw_bytes))
        width, height = img.size
        fmt = img.format or "UNKNOWN"
        info_keys = list(img.info.keys())
        software_tag = str(img.info.get("Software", "") or img.info.get("software", "") or "")
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid image file: {exc}") from exc

    indicators: list[str] = []
    score = 15.0

    # Tampering / editing software metadata checks
    tamper_tools = ("photoshop", "gimp", "canva", "picsart", "pixellab", "snapseed", "illustrator")
    raw_lower = raw_bytes[:12000].decode("latin1", errors="ignore").lower()
    matched_editor = [t for t in tamper_tools if t in software_tag.lower() or t in raw_lower]
    if matched_editor:
        score += 48.0
        indicators.append(f"Image editing tool signature detected in metadata: {', '.join(matched_editor)}")

    if width < 320 or height < 400:
        score += 18.0
        indicators.append(f"Unusually low resolution ({width}x{height}) typical of cropped/manipulated payment receipts")

    aspect = round(height / max(1, width), 2)
    if aspect < 1.2:
        score += 12.0
        indicators.append("Non-mobile aspect ratio for an alleged mobile UPI payment screenshot")

    caption_analysis = None
    if extracted_caption.strip():
        redacted, creds = detect_and_redact_credentials(extracted_caption)
        caption_analysis = nlp_engine.analyze(redacted, source_channel="other")
        score = max(score, 0.5 * score + 0.5 * caption_analysis["fraud_probability"])
        indicators.extend(caption_analysis["indicators"][:3])

    if not indicators:
        indicators.append("No image editing tool headers detected; always confirm receipt directly inside your own bank/UPI ledger.")

    risk_level, alert_headline, recommended_action = classify_risk(score)
    return {
        "filename": file.filename,
        "format": fmt,
        "dimensions": f"{width}x{height}",
        "metadata_keys": info_keys[:10],
        "fraud_probability": round(min(99.0, score), 2),
        "risk_level": risk_level,
        "alert_headline": alert_headline,
        "indicators": indicators,
        "caption_analysis": caption_analysis,
        "recommended_action": (
            "NEVER trust a payment screenshot alone — scammers routinely fabricate UPI success screens. "
            "Verify the actual credit in your own bank passbook / SMS ledger. " + recommended_action
        ),
    }


@router.get("/citizen/history")
def get_citizen_history(
    user: dict[str, Any] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    uid = user["sub"]
    txs = db.query(TransactionAnalysis).filter(TransactionAnalysis.user_uid == uid).order_by(TransactionAnalysis.id.desc()).limit(15).all()
    msgs = db.query(MessageAnalysis).filter(MessageAnalysis.user_uid == uid).order_by(MessageAnalysis.id.desc()).limit(15).all()
    urls = db.query(UrlAnalysis).filter(UrlAnalysis.user_uid == uid).order_by(UrlAnalysis.id.desc()).limit(15).all()
    return {
        "transactions": [
            {
                "analysis_id": t.analysis_id,
                "payee_upi_masked": t.payee_upi_masked,
                "amount_inr": t.amount_inr,
                "risk_level": t.risk_level,
                "fraud_probability": t.fraud_probability,
                "created_at": t.created_at.isoformat() if t.created_at else None,
            }
            for t in txs
        ],
        "messages": [
            {
                "analysis_id": m.analysis_id,
                "language": m.detected_language,
                "scam_category": m.scam_category,
                "risk_level": m.risk_level,
                "fraud_probability": m.fraud_probability,
                "preview": m.redacted_preview,
                "created_at": m.created_at.isoformat() if m.created_at else None,
            }
            for m in msgs
        ],
        "urls": [
            {
                "analysis_id": u.analysis_id,
                "domain": u.domain,
                "risk_level": u.risk_level,
                "fraud_probability": u.fraud_probability,
                "spoofed_brand": u.spoofed_brand,
                "created_at": u.created_at.isoformat() if u.created_at else None,
            }
            for u in urls
        ],
    }
