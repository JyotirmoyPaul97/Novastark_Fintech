"""Module 7: National Fraud Reporting System with Duplicate Detection, Anti-Abuse & Privacy Controls."""

from __future__ import annotations

import csv
import io
import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.alerts import create_and_broadcast_alert
from app.core.security import (
    GOV_ROLES,
    anonymize_identifier,
    append_audit_log,
    decrypt_sensitive_text,
    detect_and_redact_credentials,
    encrypt_sensitive_text,
    get_current_user_optional,
    mask_account,
    mask_phone,
    mask_upi,
    require_roles,
)
from app.db.database import get_db
from app.db.models import FraudEntity, FraudReport, RetrainingCandidate

router = APIRouter(prefix="/reports", tags=["Module 7: National Fraud Reporting"])


class FraudReportCreate(BaseModel):
    fraud_category: str = Field(..., min_length=3, max_length=64)
    entity_type: str = Field(..., pattern="^(upi_id|phone|bank_account|url|sms|customer_care|qr)$")
    entity_value: str = Field(..., min_length=3, max_length=512)
    evidence_description: str = Field(..., min_length=8, max_length=4000)
    amount_lost_inr: float = Field(default=0.0, ge=0.0, le=100_000_000.0)
    state: str = Field(default="Maharashtra", max_length=64)
    district: str = Field(default="Mumbai", max_length=64)
    country: str = Field(default="IN", max_length=16)


class ReportReviewUpdate(BaseModel):
    verification_status: str = Field(
        ...,
        pattern="^(Pending Verification|Under Investigation|Verified Fraud|Rejected / False Report)$",
    )
    investigation_status: str = Field(
        ...,
        pattern="^(Queued|Active|Escalated to I4C/FinCEN|Closed)$",
    )
    analyst_notes: str = Field(default="", max_length=1500)


def _mask_entity(entity_type: str, value: str) -> str:
    if entity_type == "upi_id":
        return mask_upi(value)
    if entity_type in ("phone", "customer_care"):
        return mask_phone(value)
    if entity_type == "bank_account":
        return mask_account(value)
    return value[:68]


@router.post("")
async def submit_fraud_report(
    payload: FraudReportCreate,
    user: dict[str, Any] | None = Depends(get_current_user_optional),
    db: Session = Depends(get_db),
):
    reporter_id = user["sub"] if user else "anonymous-citizen"
    reporter_hash = anonymize_identifier(reporter_id)

    # Anti-abuse: prevent malicious rapid false reporting bursts from one reporter
    recent_cutoff = datetime.now(timezone.utc) - timedelta(hours=1)
    recent_by_reporter = (
        db.query(FraudReport)
        .filter(FraudReport.reporter_uid_hash == reporter_hash, FraudReport.created_at >= recent_cutoff)
        .count()
    )
    if recent_by_reporter >= 10:
        raise HTTPException(
            status_code=429,
            detail="Report submission throttle triggered to prevent false-reporting abuse.",
        )

    redacted_evidence, _ = detect_and_redact_credentials(payload.evidence_description)
    entity_hash = anonymize_identifier(payload.entity_value)
    evidence_hash = anonymize_identifier(redacted_evidence)

    # Duplicate-report detection (same entity + same evidence hash OR same entity within active window)
    exact_dup = (
        db.query(FraudReport)
        .filter(FraudReport.entity_hash == entity_hash, FraudReport.evidence_hash == evidence_hash)
        .first()
    )
    if exact_dup:
        return {
            "status": "duplicate_detected",
            "report_id": exact_dup.report_id,
            "duplicate_of_report_id": exact_dup.report_id,
            "verification_status": exact_dup.verification_status,
            "message": "Identical report already recorded; duplicate entry suppressed.",
        }

    existing_entity_report = (
        db.query(FraudReport)
        .filter(FraudReport.entity_hash == entity_hash, FraudReport.verification_status != "Rejected / False Report")
        .order_by(FraudReport.id.asc())
        .first()
    )

    report_id = f"RPT-2026-{uuid.uuid4().hex[:6].upper()}"
    masked_val = _mask_entity(payload.entity_type, payload.entity_value)
    base_risk = 74.0 if payload.amount_lost_inr > 0 else 62.0

    corroboration = 1
    duplicate_ref = None
    if existing_entity_report:
        existing_entity_report.corroboration_count += 1
        existing_entity_report.risk_score = min(98.0, existing_entity_report.risk_score + 4.0)
        corroboration = existing_entity_report.corroboration_count
        duplicate_ref = existing_entity_report.report_id
        base_risk = existing_entity_report.risk_score

    rpt = FraudReport(
        report_id=report_id,
        reporter_uid_hash=reporter_hash,
        fraud_category=payload.fraud_category,
        entity_type=payload.entity_type,
        entity_value_encrypted=encrypt_sensitive_text(payload.entity_value),
        entity_value_masked=masked_val,
        entity_hash=entity_hash,
        evidence_encrypted=encrypt_sensitive_text(redacted_evidence),
        evidence_hash=evidence_hash,
        amount_lost_inr=payload.amount_lost_inr,
        state=payload.state,
        district=payload.district,
        country=payload.country,
        verification_status="Pending Verification",
        investigation_status="Queued",
        risk_score=base_risk,
        corroboration_count=corroboration,
        duplicate_of_report_id=duplicate_ref,
    )
    db.add(rpt)

    # Update or create FraudEntity node (marked unverified until SOC verifies)
    ent = db.query(FraudEntity).filter(FraudEntity.entity_hash == entity_hash).first()
    if ent:
        ent.report_count += 1
        ent.base_risk_score = min(97.0, ent.base_risk_score + 3.5)
    else:
        db.add(
            FraudEntity(
                entity_id=f"ENT-{uuid.uuid4().hex[:8].upper()}",
                entity_type=payload.entity_type,
                display_label=masked_val,
                entity_hash=entity_hash,
                base_risk_score=base_risk,
                propagated_risk_score=base_risk,
                report_count=1,
                verified_malicious=False,
                country=payload.country,
            )
        )

    # Quarantine report in RetrainingCandidate (verified_by_analyst=False so never auto-trained!)
    db.add(
        RetrainingCandidate(
            candidate_id=f"CAND-{report_id}",
            source_report_id=report_id,
            domain_type="transaction" if payload.entity_type in ("upi_id", "bank_account", "qr") else "message",
            anonymized_features_json=json.dumps({
                "entity_type": payload.entity_type,
                "fraud_category": payload.fraud_category,
                "amount_lost_inr": payload.amount_lost_inr,
            }),
            proposed_label=1,
            verified_by_analyst=False,
        )
    )
    db.commit()

    append_audit_log(
        db,
        actor_id=reporter_id,
        actor_role=user["role"] if user else "citizen",
        action="FRAUD_REPORT_SUBMITTED",
        target=report_id,
        details={"entity_type": payload.entity_type, "corroborated_with": duplicate_ref},
    )

    if corroboration >= 3:
        await create_and_broadcast_alert(
            db,
            severity="High",
            title=f"Corroborated Fraud Entity ({masked_val}) Reached {corroboration} Reports",
            message="Multiple citizen reports target the same identifier. Escalated to SOC verification queue.",
            source_module="reporting_system",
            reference_id=report_id,
        )

    return {
        "status": "corroborated_and_queued" if duplicate_ref else "submitted_pending_verification",
        "report_id": report_id,
        "duplicate_of_report_id": duplicate_ref,
        "entity_value_masked": masked_val,
        "verification_status": rpt.verification_status,
        "investigation_status": rpt.investigation_status,
        "risk_score": rpt.risk_score,
        "corroboration_count": corroboration,
        "created_at": rpt.created_at.isoformat() if rpt.created_at else None,
        "privacy_notice": "Personal details are encrypted and excluded from public feeds until analyst verification.",
    }


@router.get("/public-advisories")
def list_verified_public_advisories(db: Session = Depends(get_db)):
    """Privacy-safe feed: ONLY verified fraud patterns with masked identifiers (never exposes unverified allegations or PII)."""
    rows = (
        db.query(FraudReport)
        .filter(FraudReport.verification_status == "Verified Fraud")
        .order_by(FraudReport.id.desc())
        .limit(20)
        .all()
    )
    return {
        "advisories": [
            {
                "report_id": r.report_id,
                "fraud_category": r.fraud_category,
                "entity_type": r.entity_type,
                "entity_masked": r.entity_value_masked,
                "state": r.state,
                "country": r.country,
                "corroboration_count": r.corroboration_count,
                "risk_score": r.risk_score,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in rows
        ]
    }


@router.get("/investigations")
def list_investigations(
    status_filter: str | None = Query(default=None),
    category: str | None = Query(default=None),
    search: str | None = Query(default=None),
    user: dict[str, Any] = Depends(require_roles(GOV_ROLES, require_mfa=True)),
    db: Session = Depends(get_db),
):
    q = db.query(FraudReport)
    if status_filter:
        q = q.filter(FraudReport.verification_status == status_filter)
    if category:
        q = q.filter(FraudReport.fraud_category == category)
    if search:
        like = f"%{search.strip()}%"
        q = q.filter(
            (FraudReport.report_id.ilike(like))
            | (FraudReport.entity_value_masked.ilike(like))
            | (FraudReport.state.ilike(like))
            | (FraudReport.district.ilike(like))
        )
    rows = q.order_by(FraudReport.id.desc()).limit(100).all()
    return {
        "reports": [
            {
                "report_id": r.report_id,
                "fraud_category": r.fraud_category,
                "entity_type": r.entity_type,
                "entity_value_decrypted": decrypt_sensitive_text(r.entity_value_encrypted),
                "entity_value_masked": r.entity_value_masked,
                "evidence_decrypted": decrypt_sensitive_text(r.evidence_encrypted),
                "amount_lost_inr": r.amount_lost_inr,
                "state": r.state,
                "district": r.district,
                "country": r.country,
                "verification_status": r.verification_status,
                "investigation_status": r.investigation_status,
                "risk_score": r.risk_score,
                "corroboration_count": r.corroboration_count,
                "duplicate_of_report_id": r.duplicate_of_report_id,
                "assigned_investigator": r.assigned_investigator,
                "analyst_notes": r.analyst_notes,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in rows
        ]
    }


@router.patch("/{report_id}/review")
def review_fraud_report(
    report_id: str,
    payload: ReportReviewUpdate,
    user: dict[str, Any] = Depends(require_roles(GOV_ROLES, require_mfa=True)),
    db: Session = Depends(get_db),
):
    rpt = db.query(FraudReport).filter(FraudReport.report_id == report_id).first()
    if not rpt:
        raise HTTPException(status_code=404, detail="Report not found")

    rpt.verification_status = payload.verification_status
    rpt.investigation_status = payload.investigation_status
    rpt.analyst_notes = payload.analyst_notes
    rpt.assigned_investigator = user["sub"]

    ent = db.query(FraudEntity).filter(FraudEntity.entity_hash == rpt.entity_hash).first()
    if ent:
        if payload.verification_status == "Verified Fraud":
            ent.verified_malicious = True
            ent.base_risk_score = max(ent.base_risk_score, 88.0)
        elif payload.verification_status == "Rejected / False Report":
            ent.verified_malicious = False
            ent.base_risk_score = min(ent.base_risk_score, 25.0)

    cand = db.query(RetrainingCandidate).filter(RetrainingCandidate.source_report_id == report_id).first()
    if cand:
        if payload.verification_status == "Verified Fraud":
            cand.verified_by_analyst = True
            cand.proposed_label = 1
            cand.analyst_id = user["sub"]
        elif payload.verification_status == "Rejected / False Report":
            cand.verified_by_analyst = False
            cand.proposed_label = 0
            cand.analyst_id = user["sub"]

    db.commit()
    append_audit_log(
        db,
        actor_id=user["sub"],
        actor_role=user["role"],
        action="REPORT_VERIFICATION_UPDATED",
        target=report_id,
        details={
            "verification_status": payload.verification_status,
            "investigation_status": payload.investigation_status,
        },
    )
    return {"updated": True, "report_id": report_id, "verification_status": rpt.verification_status}


@router.get("/export")
def export_reports_csv(
    user: dict[str, Any] = Depends(require_roles(GOV_ROLES, require_mfa=True)),
    db: Session = Depends(get_db),
):
    rows = db.query(FraudReport).order_by(FraudReport.id.desc()).all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "report_id", "created_at", "fraud_category", "entity_type", "entity_masked",
        "amount_lost_inr", "state", "district", "country", "verification_status",
        "investigation_status", "risk_score", "corroboration_count",
    ])
    for r in rows:
        writer.writerow([
            r.report_id,
            r.created_at.isoformat() if r.created_at else "",
            r.fraud_category,
            r.entity_type,
            r.entity_value_masked,
            r.amount_lost_inr,
            r.state,
            r.district,
            r.country,
            r.verification_status,
            r.investigation_status,
            r.risk_score,
            r.corroboration_count,
        ])
    append_audit_log(
        db,
        actor_id=user["sub"],
        actor_role=user["role"],
        action="REPORTS_EXPORTED_CSV",
        target="fraud_reports",
        details={"row_count": len(rows)},
    )
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=sentinel_upi_reports.csv"},
    )
