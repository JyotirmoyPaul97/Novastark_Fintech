"""Module 8 & 4: Government SOC Administration Dashboard, Analytics, Model Governance & Audit Logs."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

import numpy as np
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.ai.drift_monitor import evaluate_live_drift_and_fp, load_model_registry
from app.ai.train_models import train_all_models
from app.api.analysis import tx_engine
from app.core.config import ARTIFACTS_DIR
from app.core.security import GOV_ROLES, append_audit_log, require_roles, verify_audit_chain
from app.db.database import get_db
from app.db.models import (
    AlertEvent,
    AuditLog,
    FraudEntity,
    FraudReport,
    MessageAnalysis,
    RetrainingCandidate,
    TransactionAnalysis,
    UrlAnalysis,
)

router = APIRouter(prefix="/admin", tags=["Module 8: Government SOC Dashboard"])

STATE_COORDS = {
    "Maharashtra": {"lat": 19.0760, "lng": 72.8777},
    "Delhi": {"lat": 28.6139, "lng": 77.2090},
    "Uttar Pradesh": {"lat": 26.8467, "lng": 80.9462},
    "Karnataka": {"lat": 12.9716, "lng": 77.5946},
    "Telangana": {"lat": 17.3850, "lng": 78.4867},
    "Tamil Nadu": {"lat": 13.0827, "lng": 80.2707},
    "Rajasthan": {"lat": 26.9124, "lng": 75.7873},
    "Gujarat": {"lat": 23.0225, "lng": 72.5714},
    "West Bengal": {"lat": 22.5726, "lng": 88.3639},
    "Kerala": {"lat": 9.9312, "lng": 76.2673},
    "California": {"lat": 37.3382, "lng": -121.8863},
}


class TransactionFeedbackRequest(BaseModel):
    analyst_label: str  # confirmed_fraud | false_positive


@router.get("/dashboard/overview")
def get_soc_overview(
    user: dict[str, Any] = Depends(require_roles(GOV_ROLES, require_mfa=True)),
    db: Session = Depends(get_db),
):
    reports = db.query(FraudReport).all()
    txs = db.query(TransactionAnalysis).all()
    msgs = db.query(MessageAnalysis).all()
    urls = db.query(UrlAnalysis).all()
    alerts = db.query(AlertEvent).order_by(AlertEvent.id.desc()).limit(25).all()

    total_loss = round(sum(r.amount_lost_inr for r in reports if r.verification_status != "Rejected / False Report"), 2)

    by_state: dict[str, dict[str, Any]] = {}
    by_district: dict[str, int] = defaultdict(int)
    by_category: dict[str, int] = defaultdict(int)
    by_verification: dict[str, int] = defaultdict(int)
    daily_buckets: dict[str, dict[str, Any]] = defaultdict(lambda: {"reports": 0, "loss_inr": 0.0, "high_risk_tx": 0})

    for r in reports:
        by_category[r.fraud_category] += 1
        by_verification[r.verification_status] += 1
        by_district[f"{r.district}, {r.state}"] += 1

        st_entry = by_state.setdefault(
            r.state,
            {
                "state": r.state,
                "country": r.country,
                "incidents": 0,
                "loss_inr": 0.0,
                "lat": STATE_COORDS.get(r.state, {"lat": 21.0, "lng": 78.0})["lat"],
                "lng": STATE_COORDS.get(r.state, {"lat": 21.0, "lng": 78.0})["lng"],
            },
        )
        st_entry["incidents"] += 1
        st_entry["loss_inr"] += r.amount_lost_inr

        day_key = r.created_at.strftime("%Y-%m-%d") if r.created_at else datetime.now(timezone.utc).strftime("%Y-%m-%d")
        daily_buckets[day_key]["reports"] += 1
        daily_buckets[day_key]["loss_inr"] += r.amount_lost_inr

    for tx in txs:
        day_key = tx.created_at.strftime("%Y-%m-%d") if tx.created_at else datetime.now(timezone.utc).strftime("%Y-%m-%d")
        if tx.risk_level in ("Critical", "High Risk"):
            daily_buckets[day_key]["high_risk_tx"] += 1

    sorted_days = sorted(daily_buckets.keys())
    time_series = [
        {"date": d, "reports": daily_buckets[d]["reports"], "high_risk_tx": daily_buckets[d]["high_risk_tx"], "loss_inr": round(daily_buckets[d]["loss_inr"], 2), "is_forecast": False}
        for d in sorted_days
    ]

    # Simple linear trend forecast for next 3 days based on observed counts
    if len(time_series) >= 2:
        y_vals = np.array([pt["reports"] + pt["high_risk_tx"] for pt in time_series], dtype=float)
        x_vals = np.arange(len(y_vals), dtype=float)
        slope, intercept = np.polyfit(x_vals, y_vals, 1)
        last_dt = datetime.strptime(sorted_days[-1], "%Y-%m-%d")
        for step in range(1, 4):
            f_dt = (last_dt + timedelta(days=step)).strftime("%Y-%m-%d")
            pred_val = max(1, int(round(intercept + slope * (len(y_vals) - 1 + step))))
            time_series.append({
                "date": f_dt,
                "reports": pred_val,
                "high_risk_tx": max(0, pred_val - 1),
                "loss_inr": 0.0,
                "is_forecast": True,
            })

    suspicious_upis = (
        db.query(FraudEntity)
        .filter(FraudEntity.entity_type == "upi_id")
        .order_by(FraudEntity.propagated_risk_score.desc())
        .limit(10)
        .all()
    )

    registry = load_model_registry()
    tx_metrics = registry.get("transaction_ensemble", {}).get("metrics", {})
    nlp_metrics = registry.get("multilingual_nlp", {}).get("metrics", {})

    emerging_patterns = [
        {
            "pattern": "Fake Bank KYC & Evening Power-Disconnection Double-Lure",
            "growth_signal": "+28% week-over-week in Metro Circles",
            "channels": ["SMS", "WhatsApp", "UPI Collect"],
            "severity": "Critical",
        },
        {
            "pattern": "Telegram Task / Job Deposit Mule Rings",
            "growth_signal": "High multi-hop UPI-to-Bank mule propagation",
            "channels": ["Telegram", "UPI Intent"],
            "severity": "High",
        },
        {
            "pattern": "Cross-Border Tax & Govt Bonus Phishing Infrastructure",
            "growth_signal": "Shared .xyz/.top registrar templates (IN & US)",
            "channels": ["Web URL", "QR"],
            "severity": "High",
        },
    ]

    return {
        "kpis": {
            "total_fraud_reports": len(reports),
            "verified_fraud_reports": by_verification.get("Verified Fraud", 0),
            "pending_verification": by_verification.get("Pending Verification", 0),
            "financial_loss_reported_inr": total_loss,
            "transactions_analyzed": len(txs),
            "messages_analyzed": len(msgs),
            "urls_analyzed": len(urls),
            "tx_model_f1": tx_metrics.get("f1_score"),
            "tx_model_roc_auc": tx_metrics.get("roc_auc"),
            "nlp_model_f1": nlp_metrics.get("f1_score"),
        },
        "incidents_by_state": sorted(by_state.values(), key=lambda x: x["incidents"], reverse=True),
        "incidents_by_district": [{"district": k, "incidents": v} for k, v in sorted(by_district.items(), key=lambda x: x[1], reverse=True)[:12]],
        "fraud_categories": [{"category": k, "count": v} for k, v in sorted(by_category.items(), key=lambda x: x[1], reverse=True)],
        "verification_statistics": [{"status": k, "count": v} for k, v in by_verification.items()],
        "suspicious_upi_identifiers": [
            {
                "entity_id": u.entity_id,
                "upi_label": u.display_label,
                "base_risk": u.base_risk_score,
                "propagated_risk": u.propagated_risk_score,
                "report_count": u.report_count,
                "verified_malicious": u.verified_malicious,
            }
            for u in suspicious_upis
        ],
        "emerging_scam_patterns": emerging_patterns,
        "time_series_and_forecast": time_series,
        "realtime_alerts": [
            {
                "alert_id": a.alert_id,
                "severity": a.severity,
                "title": a.title,
                "message": a.message,
                "source_module": a.source_module,
                "acknowledged": a.acknowledged,
                "created_at": a.created_at.isoformat() if a.created_at else None,
            }
            for a in alerts
        ],
    }


@router.get("/models/governance")
def get_model_governance(
    user: dict[str, Any] = Depends(require_roles(GOV_ROLES, require_mfa=True)),
    db: Session = Depends(get_db),
):
    return evaluate_live_drift_and_fp(db)


@router.post("/models/retrain-verified")
def retrain_on_verified_data(
    user: dict[str, Any] = Depends(require_roles(["gov_admin", "bank_analyst"], require_mfa=True)),
    db: Session = Depends(get_db),
):
    """
    Strictly gated retraining trigger: ONLY analyst-verified retraining candidates are marked consumed;
    unverified citizen reports remain quarantined.
    """
    approved = db.query(RetrainingCandidate).filter(
        RetrainingCandidate.verified_by_analyst == True,  # noqa: E712
        RetrainingCandidate.consumed_in_training == False,  # noqa: E712
    ).all()

    registry = train_all_models(ARTIFACTS_DIR)
    tx_engine.reload()
    for cand in approved:
        cand.consumed_in_training = True
    db.commit()

    append_audit_log(
        db,
        actor_id=user["sub"],
        actor_role=user["role"],
        action="MODEL_RETRAIN_EXECUTED",
        target="model_registry",
        details={"approved_candidates_consumed": len(approved)},
    )
    return {
        "retrained": True,
        "approved_candidates_consumed": len(approved),
        "unverified_quarantined_skipped": db.query(RetrainingCandidate).filter(RetrainingCandidate.verified_by_analyst == False).count(),  # noqa: E712
        "registry": registry,
    }


@router.patch("/transactions/{analysis_id}/feedback")
def label_transaction_feedback(
    analysis_id: str,
    payload: TransactionFeedbackRequest,
    user: dict[str, Any] = Depends(require_roles(GOV_ROLES, require_mfa=True)),
    db: Session = Depends(get_db),
):
    if payload.analyst_label not in ("confirmed_fraud", "false_positive"):
        raise HTTPException(status_code=400, detail="analyst_label must be confirmed_fraud or false_positive")
    tx = db.query(TransactionAnalysis).filter(TransactionAnalysis.analysis_id == analysis_id).first()
    if not tx:
        raise HTTPException(status_code=404, detail="Transaction analysis not found")
    tx.analyst_label = payload.analyst_label
    db.commit()
    append_audit_log(
        db,
        actor_id=user["sub"],
        actor_role=user["role"],
        action="TX_ANALYST_FEEDBACK",
        target=analysis_id,
        details={"label": payload.analyst_label},
    )
    return {"updated": True, "analysis_id": analysis_id, "analyst_label": tx.analyst_label}


@router.get("/audit-logs")
def get_audit_logs(
    limit: int = 50,
    user: dict[str, Any] = Depends(require_roles(["gov_admin", "soc_investigator"], require_mfa=True)),
    db: Session = Depends(get_db),
):
    rows = db.query(AuditLog).order_by(AuditLog.id.desc()).limit(min(limit, 200)).all()
    chain_status = verify_audit_chain(db)
    return {
        "chain_integrity": chain_status,
        "logs": [
            {
                "id": r.id,
                "timestamp_iso": r.timestamp_iso,
                "actor_id": r.actor_id,
                "actor_role": r.actor_role,
                "action": r.action,
                "target": r.target,
                "details_json": r.details_json,
                "prev_hash": r.prev_hash[:16] + "...",
                "entry_hash": r.entry_hash[:16] + "...",
            }
            for r in rows
        ],
    }
