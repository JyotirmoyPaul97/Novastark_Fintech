"""Module 4 Governance: Model Registry, PSI Drift Detection, False-Positive Tracking & Gated Retraining."""

from __future__ import annotations

import json
import math
from typing import Any

import numpy as np
from sqlalchemy.orm import Session

from app.core.config import ARTIFACTS_DIR
from app.db.models import RetrainingCandidate, TransactionAnalysis


def load_model_registry() -> dict[str, Any]:
    path = ARTIFACTS_DIR / "model_registry.json"
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def compute_psi(expected_bins: list[float], actual_values: np.ndarray) -> float:
    """Compute Population Stability Index (PSI) between training baseline quantiles and live observations."""
    if len(actual_values) < 5 or len(expected_bins) < 3:
        return 0.0
    edges = np.unique(np.array(expected_bins, dtype=float))
    if len(edges) < 3:
        return 0.0
    edges[0] = -np.inf
    edges[-1] = np.inf
    actual_counts, _ = np.histogram(actual_values, bins=edges)
    expected_pct = np.full(len(actual_counts), 1.0 / len(actual_counts))
    actual_pct = np.clip(actual_counts / max(1, len(actual_values)), 1e-4, 1.0)
    psi = float(np.sum((actual_pct - expected_pct) * np.log(actual_pct / expected_pct)))
    return round(max(0.0, psi), 4)


def evaluate_live_drift_and_fp(db: Session) -> dict[str, Any]:
    registry = load_model_registry()
    baselines = registry.get("transaction_ensemble", {}).get("feature_baselines", {})

    recent_tx = (
        db.query(TransactionAnalysis)
        .order_by(TransactionAnalysis.id.desc())
        .limit(200)
        .all()
    )

    amounts = np.array([math.log1p(max(0.0, tx.amount_inr)) for tx in recent_tx], dtype=float)
    psi_amount = 0.0
    if "amount_log" in baselines and len(amounts) >= 10:
        psi_amount = compute_psi(baselines["amount_log"]["bin_edges"], amounts)

    drift_status = "Stable"
    if psi_amount >= 0.25:
        drift_status = "Significant Drift — Retraining Recommended"
    elif psi_amount >= 0.10:
        drift_status = "Moderate Shift — Monitoring"

    labeled = [tx for tx in recent_tx if tx.analyst_label in ("confirmed_fraud", "false_positive")]
    false_positives = sum(1 for tx in labeled if tx.analyst_label == "false_positive")
    observed_fp_rate = round(false_positives / len(labeled), 4) if labeled else None

    pending_candidates = db.query(RetrainingCandidate).filter(RetrainingCandidate.verified_by_analyst == False).count()  # noqa: E712
    approved_candidates = db.query(RetrainingCandidate).filter(
        RetrainingCandidate.verified_by_analyst == True,  # noqa: E712
        RetrainingCandidate.consumed_in_training == False,  # noqa: E712
    ).count()

    return {
        "psi_amount_log": psi_amount,
        "drift_status": drift_status,
        "live_transactions_sampled": len(recent_tx),
        "analyst_reviewed_count": len(labeled),
        "observed_false_positive_rate": observed_fp_rate,
        "retraining_policy": "STRICT_ANALYST_VERIFICATION_GATE (unverified citizen reports are quarantined and never auto-trained)",
        "quarantined_unverified_candidates": pending_candidates,
        "analyst_approved_candidates_ready": approved_candidates,
        "registry": registry,
    }
