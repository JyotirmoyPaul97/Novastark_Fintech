"""Module 1 & 4: Real-Time UPI Fraud Detection Engine with Authorized PSP Adapter & Hybrid AI Ensemble."""

from __future__ import annotations

import math
import time
from dataclasses import dataclass
from typing import Any

import joblib
import numpy as np

from app.ai.datasets import TRANSACTION_FEATURE_NAMES
from app.ai.risk_utils import classify_risk
from app.ai.train_models import train_all_models
from app.core.config import ARTIFACTS_DIR, get_settings

KNOWN_LEGIT_HANDLES = {
    "okicici", "oksbi", "okaxis", "okhdfcbank", "ybl", "ibl", "axl", "paytm", "apl", "upi",
    "sbi", "icici", "hdfcbank", "axisbank", "kotak", "pnb", "bob", "indus", "barodampay",
}
SUSPICIOUS_VPA_TOKENS = (
    "kyc", "refund", "claim", "lottery", "prize", "support", "helpdesk", "care", "pmkisan",
    "electricity", "billpay", "verify", "cashback", "bonus", "loan", "customercare", "rbi",
)


@dataclass
class AuthorizedPSPAdapter:
    """
    Authorized integration boundary for Bank / UPI PSP / NPCI sandbox APIs.
    Real transaction interception or blocking MUST occur only inside authorized PSP rails.
    During development, operates in simulated_psp_sandbox mode.
    """

    mode: str

    def fetch_psp_risk_context(self, payee_upi: str, device_id: str | None) -> dict[str, Any]:
        return {
            "psp_rail_mode": self.mode,
            "authorized_rail_interception": self.mode == "authorized_psp_production",
            "vpa_format_valid": "@" in payee_upi and len(payee_upi.split("@")) == 2,
            "device_attestation": "sandbox_verified" if device_id else "unverified_client",
        }


class TransactionFraudEngine:
    def __init__(self) -> None:
        self._bundle: dict[str, Any] | None = None
        self._load_or_train()

    def _load_or_train(self) -> None:
        model_path = ARTIFACTS_DIR / "transaction_ensemble.joblib"
        if not model_path.exists():
            train_all_models(ARTIFACTS_DIR)
        self._bundle = joblib.load(model_path)

    def reload(self) -> None:
        model_path = ARTIFACTS_DIR / "transaction_ensemble.joblib"
        if model_path.exists():
            self._bundle = joblib.load(model_path)

    def _compute_handle_risk(self, payee_upi: str) -> tuple[float, list[str]]:
        notes: list[str] = []
        if "@" not in payee_upi:
            return 0.85, ["Malformed UPI ID missing '@' handle"]
        local, handle = payee_upi.lower().split("@", 1)
        score = 0.08
        if handle not in KNOWN_LEGIT_HANDLES:
            score += 0.38
            notes.append(f"Uncommon/unrecognized UPI PSP handle '@{handle}'")
        matched_tokens = [tok for tok in SUSPICIOUS_VPA_TOKENS if tok in local]
        if matched_tokens:
            score += min(0.50, 0.28 + 0.10 * len(matched_tokens))
            notes.append(f"Impersonation/lure keywords in UPI ID: {', '.join(matched_tokens)}")
        if sum(ch.isdigit() for ch in local) >= 7:
            score += 0.14
            notes.append("High numeric digit density in recipient VPA")
        return min(1.0, score), notes

    def analyze(self, payload: dict[str, Any], db_report_count: int = 0) -> dict[str, Any]:
        t0 = time.perf_counter()
        assert self._bundle is not None
        settings = get_settings()
        psp_adapter = AuthorizedPSPAdapter(mode=settings.psp_integration_mode)

        payee_upi = str(payload.get("payee_upi", "")).strip()
        amount = float(payload.get("amount_inr", 0.0))
        channel = str(payload.get("channel", "p2p")).lower()
        hour = int(payload.get("hour_of_day", 14)) % 24
        velocity_1h = int(payload.get("velocity_1h", 1))
        velocity_24h = int(payload.get("velocity_24h", 2))
        user_avg = max(100.0, float(payload.get("user_avg_amount_inr", 1500.0)))
        recipient_age_days = float(payload.get("recipient_age_days", 120.0))
        prior_reports = max(int(payload.get("recipient_report_count", 0)), db_report_count)
        device_changed = 1.0 if payload.get("device_changed", False) else 0.0
        geo_anomaly = 1.0 if payload.get("geo_anomaly", False) else 0.0
        hesitation = float(payload.get("behavioral_hesitation_score", 0.1))
        qr_payload = str(payload.get("qr_payload", "") or "")
        payment_link = str(payload.get("payment_link", "") or "")

        handle_risk, handle_notes = self._compute_handle_risk(payee_upi)
        is_collect = 1.0 if channel == "collect_request" else 0.0
        is_qr_intent = 1.0 if channel in ("qr_scan", "intent_link") or bool(qr_payload) else 0.0
        is_round_high = 1.0 if (amount >= 5000 and round(amount) % 1000 == 0) else 0.0
        amount_ratio = min(20.0, amount / user_avg)

        features = np.array([[
            math.log1p(max(0.0, amount)),
            is_round_high,
            is_collect,
            is_qr_intent,
            float(hour),
            float(velocity_1h),
            float(velocity_24h),
            amount_ratio,
            recipient_age_days,
            float(prior_reports),
            device_changed,
            geo_anomaly,
            handle_risk,
            max(0.0, min(1.0, hesitation)),
        ]], dtype=np.float64)

        scaler = self._bundle["scaler"]
        X_sc = scaler.transform(features)

        p_xgb = float(self._bundle["xgb"].predict_proba(features)[0, 1])
        p_lgb = float(self._bundle["lgbm"].predict_proba(features)[0, 1])
        p_rf = float(self._bundle["rf"].predict_proba(features)[0, 1])
        iso_raw = float(-self._bundle["iso_forest"].decision_function(X_sc)[0])
        p_iso = float(1.0 / (1.0 + math.exp(-3.5 * iso_raw)))
        recon = self._bundle["autoencoder"].predict(X_sc)
        mse = float(np.mean((X_sc - recon) ** 2))
        p_ae = float(min(1.0, max(0.0, mse / (2.5 * self._bundle["ae_p95"]))))

        meta_in = np.array([[p_xgb, p_lgb, p_rf, p_iso, p_ae]])
        ml_prob = float(self._bundle["meta_calibrator"].predict_proba(meta_in)[0, 1])

        # Stage 2: Deterministic Rule Pre-Screening & Threat Intelligence Boost
        indicators: list[str] = list(handle_notes)
        rule_boost = 0.0

        if prior_reports >= 1:
            rule_boost += min(0.35, 0.16 + 0.06 * prior_reports)
            indicators.append(f"Recipient UPI matched {prior_reports} prior fraud report(s) in threat database")
        if is_collect and amount >= 2000:
            rule_boost += 0.10
            indicators.append("High-value UPI Collect Request (collect requests authorize debit, never receipt)")
        if velocity_1h >= 5:
            rule_boost += 0.10
            indicators.append(f"Abnormal short-window transaction burst ({velocity_1h} txns in 1 hour)")
        if device_changed and geo_anomaly:
            rule_boost += 0.14
            indicators.append("Simultaneous new device fingerprint and geographic anomaly detected")
        if recipient_age_days < 7:
            rule_boost += 0.08
            indicators.append(f"Newly registered recipient VPA ({int(recipient_age_days)} days old)")
        if amount_ratio >= 5.0:
            rule_boost += 0.07
            indicators.append(f"Amount is {amount_ratio:.1f}x higher than user's typical transaction baseline")
        if 0 <= hour <= 4 and amount >= 5000:
            rule_boost += 0.06
            indicators.append("Late-night high-value transfer outside normal behavioral window")
        if hesitation >= 0.65:
            rule_boost += 0.08
            indicators.append("Elevated behavioral anomaly / possible remote-coaching or screen-share cadence")
        if qr_payload and ("am=" in qr_payload or "mode=02" in qr_payload or "intent" in qr_payload.lower()):
            if "am=" in qr_payload and is_collect:
                rule_boost += 0.10
                indicators.append("QR payload pre-fills fixed debit amount / collect intent")
        if payment_link:
            indicators.append("Payment initiated via external link (verify domain before PIN entry)")

        combined_prob = min(0.99, max(ml_prob, min(0.98, 0.78 * ml_prob + rule_boost)))
        fraud_score = round(combined_prob * 100.0, 2)
        risk_level, alert_headline, recommended_action = classify_risk(fraud_score)

        # Model confidence from inter-model agreement
        model_scores = [p_xgb, p_lgb, p_rf, p_iso, p_ae]
        agreement = 1.0 - float(np.std(model_scores)) * 1.6
        model_confidence = round(max(0.45, min(0.98, agreement)), 3)

        # Explainable AI: Top contributing standardized features weighted by XGB feature importances
        xgb_imp = self._bundle["xgb"].feature_importances_
        contributions = []
        for idx, fname in enumerate(TRANSACTION_FEATURE_NAMES):
            z_val = float(X_sc[0, idx])
            impact = round(abs(z_val) * float(xgb_imp[idx]) * 100.0, 2)
            contributions.append({
                "feature": fname,
                "raw_value": round(float(features[0, idx]), 3),
                "attribution_weight": impact,
            })
        contributions.sort(key=lambda c: c["attribution_weight"], reverse=True)

        if not indicators:
            indicators.append("No high-risk rule triggers; scoring driven by baseline transaction profile")

        explanation = (
            f"Hybrid ensemble score {fraud_score}/100 ({risk_level}). "
            f"Sub-models: XGB={p_xgb:.2f}, LGBM={p_lgb:.2f}, RF={p_rf:.2f}, IsoForest={p_iso:.2f}, Autoencoder={p_ae:.2f}. "
            f"Top drivers: {', '.join(c['feature'] for c in contributions[:3])}."
        )

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        psp_ctx = psp_adapter.fetch_psp_risk_context(payee_upi, payload.get("device_id"))

        return {
            "fraud_probability": fraud_score,
            "risk_level": risk_level,
            "alert_headline": alert_headline,
            "explanation": explanation,
            "indicators": indicators,
            "recommended_action": recommended_action,
            "model_confidence": model_confidence,
            "submodel_breakdown": {
                "xgboost": round(p_xgb * 100, 2),
                "lightgbm": round(p_lgb * 100, 2),
                "random_forest": round(p_rf * 100, 2),
                "isolation_forest_anomaly": round(p_iso * 100, 2),
                "mlp_autoencoder_anomaly": round(p_ae * 100, 2),
            },
            "explainability": contributions[:5],
            "feature_vector": {name: float(features[0, i]) for i, name in enumerate(TRANSACTION_FEATURE_NAMES)},
            "psp_context": psp_ctx,
            "latency_ms": latency_ms,
        }
