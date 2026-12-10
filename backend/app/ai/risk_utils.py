"""Shared risk classification, alert message templates, and safety disclaimers."""

from __future__ import annotations


SAFE_NON_GUARANTEE_NOTE = (
    "Advisory: Low/No known fraud indicators detected. A 'Safe' or 'Low Risk' classification is NOT a guarantee "
    "that a transaction, message, or link is legitimate. Always verify the recipient independently before authorizing payment."
)


def classify_risk(score_0_to_100: float) -> tuple[str, str, str]:
    """Return (risk_level, alert_headline, recommended_action)."""
    score = max(0.0, min(100.0, float(score_0_to_100)))
    if score >= 82.0:
        return (
            "Critical",
            "This payment request has multiple indicators of financial fraud. Do not proceed until independently verified.",
            "STOP immediately. Do NOT enter your UPI PIN or click any link. Block the sender, screenshot the evidence, and report to 1930 / cybercrime.gov.in (or IC3/FTC in US).",
        )
    if score >= 62.0:
        return (
            "High Risk",
            "This message or transaction contains suspicious financial instructions and potentially fraudulent indicators.",
            "Do NOT authorize payment or share any details. Independently contact your bank or recipient using an official verified number.",
        )
    if score >= 38.0:
        return (
            "Medium Risk",
            "This payment recipient or message has unusual indicators. Verify the recipient before transferring money.",
            "Pause and verify the recipient identity out-of-band (voice call to a known number) and confirm the exact UPI handle before proceeding.",
        )
    if score >= 18.0:
        return (
            "Low Risk",
            "No significant fraud indicators were detected.",
            f"Low risk indicators observed. {SAFE_NON_GUARANTEE_NOTE}",
        )
    return (
        "Safe",
        "No significant fraud indicators were detected.",
        SAFE_NON_GUARANTEE_NOTE,
    )
