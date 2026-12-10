"""Module 10: AI Cybersecurity Assistant with Strict Credential Guardrails."""

from __future__ import annotations

import re
from typing import Any

from app.ai.multilingual_nlp import MultilingualScamEngine
from app.ai.url_scanner import ScamUrlScanner
from app.core.security import detect_and_redact_credentials

CREDENTIAL_ASK_BLOCK_NOTICE = (
    "SECURITY NOTICE: Never share your UPI PIN, ATM PIN, OTP, CVV, or net-banking password with anyone — "
    "including bank officials, customer care, or this assistant. Genuine banks and government agencies NEVER ask for PINs or OTPs. "
    "Also remember: entering your UPI PIN ALWAYS sends money OUT of your account; you NEVER enter a PIN to receive money or cashback."
)


class CyberSecurityAssistant:
    def __init__(self, nlp_engine: MultilingualScamEngine, url_scanner: ScamUrlScanner) -> None:
        self.nlp_engine = nlp_engine
        self.url_scanner = url_scanner

    def respond(self, query: str, language: str = "en") -> dict[str, Any]:
        redacted_query, leaked_creds = detect_and_redact_credentials(query)
        lower = redacted_query.lower()

        urls = re.findall(r"(https?://[^\s]+|www\.[^\s]+|bit\.ly/[^\s]+|tinyurl\.com/[^\s]+)", redacted_query, re.I)
        upi_matches = re.findall(r"\b[a-zA-Z0-9.\-_]{2,}@[a-zA-Z]{2,}\b", redacted_query)

        tools_invoked: list[str] = []
        analysis_summary: dict[str, Any] = {}
        reply_parts: list[str] = []

        if leaked_creds:
            reply_parts.append(
                f"ALERT: You included sensitive credential text ({', '.join(leaked_creds)}), which has been automatically redacted and NOT stored. "
                + CREDENTIAL_ASK_BLOCK_NOTICE
            )

        # If user pasted a URL, run Module 3 scanner
        if urls:
            tools_invoked.append("url_scanner")
            url_res = self.url_scanner.analyze(urls[0])
            analysis_summary["url_analysis"] = url_res
            reply_parts.append(
                f"Link Inspection ({url_res['domain']}): Risk Level is **{url_res['risk_level']}** ({url_res['fraud_probability']}/100). "
                f"{url_res['explanation']} Recommended action: {url_res['recommended_action']}"
            )

        # If user pasted a suspicious SMS/message or asks to check text
        if len(redacted_query) > 35 and any(
            kw in lower for kw in ("kyc", "blocked", "lottery", "electricity", "bill", "refund", "collect", "winner", "sms", "message", "whatsapp", "claim", "urgent", "apk")
        ):
            tools_invoked.append("multilingual_nlp_analyzer")
            msg_res = self.nlp_engine.analyze(redacted_query, source_channel="assistant_chat")
            analysis_summary["message_analysis"] = {
                "risk_level": msg_res["risk_level"],
                "fraud_probability": msg_res["fraud_probability"],
                "detected_language": msg_res["detected_language_name"],
                "scam_category": msg_res["scam_category"],
                "indicators": msg_res["indicators"],
            }
            reply_parts.append(
                f"Message Analysis ({msg_res['detected_language_name']}): Classified as **{msg_res['risk_level']}** ({msg_res['fraud_probability']}/100, category: `{msg_res['scam_category']}`). "
                f"Key indicators: {'; '.join(msg_res['indicators'][:3])}. {msg_res['recommended_action']}"
            )

        # Guidance intents
        if any(kw in lower for kw in ("lost money", "scammed", "debited", "fraud happened", "report", "1930", "ic3", "emergency")):
            reply_parts.append(
                "Immediate Fraud Response Steps:\n"
                "1. Call **1930** (India National Cyber Crime Helpline) immediately — early reporting within the 'Golden Hour' helps freeze mule accounts.\n"
                "2. File a detailed complaint at **https://cybercrime.gov.in** (or **https://www.ic3.gov** / **reportfraud.ftc.gov** in the US).\n"
                "3. Contact your bank/UPI app's official in-app dispute center to temporarily freeze UPI/netbanking.\n"
                "4. Submit the fraudulent UPI ID, phone number, or URL in our National Fraud Reporting tab so SOC investigators can link the fraud ring."
            )
        elif any(kw in lower for kw in ("secure", "protect", "safe upi", "hygiene", "prevent")):
            reply_parts.append(
                "UPI Security Checklist:\n"
                "- Never enter your UPI PIN to receive money or cashback — PIN is ONLY for outgoing payments.\n"
                "- Decline unexpected 'Collect Requests' from unknown handles.\n"
                "- Never install `.apk` files or screen-sharing apps (AnyDesk/TeamViewer) on instructions from callers.\n"
                "- Enable SIM lock, biometric app lock on UPI apps, and set conservative daily UPI transaction limits."
            )
        elif upi_matches and not urls and not reply_parts:
            reply_parts.append(
                f"You mentioned UPI ID `{upi_matches[0]}`. Use the **Check UPI ID** or **Transaction Risk Analyzer** tool on the dashboard to verify whether this handle has prior community reports or impersonation keywords before sending funds."
            )

        if not reply_parts:
            reply_parts.append(
                "I am the SentinelUPI Cybersecurity Assistant. Paste any suspicious SMS/WhatsApp message, payment link, or UPI payment scenario and I will explain the risk indicators, check links, or guide you through emergency fraud reporting (1930 / cybercrime.gov.in / IC3)."
            )

        # Always reinforce credential boundary
        if "pin" in lower or "otp" in lower or "cvv" in lower or "password" in lower:
            if not leaked_creds:
                reply_parts.append(CREDENTIAL_ASK_BLOCK_NOTICE)

        return {
            "reply": "\n\n".join(reply_parts),
            "language": language,
            "tools_invoked": tools_invoked,
            "credentials_detected_and_redacted": leaked_creds,
            "credential_policy_enforced": True,
            "analysis_summary": analysis_summary,
        }
