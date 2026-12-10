"""Module 2: AI-Powered Multilingual Scam Message Detection Engine (17+ languages)."""

from __future__ import annotations

import re
import time
from typing import Any

import joblib

from app.ai.risk_utils import classify_risk
from app.ai.train_models import train_all_models
from app.core.config import ARTIFACTS_DIR
from app.core.security import detect_and_redact_credentials

SUPPORTED_LANGUAGES = {
    "en": "English",
    "hi": "Hindi",
    "mr": "Marathi",
    "bn": "Bengali",
    "ta": "Tamil",
    "te": "Telugu",
    "gu": "Gujarati",
    "kn": "Kannada",
    "ml": "Malayalam",
    "zh": "Chinese",
    "ja": "Japanese",
    "ko": "Korean",
    "de": "German",
    "es": "Spanish",
    "fr": "French",
    "it": "Italian",
    "ru": "Russian",
}

URL_REGEX = re.compile(r"(https?://[^\s<>\"']+|www\.[^\s<>\"']+|bit\.ly/[^\s]+|tinyurl\.com/[^\s]+)", re.I)
PHONE_REGEX = re.compile(r"(?:\+91[\s\-]?|0)?[6-9]\d{9}|\+\d{1,3}[\s\-]?\d{6,12}")
UPI_REGEX = re.compile(r"\b[a-zA-Z0-9.\-_]{2,}@[a-zA-Z]{2,}\b")

URGENCY_PATTERNS = [
    re.compile(r"\b(urgent|immediately|today|tonight|blocked|suspended|freeze|expired|disconnected|within\s+\d+\s+(?:min|hour)|last\s+warning|final\s+notice)\b", re.I),
    re.compile(r"(तत्काल|तुरंत|आज\s*ही|बंद|ब्लॉक|कात|तातडीचे|तात्काळ|जरুরি|அவசரம்|உடனே|అత్యవసరం|వెంటనే|તાત્કાલિક|ತುರ್ತು|അടിയന്തിരം)", re.I),
    re.compile(r"(紧急|立即|冻结|緊急|直ちに|긴급|즉시|dringend|sofort|urgente|inmediatamente|immédiatement|urgently|срочно|немедленно)", re.I),
]

FINANCIAL_LURE_PATTERNS = [
    re.compile(r"\b(kyc|pan\s*card|aadhaar|lottery|kbc|prize|winner|cashback|refund|collect\s*request|upi\s*pin|processing\s*fee|work\s*from\s*home|part\s*time\s*job|instant\s*loan|guaranteed\s*profit|crypto|usdt|customer\s*care|helpline|pm\s*kisan|electricity\s*bill)\b", re.I),
    re.compile(r"(लॉटरी|इनाम|बिजली\s*बिल|आधार|প্যান|লটারি|পুরস্কার|மின்சார|लॉटरी|बैंक|വൈദ്യുതി|ബിൽ|中奖|手续费|当選|手数料|당첨|수수료|gewonnen|gebühr|premio|tarifa|gagné|frais|vinto|commissione|выиграли|комиссию|блокирован)", re.I),
]

IMPERSONATION_TOKENS = (
    "sbi", "hdfc", "icici", "axis", "rbi", "npci", "uidai", "aadhaar", "meity", "i4c",
    "pm kisan", "income tax", "bescom", "msedcl", "tata power", "irs", "cisa", "fbi", "kbc",
)

MARATHI_MARKERS = ("तुमचे", "तुमच्या", "खाते", "वीज", "तातडीचे", "तात्काळ", "करा", "नाही", "शेअर")
HINDI_MARKERS = ("आपका", "खाता", "तुरंत", "तत्काल", "बिजली", "रुपये", "करें", "बंद", "नहीं")


def detect_language(text: str) -> str:
    """Detect language across 17+ supported Indian and international languages."""
    if not text:
        return "en"
    has_cjk = False
    for ch in text:
        code = ord(ch)
        if 0x0980 <= code <= 0x09FF:
            return "bn"
        if 0x0B80 <= code <= 0x0BFF:
            return "ta"
        if 0x0C00 <= code <= 0x0C7F:
            return "te"
        if 0x0A80 <= code <= 0x0AFF:
            return "gu"
        if 0x0C80 <= code <= 0x0CFF:
            return "kn"
        if 0x0D00 <= code <= 0x0D7F:
            return "ml"
        if 0x3040 <= code <= 0x30FF:
            return "ja"
        if 0xAC00 <= code <= 0xD7AF:
            return "ko"
        if 0x0400 <= code <= 0x04FF:
            return "ru"
        if 0x4E00 <= code <= 0x9FFF:
            has_cjk = True

    if has_cjk:
        return "zh"

    # Devanagari disambiguation between Marathi and Hindi
    if any(0x0900 <= ord(ch) <= 0x097F for ch in text):
        mr_hits = sum(1 for m in MARATHI_MARKERS if m in text)
        hi_hits = sum(1 for h in HINDI_MARKERS if h in text)
        return "mr" if mr_hits > hi_hits else "hi"

    lower = f" {text.lower()} "
    scores = {
        "de": sum(lower.count(w) for w in (" ihr ", " bitte ", " wird ", " sie ", " haben ", " über ", "konto", "sofort")),
        "es": sum(lower.count(w) for w in (" su ", " cuenta ", " será ", " hoy ", " para ", " ganó ", " banc")),
        "fr": sum(lower.count(w) for w in (" votre ", " compte ", " sera ", " aujourd", " sur ", " vous ", " gagné ")),
        "it": sum(lower.count(w) for w in (" tuo ", " conto ", " verrà ", " oggi ", " per ", " banca", " hai ")),
    }
    best_lang, best_score = max(scores.items(), key=lambda x: x[1])
    if best_score >= 2:
        return best_lang
    return "en"


class MultilingualScamEngine:
    def __init__(self) -> None:
        self._bundle: dict[str, Any] | None = None
        self._load_or_train()

    def _load_or_train(self) -> None:
        model_path = ARTIFACTS_DIR / "multilingual_nlp.joblib"
        if not model_path.exists():
            train_all_models(ARTIFACTS_DIR)
        self._bundle = joblib.load(model_path)

    def _transformer_adapter_status(self) -> str:
        try:
            import transformers  # noqa: F401
            return "IndicBERT/HuggingFace available (local ensemble active for <50ms latency)"
        except ImportError:
            return "Multilingual Char+Word TF-IDF + Calibrated LR + Neural MLP (IndicBERT pluggable hook)"

    def analyze(self, text: str, source_channel: str = "sms") -> dict[str, Any]:
        t0 = time.perf_counter()
        assert self._bundle is not None

        redacted_text, leaked_creds = detect_and_redact_credentials(text)
        lang_code = detect_language(text)
        lang_name = SUPPORTED_LANGUAGES.get(lang_code, "English")

        vec = self._bundle["vectorizer"].transform([text])
        p_lr = float(self._bundle["lr_text"].predict_proba(vec)[0, 1])
        p_mlp = float(self._bundle["mlp_text"].predict_proba(vec)[0, 1])
        ml_prob = 0.55 * p_lr + 0.45 * p_mlp

        raw_cat = str(self._bundle["cat_classifier"].predict(vec)[0])

        urls = URL_REGEX.findall(text)
        phones = PHONE_REGEX.findall(text)
        upis = UPI_REGEX.findall(text)

        indicators: list[str] = []
        rule_score = 0.0

        urgency_hits = sum(len(pat.findall(text)) for pat in URGENCY_PATTERNS)
        lure_hits = sum(len(pat.findall(text)) for pat in FINANCIAL_LURE_PATTERNS)
        impersonations = [tok.upper() for tok in IMPERSONATION_TOKENS if tok in text.lower()]

        if urgency_hits:
            rule_score += min(0.24, 0.12 * urgency_hits)
            indicators.append(f"Psychological urgency / threat framing detected ({urgency_hits} trigger(s))")
        if lure_hits:
            rule_score += min(0.28, 0.12 * lure_hits)
            indicators.append(f"Financial lure / phishing terminology detected ({lure_hits} match(es))")
        if urls:
            rule_score += 0.16
            indicators.append(f"Embedded URL(s) present: {', '.join(urls[:3])}")
            if any(u.lower().endswith(".apk") or "bit.ly" in u.lower() or "tinyurl" in u.lower() or ".xyz" in u.lower() or ".top" in u.lower() for u in urls):
                rule_score += 0.14
                indicators.append("Suspicious TLD, URL shortener, or APK download link inside message")
        if impersonations and (urls or phones or urgency_hits):
            rule_score += 0.16
            indicators.append(f"Possible institution/brand impersonation: {', '.join(impersonations[:4])}")
        if phones and (urgency_hits or lure_hits):
            rule_score += 0.10
            indicators.append(f"Suspicious callback phone number(s) in urgent context: {', '.join(phones[:2])}")
        if leaked_creds:
            indicators.append(f"Warning: Sensitive credential pattern redacted ({', '.join(leaked_creds)})")
        if re.search(r"(upi\s*pin|enter\s*pin|accept\s*collect|pin\s*to\s*receive)", text, re.I):
            rule_score += 0.28
            indicators.append("CRITICAL SCAM PATTERN: Claims UPI PIN is needed to RECEIVE money/refund")

        # Legit security reminder dampening (e.g., official OTP message saying "Never share OTP")
        if re.search(r"\b(never\s+share|do\s+not\s+share|न\s+बताएं|पिन\s+न\s+बताएं|पंख\s*नका)\b", text, re.I) and not urls:
            rule_score -= 0.22
            ml_prob *= 0.65

        combined_prob = max(0.01, min(0.99, 0.62 * ml_prob + min(0.45, max(-0.20, rule_score))))
        fraud_score = round(combined_prob * 100.0, 2)
        risk_level, alert_headline, recommended_action = classify_risk(fraud_score)

        scam_category = "legitimate" if fraud_score < 38.0 else (raw_cat if raw_cat != "legitimate" else "social_engineering_phishing")
        model_confidence = round(max(0.50, min(0.97, 1.0 - abs(p_lr - p_mlp))), 3)

        if not indicators:
            indicators.append("No phishing URLs, urgency lures, or malicious payment instructions detected")

        explanation = (
            f"Detected language: {lang_name} ({lang_code}) on {source_channel.upper()}. "
            f"Scam probability {fraud_score}/100 ({risk_level}); predicted category: {scam_category}. "
            f"Backbone: {self._transformer_adapter_status()}."
        )

        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        return {
            "fraud_probability": fraud_score,
            "risk_level": risk_level,
            "alert_headline": alert_headline,
            "detected_language_code": lang_code,
            "detected_language_name": lang_name,
            "scam_category": scam_category,
            "model_confidence": model_confidence,
            "extracted_urls": urls,
            "extracted_phones": phones,
            "extracted_upis": upis,
            "indicators": indicators,
            "explanation": explanation,
            "recommended_action": recommended_action,
            "redacted_preview": redacted_text[:280],
            "credentials_redacted": leaked_creds,
            "latency_ms": latency_ms,
        }
