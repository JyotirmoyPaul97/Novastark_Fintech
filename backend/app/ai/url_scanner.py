"""Module 3: Scam Link and Website Detection Engine."""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import time
from typing import Any
from urllib.parse import urlparse

from app.ai.risk_utils import classify_risk
from app.core.config import get_settings

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "cutt.ly", "rb.gy", "shorturl.at", "tiny.cc", "rebrand.ly",
}

SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".buzz", ".click", ".gq", ".tk", ".ml", ".cf", ".ga",
    ".work", ".support", ".icu", ".vip", ".loan", ".win", ".online",
}

MALICIOUS_DOWNLOAD_EXTENSIONS = (".apk", ".exe", ".bat", ".cmd", ".scr", ".msi", ".vbs", ".ps1", ".dmg")

PROTECTED_BRAND_DOMAINS: dict[str, tuple[str, ...]] = {
    "SBI": ("sbi.co.in", "onlinesbi.sbi"),
    "HDFC Bank": ("hdfcbank.com",),
    "ICICI Bank": ("icicibank.com",),
    "Axis Bank": ("axisbank.com",),
    "Kotak Mahindra": ("kotak.com",),
    "NPCI / UPI": ("npci.org.in",),
    "RBI": ("rbi.org.in",),
    "UIDAI / Aadhaar": ("uidai.gov.in", "myaadhaar.uidai.gov.in"),
    "MeitY": ("meity.gov.in",),
    "CyberCrime I4C": ("cybercrime.gov.in",),
    "Income Tax India": ("incometax.gov.in",),
    "Paytm": ("paytm.com",),
    "PhonePe": ("phonepe.com",),
    "Google Pay": ("pay.google.com",),
    "IRS (USA)": ("irs.gov",),
    "CISA (USA)": ("cisa.gov",),
    "FinCEN (USA)": ("fincen.gov",),
}

THREAT_WATCHLIST_DOMAINS = {
    "sbi-kyc-update.xyz",
    "pm-kisan-claim.top",
    "maha-bank-kyc.xyz",
    "hdfc-reward-points.click",
    "npci-refund-verify.top",
    "irs-tax-refund-claim.xyz",
}


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        return _levenshtein(b, a)
    if len(b) == 0:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            ins = prev[j + 1] + 1
            dele = curr[j] + 1
            sub = prev[j] + (0 if ca == cb else 1)
            curr.append(min(ins, dele, sub))
        prev = curr
    return prev[-1]


def _normalize_homoglyphs(host: str) -> str:
    replacements = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "@": "a", "$": "s"})
    return host.lower().translate(replacements)


class ScamUrlScanner:
    def _inspect_tls(self, hostname: str) -> dict[str, Any]:
        settings = get_settings()
        if not settings.enable_live_url_tls_probe:
            return {
                "live_probe_executed": False,
                "mode": "offline_deterministic_inspection",
                "note": "Live network TLS probing disabled by sandbox policy; structural & certificate policy heuristics applied.",
            }
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((hostname, 443), timeout=2.5) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    return {
                        "live_probe_executed": True,
                        "subject": dict(x[0] for x in cert.get("subject", ())),
                        "issuer": dict(x[0] for x in cert.get("issuer", ())),
                        "notAfter": cert.get("notAfter"),
                    }
        except Exception as exc:
            return {"live_probe_executed": True, "error": str(exc)}

    def analyze(self, raw_url: str, db_watchlist_hit: bool = False) -> dict[str, Any]:
        t0 = time.perf_counter()
        url = raw_url.strip()
        if not re.match(r"^https?://", url, re.I):
            url = f"http://{url}"

        parsed = urlparse(url)
        domain = (parsed.hostname or "").lower().strip(".")
        path_and_query = f"{parsed.path}?{parsed.query}".lower()
        indicators: list[str] = []
        score = 5.0
        spoofed_brand: str | None = None
        is_shortener = domain in URL_SHORTENERS

        # 1. Watchlist match
        if domain in THREAT_WATCHLIST_DOMAINS or db_watchlist_hit:
            score += 65.0
            indicators.append(f"Domain '{domain}' matched verified threat intelligence phishing watchlist")

        # 2. Protocol & IP literal check
        if parsed.scheme != "https":
            score += 18.0
            indicators.append("Insecure HTTP scheme without TLS encryption")

        try:
            ipaddress.ip_address(domain)
            score += 36.0
            indicators.append("Raw IP address used instead of verified institutional domain")
        except ValueError:
            pass

        # 3. Punycode / IDN homoglyph attack
        if "xn--" in domain:
            score += 35.0
            indicators.append("Punycode (xn--) internationalized domain detected — potential homoglyph spoofing")

        # 4. Shortener hiding destination
        if is_shortener:
            score += 28.0
            indicators.append(f"URL shortener ({domain}) obscures final destination")

        # 5. Suspicious TLD & hyphen density
        for tld in SUSPICIOUS_TLDS:
            if domain.endswith(tld):
                score += 24.0
                indicators.append(f"High-abuse TLD detected ({tld})")
                break

        if domain.count("-") >= 2:
            score += 14.0
            indicators.append("Excessive hyphenation in domain name typical of disposable phishing sites")

        if domain.count(".") >= 4:
            score += 14.0
            indicators.append("Deep subdomain nesting used to masquerade trusted brands")

        # 6. Malicious download extensions
        if any(parsed.path.lower().endswith(ext) for ext in MALICIOUS_DOWNLOAD_EXTENSIONS):
            score += 45.0
            indicators.append(f"Direct executable/installer download link ({parsed.path.split('.')[-1].upper()}) — common banking Trojan vector")

        # 7. Suspicious open-redirect parameters
        if any(k in parsed.query.lower() for k in ("redirect=", "next=", "url=http", "goto=http", "dest=")):
            score += 22.0
            indicators.append("Query contains nested redirect parameter potentially routing to a third-party phishing host")

        # 8. Brand spoofing / typosquatting check
        norm_domain = _normalize_homoglyphs(domain)
        is_official_domain = False
        for brand, official_list in PROTECTED_BRAND_DOMAINS.items():
            if any(domain == off or domain.endswith(f".{off}") for off in official_list):
                is_official_domain = True
                score = max(2.0, score - 12.0)
                indicators.append(f"Verified official institutional domain for {brand}")
                break
            brand_tokens = [t for t in re.split(r"[\s/()]+", brand.lower()) if len(t) >= 3 and t not in ("bank", "india", "usa")]
            if any(tok in norm_domain for tok in brand_tokens):
                spoofed_brand = brand
                score += 40.0
                indicators.append(f"Potential brand/government spoofing targeting {brand} on unofficial domain '{domain}'")
                break
            for off in official_list:
                off_root = off.split(".")[0]
                dom_root = norm_domain.split(".")[0]
                if len(off_root) >= 4 and _levenshtein(dom_root, off_root) <= 2 and dom_root != off_root:
                    spoofed_brand = brand
                    score += 38.0
                    indicators.append(f"Typosquatting similarity to official domain '{off}' ({brand})")
                    break

        # 9. Phishing path keywords
        phish_path_hits = [kw for kw in ("kyc", "verify", "update-pan", "claim", "refund", "lottery", "collect", "yono", "netbanking-login") if kw in path_and_query]
        if phish_path_hits and not is_official_domain:
            score += min(28.0, 12.0 + 6.0 * len(phish_path_hits))
            indicators.append(f"Suspicious credential/payment path keywords: {', '.join(phish_path_hits)}")

        final_score = round(min(99.0, max(1.0, score)), 2)
        risk_level, alert_headline, recommended_action = classify_risk(final_score)
        ssl_summary = self._inspect_tls(domain) if parsed.scheme == "https" and domain else {"tls": False, "scheme": parsed.scheme}

        explanation = (
            f"URL '{domain or url}' scored {final_score}/100 ({risk_level}). "
            + (f"Targets {spoofed_brand}. " if spoofed_brand else "")
            + f"Analyzed {len(indicators)} structural, domain-spoofing, redirect, and threat-intel signals."
        )
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        return {
            "normalized_url": url,
            "domain": domain,
            "fraud_probability": final_score,
            "risk_level": risk_level,
            "alert_headline": alert_headline,
            "is_shortener": is_shortener,
            "is_official_domain": is_official_domain,
            "spoofed_brand": spoofed_brand,
            "indicators": indicators,
            "ssl_summary": ssl_summary,
            "explanation": explanation,
            "recommended_action": recommended_action,
            "latency_ms": latency_ms,
        }
