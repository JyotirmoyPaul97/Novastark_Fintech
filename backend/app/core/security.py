"""Government-grade security primitives: Auth, MFA, RBAC, encryption at rest, PII masking, and audit chaining."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

import jwt
from cryptography.fernet import Fernet
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.db.database import get_db

bearer_scheme = HTTPBearer(auto_error=False)

ROLES = ("citizen", "bank_analyst", "soc_investigator", "gov_admin")
GOV_ROLES = ("bank_analyst", "soc_investigator", "gov_admin")


def _derive_fernet_key(raw_secret: str) -> bytes:
    digest = hashlib.sha256(raw_secret.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest)


def get_fernet() -> Fernet:
    settings = get_settings()
    if settings.encryption_key:
        key_bytes = settings.encryption_key.encode("utf-8")
        return Fernet(key_bytes)
    return Fernet(_derive_fernet_key(settings.jwt_secret_key))


def encrypt_sensitive_text(plaintext: str) -> str:
    if not plaintext:
        return ""
    return get_fernet().encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_sensitive_text(ciphertext: str) -> str:
    if not ciphertext:
        return ""
    return get_fernet().decrypt(ciphertext.encode("utf-8")).decode("utf-8")


def hash_secret(secret: str, salt: str | None = None) -> str:
    salt_val = salt or secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), salt_val.encode("utf-8"), 120_000)
    return f"{salt_val}${dk.hex()}"


def verify_secret(secret: str, stored_hash: str) -> bool:
    try:
        salt_val, expected_hex = stored_hash.split("$", 1)
    except ValueError:
        return False
    dk = hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), salt_val.encode("utf-8"), 120_000)
    return hmac.compare_digest(dk.hex(), expected_hex)


def anonymize_identifier(value: str) -> str:
    """One-way salted SHA-256 pseudonymization for separating PII from ML datasets."""
    settings = get_settings()
    return hashlib.sha256(f"{settings.jwt_secret_key}:{value.strip().lower()}".encode("utf-8")).hexdigest()[:24]


def mask_phone(phone: str) -> str:
    digits = re.sub(r"\D", "", phone)
    if len(digits) <= 4:
        return "****"
    return f"{'*' * (len(digits) - 4)}{digits[-4:]}"


def mask_upi(upi_id: str) -> str:
    if "@" not in upi_id:
        return upi_id[:2] + "***"
    local, handle = upi_id.split("@", 1)
    visible = local[:2] if len(local) > 2 else local[:1]
    return f"{visible}***@{handle}"


def mask_account(account_no: str) -> str:
    clean = re.sub(r"\s+", "", account_no)
    if len(clean) <= 4:
        return "****"
    return f"XXXX{clean[-4:]}"


_SENSITIVE_CREDENTIAL_PATTERNS = [
    (re.compile(r"\b(?:upi\s*pin|atm\s*pin|mpin|tpin)\s*[:=\-]?\s*\d{4,6}\b", re.I), "UPI/ATM PIN"),
    (re.compile(r"\b(?:cvv|cvc)\s*[:=\-]?\s*\d{3,4}\b", re.I), "Card CVV"),
    (re.compile(r"\b(?:otp|one\s*time\s*password)\s*(?:is|:|=)?\s*\d{4,8}\b", re.I), "OTP"),
    (re.compile(r"\b(?:password|passcode|netbanking\s*pwd)\s*[:=\-]?\s*\S{4,}\b", re.I), "Banking Password"),
]


def detect_and_redact_credentials(text: str) -> tuple[str, list[str]]:
    """Detect and redact accidental credential sharing (PIN, OTP, CVV, passwords)."""
    found: list[str] = []
    redacted = text
    for pattern, label in _SENSITIVE_CREDENTIAL_PATTERNS:
        if pattern.search(redacted):
            found.append(label)
            redacted = pattern.sub(f"[REDACTED_{label.upper().replace(' ', '_').replace('/', '_')}]", redacted)
    return redacted, found


def create_access_token(subject: str, role: str, mfa_verified: bool = False, extra: dict[str, Any] | None = None) -> str:
    settings = get_settings()
    now = datetime.now(timezone.utc)
    payload: dict[str, Any] = {
        "sub": subject,
        "role": role,
        "mfa_verified": mfa_verified,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=settings.access_token_expire_minutes)).timestamp()),
    }
    if extra:
        payload.update(extra)
    return jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)


def decode_access_token(token: str) -> dict[str, Any]:
    settings = get_settings()
    try:
        return jwt.decode(token, settings.jwt_secret_key, algorithms=[settings.jwt_algorithm])
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid or expired authentication token: {exc}",
        ) from exc


def get_current_user_optional(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> dict[str, Any] | None:
    if credentials is None:
        return None
    return decode_access_token(credentials.credentials)


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> dict[str, Any]:
    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
        )
    return decode_access_token(credentials.credentials)


def require_roles(allowed_roles: Iterable[str], require_mfa: bool = False):
    allowed_set = set(allowed_roles)

    def _dependency(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        if user.get("role") not in allowed_set:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient role permissions for this government/security resource",
            )
        if require_mfa and not user.get("mfa_verified", False):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Multi-factor authentication verification required",
            )
        return user

    return _dependency


def compute_audit_hash(prev_hash: str, timestamp_iso: str, actor_id: str, action: str, target: str, details_json: str) -> str:
    material = f"{prev_hash}|{timestamp_iso}|{actor_id}|{action}|{target}|{details_json}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def append_audit_log(
    db: Session,
    *,
    actor_id: str,
    actor_role: str,
    action: str,
    target: str,
    details: dict[str, Any] | None = None,
    ip_address: str = "127.0.0.1",
) -> None:
    from app.db.models import AuditLog

    last_entry = db.query(AuditLog).order_by(AuditLog.id.desc()).first()
    prev_hash = last_entry.entry_hash if last_entry else "GENESIS_0000000000000000000000000000"
    now_iso = datetime.now(timezone.utc).isoformat()
    details_str = json.dumps(details or {}, sort_keys=True, default=str)
    entry_hash = compute_audit_hash(prev_hash, now_iso, actor_id, action, target, details_str)
    row = AuditLog(
        timestamp_iso=now_iso,
        actor_id=actor_id,
        actor_role=actor_role,
        action=action,
        target=target,
        details_json=details_str,
        ip_address=ip_address,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )
    db.add(row)
    db.commit()


def verify_audit_chain(db: Session) -> dict[str, Any]:
    from app.db.models import AuditLog

    rows = db.query(AuditLog).order_by(AuditLog.id.asc()).all()
    expected_prev = "GENESIS_0000000000000000000000000000"
    for idx, row in enumerate(rows):
        if row.prev_hash != expected_prev:
            return {"valid": False, "checked_entries": idx + 1, "broken_at_id": row.id, "reason": "prev_hash_mismatch"}
        recomputed = compute_audit_hash(
            row.prev_hash, row.timestamp_iso, row.actor_id, row.action, row.target, row.details_json
        )
        if not hmac.compare_digest(recomputed, row.entry_hash):
            return {"valid": False, "checked_entries": idx + 1, "broken_at_id": row.id, "reason": "entry_hash_mismatch"}
        expected_prev = row.entry_hash
    return {"valid": True, "checked_entries": len(rows), "broken_at_id": None, "reason": "ok"}
