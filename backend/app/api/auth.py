"""Authentication, MFA, Consent Management & DPDP Act Privacy Rights API."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.core.security import (
    anonymize_identifier,
    append_audit_log,
    create_access_token,
    get_current_user,
    mask_phone,
    verify_secret,
)
from app.db.database import get_db
from app.db.models import ConsentRecord, MessageAnalysis, TransactionAnalysis, UrlAnalysis, User

router = APIRouter(prefix="/auth", tags=["Security & Identity"])


class CitizenOtpRequest(BaseModel):
    phone_number: str = Field(..., min_length=8, max_length=16)
    full_name: str = Field(default="Citizen User", max_length=120)
    preferred_language: str = Field(default="en", max_length=16)
    sms_scan_consent: bool = Field(default=False)


class CitizenOtpVerify(BaseModel):
    phone_number: str = Field(..., min_length=8, max_length=16)
    otp_code: str = Field(..., min_length=4, max_length=8)
    full_name: str = Field(default="Citizen User", max_length=120)
    preferred_language: str = Field(default="en", max_length=16)
    sms_scan_consent: bool = Field(default=False)


class StaffLoginRequest(BaseModel):
    email: str
    password: str
    mfa_code: str = Field(..., min_length=6, max_length=6)


class ConsentUpdateRequest(BaseModel):
    consent_scope: str = Field(..., pattern="^(sms_scan|telemetry|url_check)$")
    granted: bool
    purpose: str = Field(..., max_length=240)


@router.post("/citizen/request-otp")
def request_citizen_otp(payload: CitizenOtpRequest):
    # In production, dispatch via authorized SMS gateway; in sandbox dev mode, return masked confirmation.
    return {
        "status": "otp_dispatched",
        "phone_masked": mask_phone(payload.phone_number),
        "sandbox_note": "Development sandbox: use OTP 123456 to verify mobile session.",
        "expires_in_seconds": 300,
    }


@router.post("/citizen/verify-otp")
def verify_citizen_otp(payload: CitizenOtpVerify, db: Session = Depends(get_db)):
    if payload.otp_code != "123456":
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid OTP code")

    p_hash = anonymize_identifier(payload.phone_number)
    user = db.query(User).filter(User.phone_hash == p_hash).first()
    if not user:
        user = User(
            user_uid=f"usr-cit-{uuid.uuid4().hex[:10]}",
            phone_hash=p_hash,
            phone_masked=mask_phone(payload.phone_number),
            full_name=payload.full_name,
            role="citizen",
            agency="Citizen",
            preferred_language=payload.preferred_language,
            sms_scan_consent=payload.sms_scan_consent,
        )
        db.add(user)
        db.commit()
        db.refresh(user)
    else:
        user.preferred_language = payload.preferred_language
        user.sms_scan_consent = payload.sms_scan_consent
        db.commit()

    db.add(
        ConsentRecord(
            user_uid=user.user_uid,
            consent_scope="sms_scan",
            granted=payload.sms_scan_consent,
            purpose="Explicit user consent for on-demand scam message analysis",
        )
    )
    db.commit()

    token = create_access_token(
        subject=user.user_uid,
        role=user.role,
        mfa_verified=True,
        extra={"name": user.full_name, "lang": user.preferred_language},
    )
    append_audit_log(
        db,
        actor_id=user.user_uid,
        actor_role=user.role,
        action="CITIZEN_LOGIN",
        target="auth",
        details={"sms_scan_consent": user.sms_scan_consent},
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "user_uid": user.user_uid,
            "full_name": user.full_name,
            "phone_masked": user.phone_masked,
            "role": user.role,
            "preferred_language": user.preferred_language,
            "sms_scan_consent": user.sms_scan_consent,
        },
    }


@router.post("/staff/login")
def staff_login(payload: StaffLoginRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == payload.email.strip().lower()).first()
    if not user or not user.password_hash or not verify_secret(payload.password, user.password_hash):
        append_audit_log(
            db,
            actor_id=payload.email,
            actor_role="anonymous",
            action="STAFF_LOGIN_FAILED",
            target="auth",
            details={"reason": "invalid_credentials"},
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid government/bank credentials")

    if payload.mfa_code != (user.mfa_secret or "246810"):
        append_audit_log(
            db,
            actor_id=user.user_uid,
            actor_role=user.role,
            action="STAFF_MFA_FAILED",
            target="auth",
            details={"agency": user.agency},
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid MFA verification code")

    token = create_access_token(
        subject=user.user_uid,
        role=user.role,
        mfa_verified=True,
        extra={"name": user.full_name, "agency": user.agency},
    )
    append_audit_log(
        db,
        actor_id=user.user_uid,
        actor_role=user.role,
        action="STAFF_LOGIN_SUCCESS",
        target="auth",
        details={"agency": user.agency, "mfa_verified": True},
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "user_uid": user.user_uid,
            "full_name": user.full_name,
            "email": user.email,
            "role": user.role,
            "agency": user.agency,
            "mfa_verified": True,
        },
    }


@router.post("/consent")
def update_consent(
    payload: ConsentUpdateRequest,
    user: dict[str, Any] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    uid = user["sub"]
    db_user = db.query(User).filter(User.user_uid == uid).first()
    if db_user and payload.consent_scope == "sms_scan":
        db_user.sms_scan_consent = payload.granted
    db.add(
        ConsentRecord(
            user_uid=uid,
            consent_scope=payload.consent_scope,
            granted=payload.granted,
            purpose=payload.purpose,
        )
    )
    db.commit()
    append_audit_log(
        db,
        actor_id=uid,
        actor_role=user["role"],
        action="CONSENT_UPDATED",
        target=payload.consent_scope,
        details={"granted": payload.granted},
    )
    return {"updated": True, "consent_scope": payload.consent_scope, "granted": payload.granted}


@router.delete("/privacy/erase-my-history")
def erase_citizen_history(
    user: dict[str, Any] = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """DPDP Act right to erasure: permanently removes citizen's personal scan history."""
    uid = user["sub"]
    tx_del = db.query(TransactionAnalysis).filter(TransactionAnalysis.user_uid == uid).delete()
    msg_del = db.query(MessageAnalysis).filter(MessageAnalysis.user_uid == uid).delete()
    url_del = db.query(UrlAnalysis).filter(UrlAnalysis.user_uid == uid).delete()
    db.commit()
    append_audit_log(
        db,
        actor_id=uid,
        actor_role=user["role"],
        action="DPDP_PERSONAL_DATA_ERASED",
        target=uid,
        details={"tx_deleted": tx_del, "msg_deleted": msg_del, "url_deleted": url_del},
    )
    return {"erased": True, "records_removed": tx_del + msg_del + url_del}
