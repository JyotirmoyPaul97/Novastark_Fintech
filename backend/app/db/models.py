"""Database models covering users, consent, analysis logs, fraud reports, graph entities, alerts, and audit chain."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import Boolean, Column, DateTime, Float, Integer, String, Text

from app.db.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    user_uid = Column(String(64), unique=True, index=True, nullable=False)
    phone_hash = Column(String(128), unique=True, index=True, nullable=True)
    phone_masked = Column(String(32), nullable=True)
    email = Column(String(128), unique=True, index=True, nullable=True)
    full_name = Column(String(128), nullable=False)
    role = Column(String(32), nullable=False, default="citizen")  # citizen, bank_analyst, soc_investigator, gov_admin
    agency = Column(String(64), nullable=True)  # e.g., MeitY, I4C, NPCI, RBI, CISA, FinCEN
    password_hash = Column(String(256), nullable=True)
    mfa_secret = Column(String(64), nullable=True)
    preferred_language = Column(String(16), default="en")
    sms_scan_consent = Column(Boolean, default=False)
    is_active = Column(Boolean, default=True)
    trust_score = Column(Float, default=0.75)
    created_at = Column(DateTime(timezone=True), default=utcnow)


class ConsentRecord(Base):
    __tablename__ = "consent_records"

    id = Column(Integer, primary_key=True, index=True)
    user_uid = Column(String(64), index=True, nullable=False)
    consent_scope = Column(String(64), nullable=False)  # sms_scan, telemetry, url_check
    granted = Column(Boolean, nullable=False)
    purpose = Column(String(256), nullable=False)
    recorded_at = Column(DateTime(timezone=True), default=utcnow)


class TransactionAnalysis(Base):
    __tablename__ = "transaction_analyses"

    id = Column(Integer, primary_key=True, index=True)
    analysis_id = Column(String(64), unique=True, index=True, nullable=False)
    user_uid = Column(String(64), index=True, nullable=True)
    payer_pseudonym = Column(String(64), nullable=False)
    payee_upi_masked = Column(String(128), nullable=False)
    payee_upi_hash = Column(String(64), index=True, nullable=False)
    amount_inr = Column(Float, nullable=False)
    channel = Column(String(32), nullable=False)  # p2p, collect_request, qr_scan, intent_link
    integration_mode = Column(String(32), nullable=False, default="simulated_psp_sandbox")
    fraud_probability = Column(Float, nullable=False)  # 0..100
    risk_level = Column(String(24), nullable=False)  # Safe, Low Risk, Medium Risk, High Risk, Critical
    model_confidence = Column(Float, nullable=False)
    indicators_json = Column(Text, nullable=False)
    explanation = Column(Text, nullable=False)
    recommended_action = Column(Text, nullable=False)
    latency_ms = Column(Float, nullable=False)
    state_code = Column(String(64), default="Maharashtra")
    district = Column(String(64), default="Mumbai")
    analyst_label = Column(String(32), nullable=True)  # confirmed_fraud, false_positive, null
    created_at = Column(DateTime(timezone=True), default=utcnow)


class MessageAnalysis(Base):
    __tablename__ = "message_analyses"

    id = Column(Integer, primary_key=True, index=True)
    analysis_id = Column(String(64), unique=True, index=True, nullable=False)
    user_uid = Column(String(64), index=True, nullable=True)
    source_channel = Column(String(32), nullable=False)  # sms, whatsapp, email, telegram
    detected_language = Column(String(32), nullable=False)
    scam_category = Column(String(64), nullable=False)
    fraud_probability = Column(Float, nullable=False)
    risk_level = Column(String(24), nullable=False)
    model_confidence = Column(Float, nullable=False)
    extracted_urls_json = Column(Text, nullable=False)
    extracted_indicators_json = Column(Text, nullable=False)
    explanation = Column(Text, nullable=False)
    redacted_preview = Column(String(280), nullable=False)  # PII/credential-safe excerpt
    latency_ms = Column(Float, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow)


class UrlAnalysis(Base):
    __tablename__ = "url_analyses"

    id = Column(Integer, primary_key=True, index=True)
    analysis_id = Column(String(64), unique=True, index=True, nullable=False)
    user_uid = Column(String(64), index=True, nullable=True)
    normalized_url = Column(String(512), index=True, nullable=False)
    domain = Column(String(256), index=True, nullable=False)
    fraud_probability = Column(Float, nullable=False)
    risk_level = Column(String(24), nullable=False)
    is_shortener = Column(Boolean, default=False)
    spoofed_brand = Column(String(64), nullable=True)
    indicators_json = Column(Text, nullable=False)
    ssl_summary_json = Column(Text, nullable=False)
    explanation = Column(Text, nullable=False)
    latency_ms = Column(Float, nullable=False)
    created_at = Column(DateTime(timezone=True), default=utcnow)


class FraudReport(Base):
    __tablename__ = "fraud_reports"

    id = Column(Integer, primary_key=True, index=True)
    report_id = Column(String(64), unique=True, index=True, nullable=False)
    reporter_uid_hash = Column(String(64), index=True, nullable=False)
    fraud_category = Column(String(64), index=True, nullable=False)
    entity_type = Column(String(32), index=True, nullable=False)  # upi_id, phone, bank_account, url, sms, customer_care, qr
    entity_value_encrypted = Column(Text, nullable=False)
    entity_value_masked = Column(String(128), nullable=False)
    entity_hash = Column(String(64), index=True, nullable=False)
    evidence_encrypted = Column(Text, nullable=False)
    evidence_hash = Column(String(64), index=True, nullable=False)
    amount_lost_inr = Column(Float, default=0.0)
    state = Column(String(64), index=True, default="Maharashtra")
    district = Column(String(64), index=True, default="Mumbai")
    country = Column(String(16), default="IN")
    verification_status = Column(String(32), index=True, default="Pending Verification")
    # Pending Verification, Under Investigation, Verified Fraud, Rejected / False Report
    investigation_status = Column(String(32), default="Queued")  # Queued, Active, Escalated to I4C/FinCEN, Closed
    risk_score = Column(Float, nullable=False, default=50.0)
    corroboration_count = Column(Integer, default=1)
    duplicate_of_report_id = Column(String(64), nullable=True)
    assigned_investigator = Column(String(64), nullable=True)
    analyst_notes = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class FraudEntity(Base):
    __tablename__ = "fraud_entities"

    id = Column(Integer, primary_key=True, index=True)
    entity_id = Column(String(64), unique=True, index=True, nullable=False)
    entity_type = Column(String(32), index=True, nullable=False)  # upi_id, phone, bank_account, url, qr, campaign
    display_label = Column(String(128), nullable=False)
    entity_hash = Column(String(64), unique=True, index=True, nullable=False)
    base_risk_score = Column(Float, default=50.0)
    propagated_risk_score = Column(Float, default=50.0)
    report_count = Column(Integer, default=1)
    verified_malicious = Column(Boolean, default=False)
    country = Column(String(16), default="IN")
    created_at = Column(DateTime(timezone=True), default=utcnow)


class GraphEdge(Base):
    __tablename__ = "graph_edges"

    id = Column(Integer, primary_key=True, index=True)
    source_entity_id = Column(String(64), index=True, nullable=False)
    target_entity_id = Column(String(64), index=True, nullable=False)
    relation_type = Column(String(64), nullable=False)  # linked_to_upi, shares_phone, redirects_to, payout_account, campaign_member
    evidence_status = Column(String(32), nullable=False, default="suspected_correlation")
    # MUST distinguish: "verified_evidence" vs "suspected_correlation"
    confidence = Column(Float, default=0.6)
    created_at = Column(DateTime(timezone=True), default=utcnow)


class AlertEvent(Base):
    __tablename__ = "alert_events"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(String(64), unique=True, index=True, nullable=False)
    target_user_uid = Column(String(64), index=True, nullable=True)  # null means SOC/global broadcast
    severity = Column(String(24), index=True, nullable=False)  # Critical, High, Medium, Low
    title = Column(String(160), nullable=False)
    message = Column(Text, nullable=False)
    source_module = Column(String(48), nullable=False)
    reference_id = Column(String(64), nullable=True)
    acknowledged = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), default=utcnow)


class RetrainingCandidate(Base):
    __tablename__ = "retraining_candidates"

    id = Column(Integer, primary_key=True, index=True)
    candidate_id = Column(String(64), unique=True, index=True, nullable=False)
    source_report_id = Column(String(64), index=True, nullable=False)
    domain_type = Column(String(32), nullable=False)  # transaction, message, url
    anonymized_features_json = Column(Text, nullable=False)
    proposed_label = Column(Integer, nullable=False)
    verified_by_analyst = Column(Boolean, default=False)  # Gate: never auto-train on unverified citizen reports
    analyst_id = Column(String(64), nullable=True)
    consumed_in_training = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), default=utcnow)


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    timestamp_iso = Column(String(64), nullable=False)
    actor_id = Column(String(64), nullable=False)
    actor_role = Column(String(32), nullable=False)
    action = Column(String(64), nullable=False)
    target = Column(String(128), nullable=False)
    details_json = Column(Text, nullable=False)
    ip_address = Column(String(64), nullable=False)
    prev_hash = Column(String(64), nullable=False)
    entry_hash = Column(String(64), nullable=False)
