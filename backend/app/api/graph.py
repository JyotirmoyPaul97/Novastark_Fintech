"""Module 9: Fraud Network Graph Intelligence API."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.ai.graph_intel import FraudGraphIntelligence
from app.core.security import GOV_ROLES, anonymize_identifier, append_audit_log, require_roles
from app.db.database import get_db
from app.db.models import FraudEntity, GraphEdge

router = APIRouter(prefix="/graph", tags=["Module 9: Fraud Network Intelligence"])
graph_engine = FraudGraphIntelligence()


class GraphLinkCreate(BaseModel):
    source_label: str = Field(..., min_length=2, max_length=128)
    source_type: str = Field(..., pattern="^(upi_id|phone|bank_account|url|qr|campaign)$")
    target_label: str = Field(..., min_length=2, max_length=128)
    target_type: str = Field(..., pattern="^(upi_id|phone|bank_account|url|qr|campaign)$")
    relation_type: str = Field(..., min_length=2, max_length=64)
    evidence_status: str = Field(..., pattern="^(verified_evidence|suspected_correlation)$")
    confidence: float = Field(default=0.75, ge=0.1, le=1.0)


@router.get("/network")
def get_fraud_network(
    user: dict[str, Any] = Depends(require_roles(GOV_ROLES, require_mfa=True)),
    db: Session = Depends(get_db),
):
    return graph_engine.get_network_overview(db)


@router.post("/link")
def add_graph_relationship(
    payload: GraphLinkCreate,
    user: dict[str, Any] = Depends(require_roles(GOV_ROLES, require_mfa=True)),
    db: Session = Depends(get_db),
):
    def _get_or_create_entity(label: str, etype: str) -> FraudEntity:
        h = anonymize_identifier(label)
        ent = db.query(FraudEntity).filter(FraudEntity.entity_hash == h).first()
        if ent:
            return ent
        ent = FraudEntity(
            entity_id=f"ENT-{uuid.uuid4().hex[:8].upper()}",
            entity_type=etype,
            display_label=label,
            entity_hash=h,
            base_risk_score=70.0,
            propagated_risk_score=70.0,
            report_count=1,
            verified_malicious=(payload.evidence_status == "verified_evidence"),
        )
        db.add(ent)
        db.flush()
        return ent

    src = _get_or_create_entity(payload.source_label, payload.source_type)
    dst = _get_or_create_entity(payload.target_label, payload.target_type)
    if src.entity_id == dst.entity_id:
        raise HTTPException(status_code=400, detail="Source and target entities must be distinct")

    edge = GraphEdge(
        source_entity_id=src.entity_id,
        target_entity_id=dst.entity_id,
        relation_type=payload.relation_type,
        evidence_status=payload.evidence_status,
        confidence=payload.confidence,
    )
    db.add(edge)
    db.commit()

    append_audit_log(
        db,
        actor_id=user["sub"],
        actor_role=user["role"],
        action="GRAPH_EDGE_CREATED",
        target=f"{src.entity_id}->{dst.entity_id}",
        details={"evidence_status": payload.evidence_status, "relation_type": payload.relation_type},
    )
    return graph_engine.get_network_overview(db)
