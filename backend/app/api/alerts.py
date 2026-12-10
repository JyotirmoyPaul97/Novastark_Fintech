"""Module 5: Real-Time Fraud Alert WebSocket Manager & REST Endpoints."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, WebSocket, WebSocketDisconnect
from sqlalchemy.orm import Session

from app.core.security import GOV_ROLES, get_current_user_optional, require_roles
from app.db.database import get_db
from app.db.models import AlertEvent

router = APIRouter(prefix="/alerts", tags=["Module 5: Real-Time Alerts"])


class AlertBroadcaster:
    def __init__(self) -> None:
        self._connections: list[WebSocket] = []

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self._connections.append(websocket)

    def disconnect(self, websocket: WebSocket) -> None:
        if websocket in self._connections:
            self._connections.remove(websocket)

    async def broadcast(self, payload: dict[str, Any]) -> None:
        stale: list[WebSocket] = []
        for conn in self._connections:
            try:
                await conn.send_json(payload)
            except Exception:
                stale.append(conn)
        for conn in stale:
            self.disconnect(conn)


alert_broadcaster = AlertBroadcaster()


async def create_and_broadcast_alert(
    db: Session,
    *,
    severity: str,
    title: str,
    message: str,
    source_module: str,
    reference_id: str | None = None,
    target_user_uid: str | None = None,
) -> dict[str, Any]:
    alert = AlertEvent(
        alert_id=f"ALT-{uuid.uuid4().hex[:10].upper()}",
        target_user_uid=target_user_uid,
        severity=severity,
        title=title,
        message=message,
        source_module=source_module,
        reference_id=reference_id,
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)

    payload = {
        "alert_id": alert.alert_id,
        "severity": alert.severity,
        "title": alert.title,
        "message": alert.message,
        "source_module": alert.source_module,
        "reference_id": alert.reference_id,
        "created_at": alert.created_at.isoformat() if alert.created_at else None,
    }
    await alert_broadcaster.broadcast(payload)
    return payload


@router.get("")
def list_alerts(
    limit: int = 30,
    user: dict[str, Any] | None = Depends(get_current_user_optional),
    db: Session = Depends(get_db),
):
    q = db.query(AlertEvent)
    if not user or user.get("role") == "citizen":
        uid = user.get("sub") if user else None
        q = q.filter((AlertEvent.target_user_uid == None) | (AlertEvent.target_user_uid == uid))  # noqa: E711
    rows = q.order_by(AlertEvent.id.desc()).limit(min(limit, 100)).all()
    return {
        "alerts": [
            {
                "alert_id": r.alert_id,
                "severity": r.severity,
                "title": r.title,
                "message": r.message,
                "source_module": r.source_module,
                "reference_id": r.reference_id,
                "acknowledged": r.acknowledged,
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in rows
        ]
    }


@router.post("/{alert_id}/acknowledge")
def acknowledge_alert(
    alert_id: str,
    user: dict[str, Any] = Depends(require_roles(GOV_ROLES)),
    db: Session = Depends(get_db),
):
    row = db.query(AlertEvent).filter(AlertEvent.alert_id == alert_id).first()
    if not row:
        return {"updated": False, "detail": "Alert not found"}
    row.acknowledged = True
    db.commit()
    return {"updated": True, "alert_id": alert_id, "acknowledged_by": user["sub"]}
