"""SentinelUPI FastAPI Entrypoint (Unified API + Production Web Frontend Server)."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.api import admin, alerts, analysis, assistant, auth, graph, reports
from app.core.config import BASE_DIR, get_settings
from app.core.rate_limit import RateLimitMiddleware
from app.db.database import Base, SessionLocal, engine
from app.db.models import AlertEvent, FraudReport, MessageAnalysis, TransactionAnalysis, UrlAnalysis
from app.db.seed import seed_database

FRONTEND_DIST_DIR = BASE_DIR.parent / "frontend" / "dist"
if not FRONTEND_DIST_DIR.exists():
    # Also support containerized path (/app/frontend_dist)
    alt_dist = BASE_DIR / "frontend_dist"
    if alt_dist.exists():
        FRONTEND_DIST_DIR = alt_dist


@asynccontextmanager
async def lifespan(_app: FastAPI):
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        seed_database(db)
    finally:
        db.close()
    yield


settings = get_settings()

app = FastAPI(
    title=settings.app_name,
    version="1.0.0",
    description=(
        "Government-grade AI-powered Real-Time UPI Fraud, Multilingual Scam Message, Phishing URL, "
        "and Graph Fraud Network Intelligence Platform."
    ),
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(RateLimitMiddleware, max_requests_per_minute=settings.rate_limit_requests_per_minute)


@app.exception_handler(Exception)
async def global_exception_handler(_request: Request, exc: Exception):
    return JSONResponse(
        status_code=500,
        content={"detail": f"Internal security service error: {type(exc).__name__}"},
    )


app.include_router(auth.router, prefix=settings.api_prefix)
app.include_router(analysis.router, prefix=settings.api_prefix)
app.include_router(reports.router, prefix=settings.api_prefix)
app.include_router(admin.router, prefix=settings.api_prefix)
app.include_router(graph.router, prefix=settings.api_prefix)
app.include_router(alerts.router, prefix=settings.api_prefix)
app.include_router(assistant.router, prefix=settings.api_prefix)


@app.get("/health")
def health_check():
    return {
        "status": "operational",
        "environment": settings.environment,
        "psp_integration_mode": settings.psp_integration_mode,
        "frontend_bundled": FRONTEND_DIST_DIR.exists(),
    }


@app.get(f"{settings.api_prefix}/public/threat-pulse")
def get_public_threat_pulse():
    """Aggregate public platform metrics (zero PII, zero unverified allegations)."""
    db = SessionLocal()
    try:
        return {
            "psp_integration_mode": settings.psp_integration_mode,
            "transactions_screened": db.query(TransactionAnalysis).count(),
            "messages_screened": db.query(MessageAnalysis).count(),
            "urls_screened": db.query(UrlAnalysis).count(),
            "verified_scam_advisories": db.query(FraudReport).filter(FraudReport.verification_status == "Verified Fraud").count(),
            "active_alerts": db.query(AlertEvent).count(),
        }
    finally:
        db.close()


@app.websocket("/ws/alerts")
async def websocket_alerts(websocket: WebSocket):
    await alerts.alert_broadcaster.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        alerts.alert_broadcaster.disconnect(websocket)


# Serve compiled React SPA directly so the entire website runs on a single unified origin
if FRONTEND_DIST_DIR.exists() and (FRONTEND_DIST_DIR / "index.html").exists():
    assets_dir = FRONTEND_DIST_DIR / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=assets_dir), name="frontend-assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    def serve_spa(full_path: str):
        if full_path.startswith("api/") or full_path.startswith("ws/") or full_path in ("docs", "redoc", "openapi.json"):
            return JSONResponse(status_code=404, content={"detail": "Not found"})
        candidate = (FRONTEND_DIST_DIR / full_path).resolve()
        if full_path and candidate.is_file() and str(candidate).startswith(str(FRONTEND_DIST_DIR.resolve())):
            return FileResponse(candidate)
        return FileResponse(FRONTEND_DIST_DIR / "index.html")

