"""Application configuration for SentinelUPI Cyber-Financial Intelligence Platform."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

from pydantic import BaseModel

BASE_DIR = Path(__file__).resolve().parents[2]
ARTIFACTS_DIR = BASE_DIR / "artifacts"
DATA_DIR = BASE_DIR / "data"


class Settings(BaseModel):
    app_name: str = "SentinelUPI National & International Cyber-Financial Threat Intelligence Platform"
    api_prefix: str = "/api/v1"
    environment: str = os.getenv("SENTINEL_ENV", "development")

    # Database: SQLite for local standalone run, PostgreSQL URI supported in production
    database_url: str = os.getenv(
        "DATABASE_URL", f"sqlite:///{(DATA_DIR / 'sentinel_upi.db').as_posix()}"
    )

    # Security & Encryption
    jwt_secret_key: str = os.getenv(
        "JWT_SECRET_KEY", "dev-sentinel-upi-change-in-production-32bytes-min-key"
    )
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "480"))

    # Fernet key (base64 urlsafe 32 bytes). In dev, derived deterministically if not provided.
    encryption_key: str = os.getenv("DATA_ENCRYPTION_KEY", "")

    # Authorized Financial Infrastructure Integration
    # Never claim unrestricted access to NPCI/UPI rails; operate in simulated_psp_sandbox during dev.
    psp_integration_mode: str = os.getenv("PSP_INTEGRATION_MODE", "simulated_psp_sandbox")
    enable_live_url_tls_probe: bool = os.getenv("ENABLE_LIVE_URL_TLS_PROBE", "false").lower() == "true"

    # Rate Limiting & Data Governance (DPDP Act / RBI / US FinCEN alignment)
    rate_limit_requests_per_minute: int = int(os.getenv("RATE_LIMIT_RPM", "120"))
    data_retention_days: int = int(os.getenv("DATA_RETENTION_DAYS", "365"))

    # CORS Origins
    cors_origins: list[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://127.0.0.1:3000",
    ]


@lru_cache
def get_settings() -> Settings:
    ARTIFACTS_DIR.mkdir(parents=True, exist_ok=True)
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    return Settings()
