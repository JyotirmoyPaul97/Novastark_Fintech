# Unified Launcher for SentinelUPI (serves Website + API + WebSockets on http://127.0.0.1:8000)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path

Write-Host "==================================================" -ForegroundColor Cyan
Write-Host "  SENTINEL-UPI Unified Website & AI Engine" -ForegroundColor Cyan
Write-Host "==================================================" -ForegroundColor Cyan

if (-not (Test-Path "$Root\frontend\dist\index.html")) {
    Write-Host "Building frontend production bundle..." -ForegroundColor Yellow
    Push-Location "$Root\frontend"
    npm run build
    Pop-Location
}

if (-not (Test-Path "$Root\backend\artifacts\transaction_ensemble.joblib")) {
    Write-Host "Training ML/NLP fraud detection models..." -ForegroundColor Yellow
    Push-Location "$Root\backend"
    .\.venv\Scripts\python.exe -m app.ai.train_models
    Pop-Location
}

Write-Host ""
Write-Host "Website Ready: http://127.0.0.1:8000" -ForegroundColor Green
Write-Host "API Docs:      http://127.0.0.1:8000/docs" -ForegroundColor Green
Write-Host "Press Ctrl+C to stop." -ForegroundColor DarkGray

Push-Location "$Root\backend"
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 0.0.0.0 --port 8000
Pop-Location
