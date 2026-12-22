@echo off
title UEBA Sentinel v3.0 - Multi-Agent SOC & Deploy Portal Launcher
cd /d "%~dp0"

echo ============================================================================
echo    UEBA SENTINEL v3.0 (Multi-Agent Dual-Pipeline) - SYSTEM LAUNCHER
echo ============================================================================
echo [1/4] Menyalakan Backend REST API (FastAPI) di http://127.0.0.1:8000 ...
start "UEBA Backend API (:8000)" cmd /k "cd /d "%~dp0" && python -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload"

timeout /t 4 /nobreak >nul

echo [2/4] Menyalakan Web Dashboard SOC (frontend/) di http://127.0.0.1:3000 ...
start "UEBA SOC Dashboard (:3000)" cmd /k "cd /d "%~dp0" && python -m http.server 3000 --bind 127.0.0.1 --directory frontend"

echo [3/4] Menyalakan Portal Deployment Terpisah (deploy-portal/) di http://127.0.0.1:3001 ...
start "UEBA Deploy Portal (:3001)" cmd /k "cd /d "%~dp0" && python -m http.server 3001 --bind 127.0.0.1 --directory deploy-portal"

timeout /t 2 /nobreak >nul

echo [4/4] Membuka Web Dashboard SOC di peramban...
start http://127.0.0.1:3000

echo.
echo [+] Sistem UEBA Sentinel v3.0 berjalan (Mode Luring / Decoupled Client-Server)!
echo     - Web Dashboard SOC       : http://127.0.0.1:3000  (Login JWT: super_admin / soc_analyst)
echo     - Deploy Portal Terpisah  : http://127.0.0.1:3001  (Login JWT: deploy_operator / SOC)
echo     - Backend API Luring      : http://127.0.0.1:8000/api/v1
echo     - Swagger API Docs        : http://127.0.0.1:8000/docs
echo.
pause
