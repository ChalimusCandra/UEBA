@echo off
title UEBA Sentinel v3.0 - Cross-OS Collector Daemon (Laptop Fallback)
cd /d "%~dp0"

echo ============================================================================
echo    UEBA SENTINEL v3.0 - CROSS-OS WAZUH COLLECTOR (LAPTOP -> VPS FUNNEL)
echo ============================================================================
echo Catatan: Jika ueba-collector.service sudah aktif 24/7 di VPS, skrip ini tidak wajib dijalankan.
echo.
set /p VPS_USER="Username SSH VPS (default: ubuntu): "
if "%VPS_USER%"=="" set VPS_USER=ubuntu

set /p API_URL="URL Backend UEBA (default: https://manager.tailcbb0f7.ts.net): "
if "%API_URL%"=="" set API_URL=https://manager.tailcbb0f7.ts.net

echo.
echo [+] Menjalankan collector daemon (interval 120s, --include-current-hour)...
echo     Jika UEBA_API_KEY VPS berbeda dari .env laptop, jalankan manual dengan --api-key ^<KUNCI_VPS^>.
python collector\collector_wazuh.py --daemon --interval 120 --include-current-hour --vps-user %VPS_USER% --vps-host 100.124.135.118 --api-url %API_URL%
pause
