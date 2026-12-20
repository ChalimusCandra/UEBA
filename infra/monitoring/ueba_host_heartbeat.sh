#!/usr/bin/env bash
# ==============================================================================
# UEBA Sentinel Day-2 Observability — Lightweight 60s Host Heartbeat Collector
# Overhead target: < 0.2% CPU, 0 KB persistent agent footprint (curl + /proc only)
# Endpoint target: POST /api/v1/system/host-metrics (scope: host_metrics_only)
# ==============================================================================
set -euo pipefail
export LC_ALL=C

VERBOSE_TEST=0
if [[ "${1:-}" == "--test" || "${1:-}" == "-t" ]]; then
    VERBOSE_TEST=1
fi

# Konfigurasi dapat dimuat dari /etc/ueba-heartbeat.env bila ada
if [[ -f /etc/ueba-heartbeat.env ]]; then
    # shellcheck disable=SC1091
    source /etc/ueba-heartbeat.env
fi

UEBA_API_BASE="${UEBA_API_BASE:-http://127.0.0.1:8000}"
UEBA_METRICS_API_KEY="${UEBA_METRICS_API_KEY:-}"
# Penting: setel UEBA_HOST_NAME agar cocok dengan nama agent Wazuh (mis. LIN-AZURE-01)
UEBA_HOST_NAME="${UEBA_HOST_NAME:-$(hostname -s 2>/dev/null || hostname)}"
UEBA_AGENT_ID="${UEBA_AGENT_ID:-}"
WAZUH_ARCHIVES_FILE="${WAZUH_ARCHIVES_FILE:-/var/ossec/logs/archives/archives.json}"
WAZUH_ALERTS_FILE="${WAZUH_ALERTS_FILE:-/var/ossec/logs/alerts/alerts.json}"
UEBA_CURL_INSECURE="${UEBA_CURL_INSECURE:-false}"

json_escape() {
    local s="$1"
    s="${s//\\/\\\\}"
    s="${s//\"/\\\"}"
    s="${s//$'\n'/ }"
    s="${s//$'\r'/ }"
    printf '%s' "$s"
}

if [[ -z "${UEBA_METRICS_API_KEY}" ]]; then
    echo "[ERROR] UEBA_METRICS_API_KEY belum diatur (gunakan Service Key scope 'host_metrics_only')." >&2
    exit 1
fi

if [[ -z "${UEBA_HOST_ROLE:-}" ]]; then
    if [[ -d /var/ossec/logs/archives ]]; then
        UEBA_HOST_ROLE="wazuh_manager"
    else
        UEBA_HOST_ROLE="monitored_vm"
    fi
fi

# 1. Hitung CPU % lewat delta 0.5 detik pada /proc/stat
read -r _ u1 n1 s1 i1 w1 q1 sq1 st1 _ < /proc/stat
t1=$((u1 + n1 + s1 + i1 + w1 + q1 + sq1 + st1))
idle1=$((i1 + w1))
sleep 0.5
read -r _ u2 n2 s2 i2 w2 q2 sq2 st2 _ < /proc/stat
t2=$((u2 + n2 + s2 + i2 + w2 + q2 + sq2 + st2))
idle2=$((i2 + w2))
dt=$((t2 - t1))
didle=$((idle2 - idle1))
if (( dt > 0 )); then
    CPU_PERCENT=$(awk -v dt="$dt" -v didle="$didle" 'BEGIN { p=(1.0 - (didle / dt)) * 100.0; if (p < 0) p = 0; if (p > 100) p = 100; printf "%.2f", p }')
else
    CPU_PERCENT="0.00"
fi
CPU_CORES=$(nproc 2>/dev/null || grep -c '^processor' /proc/cpuinfo || echo 1)

# 2. RAM & Swap MB dari /proc/meminfo (konsisten lintas distro Linux)
read -r RAM_TOTAL_MB RAM_USED_MB RAM_PERCENT SWAP_TOTAL_MB SWAP_USED_MB SWAP_PERCENT < <(
    awk '
        /^MemTotal:/     { mt=$2 }
        /^MemAvailable:/ { ma=$2 }
        /^SwapTotal:/    { st=$2 }
        /^SwapFree:/     { sf=$2 }
        END {
            rt = mt / 1024.0;
            ru = (mt >= ma) ? (mt - ma) / 1024.0 : 0.0;
            rp = (mt > 0) ? (ru / rt) * 100.0 : 0.0;
            if (rp < 0) rp = 0; if (rp > 100) rp = 100;
            sw_t = st / 1024.0;
            sw_u = (st >= sf) ? (st - sf) / 1024.0 : 0.0;
            sw_p = (st > 0) ? (sw_u / sw_t) * 100.0 : 0.0;
            if (sw_p < 0) sw_p = 0; if (sw_p > 100) sw_p = 100;
            printf "%.1f %.1f %.1f %.1f %.1f %.1f\n", rt, ru, rp, sw_t, sw_u, sw_p;
        }
    ' /proc/meminfo
)

# 3. Pemakaian Disk Root (/) dalam GB
read -r DISK_TOTAL_GB DISK_USED_GB DISK_PERCENT < <(
    df -kP / | awk 'END {
        tot = $2 / (1024.0 * 1024.0);
        used = $3 / (1024.0 * 1024.0);
        pct = ($2 > 0) ? ($3 / $2) * 100.0 : 0.0;
        if (pct < 0) pct = 0; if (pct > 100) pct = 100;
        printf "%.2f %.2f %.1f\n", tot, used, pct;
    }'
)

# 4. Uptime & Load Average 1m
UPTIME_SEC=$(awk '{ printf "%d", $1 }' /proc/uptime)
LOAD_1M=$(awk '{ printf "%.2f", $1 }' /proc/loadavg)

# 5. Ukuran File Log Wazuh Manager (jika tersedia pada node Wazuh Manager)
file_size_mb_or_null() {
    local path="$1"
    if [[ -r "$path" ]]; then
        local bytes
        bytes=$(stat -c%s "$path" 2>/dev/null || echo "")
        if [[ -n "$bytes" ]]; then
            awk -v b="$bytes" 'BEGIN { printf "%.2f", b / (1024.0 * 1024.0) }'
            return 0
        fi
    fi
    echo "null"
}

ARCHIVES_MB=$(file_size_mb_or_null "$WAZUH_ARCHIVES_FILE")
ALERTS_MB=$(file_size_mb_or_null "$WAZUH_ALERTS_FILE")

HOST_NAME_ESC=$(json_escape "${UEBA_HOST_NAME}")
HOST_ROLE_ESC=$(json_escape "${UEBA_HOST_ROLE}")
AGENT_ID_JSON="null"
if [[ -n "${UEBA_AGENT_ID}" ]]; then
    AGENT_ID_JSON="\"$(json_escape "${UEBA_AGENT_ID}")\""
fi

PAYLOAD=$(cat <<EOF
{
  "host_name": "${HOST_NAME_ESC}",
  "host_role": "${HOST_ROLE_ESC}",
  "agent_id": ${AGENT_ID_JSON},
  "os_family": "linux",
  "cpu_percent": ${CPU_PERCENT},
  "cpu_cores": ${CPU_CORES},
  "ram_used_mb": ${RAM_USED_MB},
  "ram_total_mb": ${RAM_TOTAL_MB},
  "ram_percent": ${RAM_PERCENT},
  "swap_used_mb": ${SWAP_USED_MB},
  "swap_total_mb": ${SWAP_TOTAL_MB},
  "swap_percent": ${SWAP_PERCENT},
  "disk_used_gb": ${DISK_USED_GB},
  "disk_total_gb": ${DISK_TOTAL_GB},
  "disk_percent": ${DISK_PERCENT},
  "archives_size_mb": ${ARCHIVES_MB},
  "alerts_size_mb": ${ALERTS_MB},
  "uptime_sec": ${UPTIME_SEC},
  "load_avg_1m": ${LOAD_1M}
}
EOF
)

CURL_FLAGS=(-sS --fail --connect-timeout 5 --max-time 10)
if [[ "${UEBA_CURL_INSECURE}" == "true" ]]; then
    CURL_FLAGS+=(-k)
fi

curl "${CURL_FLAGS[@]}" \
    -X POST "${UEBA_API_BASE%/}/api/v1/system/host-metrics" \
    -H "Content-Type: application/json" \
    -H "X-API-Key: ${UEBA_METRICS_API_KEY}" \
    -d "${PAYLOAD}" >/dev/null

if (( VERBOSE_TEST == 1 )); then
    echo "[OK] Heartbeat terkirim: host=${UEBA_HOST_NAME} cpu=${CPU_PERCENT}% ram=${RAM_PERCENT}% swap=${SWAP_PERCENT}% disk=${DISK_PERCENT}%"
fi
