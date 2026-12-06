#!/usr/bin/env bash
# ==============================================================================
# TAHAP 1 / LANGKAH 1-2 (v3.0): Provisioning Steril & Seed Workspace Linux Agent
# Target VM : Ubuntu 22.04 / 24.04 Minimal (LIN-AZURE-01 1GB RAM + Swap 2GB / LIN-NEW-02)
# Sifat     : Idempoten (aman dijalankan ulang tanpa merusak wazuh-agent yang sudah aktif)
# ==============================================================================

set -euo pipefail

TARGET_TZ="${TARGET_TZ:-Asia/Makassar}"
SIM_DIR="/opt/ueba-agent-sim"
LOG_DIR="/var/log/ueba_sim"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ "${EUID}" -ne 0 ]]; then
  echo "[ERROR] Jalankan skrip ini memakai sudo/root." >&2
  exit 1
fi

echo "[1/8] Memeriksa Swap 2 GB & menyelaraskan zona waktu (${TARGET_TZ})..."
timedatectl set-timezone "${TARGET_TZ}"

# Buat /swapfile 2 GB hanya jika belum ada swap aktif
if ! swapon --show | grep -qE '/swapfile|swap'; then
  if [[ ! -f /swapfile ]]; then
    fallocate -l 2G /swapfile || dd if=/dev/zero of=/swapfile bs=1M count=2048 status=progress
  fi
  chmod 600 /swapfile
  mkswap /swapfile >/dev/null 2>&1 || true
  swapon /swapfile || true
fi
if [[ -f /swapfile ]] && ! grep -q "^/swapfile " /etc/fstab; then
  echo "/swapfile none swap sw 0 0" >> /etc/fstab
fi
cat <<'EOF' > /etc/sysctl.d/99-ueba-swap.conf
vm.swappiness=10
EOF
sysctl -p /etc/sysctl.d/99-ueba-swap.conf >/dev/null 2>&1 || true

echo "[2/8] Memastikan paket sensor & runtime terpasang (auditd, rsyslog, ssh, git, rsync, curl, python3)..."
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y \
  auditd rsyslog openssh-server git rsync curl python3 logrotate
DEBIAN_FRONTEND=noninteractive apt-get install -y audispd-plugins >/dev/null 2>&1 || true

echo "[3/8] Menerapkan aturan sensor bebas noise (/etc/audit/rules.d/ueba.rules) & retensi log..."
rm -f /etc/audit/rules.d/99-ueba-linux.rules
cat <<'EOF' > /etc/audit/rules.d/ueba.rules
-D
-b 8192
-f 1

# 1. Eksekusi perintah sesi user manusia nyata (auid>=1000, bebas noise daemon root)
-a always,exit -F arch=b64 -S execve,execveat -F auid>=1000 -F auid!=4294967295 -k ueba_exec
-a always,exit -F arch=b32 -S execve,execveat -F auid>=1000 -F auid!=4294967295 -k ueba_exec

# 2. Akses berkas kredensial sensitif oleh sesi user (bebas noise daemon OS)
-a always,exit -F path=/etc/shadow -F perm=rwa -F auid>=1000 -F auid!=4294967295 -k ueba_sensitive
-a always,exit -F path=/etc/gshadow -F perm=rwa -F auid>=1000 -F auid!=4294967295 -k ueba_sensitive
-a always,exit -F path=/etc/sudoers -F perm=rwa -F auid>=1000 -F auid!=4294967295 -k ueba_sensitive
-a always,exit -F dir=/etc/sudoers.d -F perm=rwa -F auid>=1000 -F auid!=4294967295 -k ueba_sensitive

# 3. Persistence & modifikasi akun/SSH (perm=wa saja agar login normal tidak memicu false alarm)
-a always,exit -F path=/etc/crontab -F perm=wa -F auid>=1000 -F auid!=4294967295 -k ueba_persist
-a always,exit -F dir=/etc/cron.d -F perm=wa -F auid>=1000 -F auid!=4294967295 -k ueba_persist
-a always,exit -F dir=/var/spool/cron -F perm=wa -F auid>=1000 -F auid!=4294967295 -k ueba_persist
-a always,exit -F dir=/etc/systemd/system -F perm=wa -F auid>=1000 -F auid!=4294967295 -k ueba_persist
-a always,exit -F path=/etc/passwd -F perm=wa -F auid>=1000 -F auid!=4294967295 -k ueba_persist
-a always,exit -F path=/etc/group -F perm=wa -F auid>=1000 -F auid!=4294967295 -k ueba_persist
-a always,exit -F path=/etc/ssh/sshd_config -F perm=wa -F auid>=1000 -F auid!=4294967295 -k ueba_persist
-a always,exit -F path=/home/lin_user01/.ssh/authorized_keys -F perm=wa -F auid>=1000 -F auid!=4294967295 -k ueba_persist
-a always,exit -F path=/home/lin_user02/.ssh/authorized_keys -F perm=wa -F auid>=1000 -F auid!=4294967295 -k ueba_persist
-a always,exit -F path=/home/lin_user03/.ssh/authorized_keys -F perm=wa -F auid>=1000 -F auid!=4294967295 -k ueba_persist

# 4. Eksekusi langsung dari direktori sementara (HANYA perm=x agar bebas noise write/read)
-a always,exit -F dir=/tmp -F perm=x -F auid>=1000 -F auid!=4294967295 -k ueba_temp_exec
-a always,exit -F dir=/var/tmp -F perm=x -F auid>=1000 -F auid!=4294967295 -k ueba_temp_exec
-a always,exit -F dir=/dev/shm -F perm=x -F auid>=1000 -F auid!=4294967295 -k ueba_temp_exec
EOF

if [[ -f /etc/audit/auditd.conf ]]; then
  sed -i 's/^max_log_file =.*/max_log_file = 50/' /etc/audit/auditd.conf || true
  sed -i 's/^num_logs =.*/num_logs = 20/' /etc/audit/auditd.conf || true
  sed -i 's/^max_log_file_action =.*/max_log_file_action = ROTATE/' /etc/audit/auditd.conf || true
fi

systemctl enable --now rsyslog ssh
systemctl enable auditd
augenrules --load || service auditd restart || true
systemctl restart auditd >/dev/null 2>&1 || service auditd restart || true

echo "[4/8] Membuat 3 akun simulasi (lin_user01, lin_user02, lin_user03) & sudo terbatas..."
for u in lin_user01 lin_user02 lin_user03; do
  if ! id -u "${u}" >/dev/null 2>&1; then
    useradd -m -s /bin/bash "${u}"
  fi
  # Set '*' agar tidak terkunci '!' oleh OpenSSH saat login publickey (tanpa membuka login password)
  SHADOW_HASH=$(awk -F: -v user="${u}" '$1==user {print $2}' /etc/shadow || true)
  if [[ -z "${SHADOW_HASH}" || "${SHADOW_HASH}" == "!" || "${SHADOW_HASH}" == "!!" ]]; then
    usermod -p '*' "${u}"
  fi
done

usermod -aG sudo lin_user02
gpasswd -d lin_user01 sudo >/dev/null 2>&1 || true
gpasswd -d lin_user03 sudo >/dev/null 2>&1 || true

# Izinkan NOPASSWD khusus perintah audit layanan harian WF-2 & WF-3 milik lin_user02 (tanpa wildcard berbahaya)
cat <<'EOF' > /etc/sudoers.d/ueba-ops-sim
lin_user02 ALL=(root) NOPASSWD: /usr/bin/systemctl status ssh --no-pager, /bin/systemctl status ssh --no-pager, /usr/bin/systemctl status wazuh-agent --no-pager, /bin/systemctl status wazuh-agent --no-pager, /usr/bin/journalctl -u wazuh-agent -n 15 --no-pager, /bin/journalctl -u wazuh-agent -n 15 --no-pager, /usr/bin/apt-get update -qq
EOF
chmod 0440 /etc/sudoers.d/ueba-ops-sim
visudo -cf /etc/sudoers.d/ueba-ops-sim

echo "[5/8] Menyiapkan kunci SSH Ed25519 loopback (127.0.0.1) untuk setiap akun..."
HOST_KEYS_127=$(ssh-keyscan -T 5 -H 127.0.0.1 2>/dev/null || true)

for u in lin_user01 lin_user02 lin_user03; do
  SSH_DIR="/home/${u}/.ssh"
  mkdir -p "${SSH_DIR}"
  chmod 700 "${SSH_DIR}"
  touch "${SSH_DIR}/authorized_keys" "${SSH_DIR}/known_hosts"
  chmod 600 "${SSH_DIR}/authorized_keys"
  chmod 644 "${SSH_DIR}/known_hosts"

  if [[ ! -f "${SSH_DIR}/sim_key" ]]; then
    ssh-keygen -q -t ed25519 -N "" -C "workstation-loopback-${u}" -f "${SSH_DIR}/sim_key"
  fi
  chmod 600 "${SSH_DIR}/sim_key"
  chmod 644 "${SSH_DIR}/sim_key.pub"

  PUB_KEY=$(cat "${SSH_DIR}/sim_key.pub")
  if ! grep -qxF "${PUB_KEY}" "${SSH_DIR}/authorized_keys"; then
    echo "${PUB_KEY}" >> "${SSH_DIR}/authorized_keys"
  fi

  if [[ -n "${HOST_KEYS_127}" ]]; then
    while IFS= read -r kline; do
      [[ -z "${kline}" ]] && continue
      grep -qxF "${kline}" "${SSH_DIR}/known_hosts" || echo "${kline}" >> "${SSH_DIR}/known_hosts"
    done <<< "${HOST_KEYS_127}"
  fi
  chown -R "${u}:${u}" "${SSH_DIR}"
done

# Pastikan root known_hosts juga mengenali 127.0.0.1 saat daemon menjalankan SSH loopback
mkdir -p /root/.ssh && chmod 700 /root/.ssh
touch /root/.ssh/known_hosts && chmod 644 /root/.ssh/known_hosts
if [[ -n "${HOST_KEYS_127}" ]]; then
  while IFS= read -r kline; do
    [[ -z "${kline}" ]] && continue
    grep -qxF "${kline}" /root/.ssh/known_hosts || echo "${kline}" >> /root/.ssh/known_hosts
  done <<< "${HOST_KEYS_127}"
fi

echo "[6/8] Menginisialisasi workspace operasional dummy realistis untuk 3 persona..."
# --- lin_user01: Developer Workspace (billing-api) ---
U1_WS="/home/lin_user01/workspace/billing-api"
mkdir -p "${U1_WS}/src" "${U1_WS}/tests" "${U1_WS}/docs"

if [[ ! -f "${U1_WS}/README.md" ]]; then
  cat <<'EOF' > "${U1_WS}/README.md"
# Billing API Service

Layanan internal validasi faktur dan perhitungan pajak transaksi.

## Struktur Modul
- `src/handler.py` : fungsi `validate_invoice` dan perhitungan total tagihan
- `tests/test_handler.py` : pengujian unit otomatis `unittest`
- `docs/changelog.md` : catatan pembaruan pemeliharaan rutin
EOF
fi

if [[ ! -f "${U1_WS}/src/__init__.py" ]]; then
  touch "${U1_WS}/src/__init__.py" "${U1_WS}/tests/__init__.py"
fi

if [[ ! -f "${U1_WS}/src/handler.py" ]]; then
  cat <<'EOF' > "${U1_WS}/src/handler.py"
"""Modul validasi payload tagihan pelanggan."""

SCHEMA_REVISION = 1


def validate_invoice(payload: dict) -> bool:
    """Memeriksa kelengkapan atribut dasar transaksi."""
    if not isinstance(payload, dict):
        return False
    amount = payload.get("amount", 0)
    currency = str(payload.get("currency", "")).upper()
    if not isinstance(amount, (int, float)) or amount <= 0:
        return False
    return currency in {"IDR", "USD", "SGD"}
EOF
fi

if [[ ! -f "${U1_WS}/tests/test_handler.py" ]]; then
  cat <<'EOF' > "${U1_WS}/tests/test_handler.py"
import unittest
from src.handler import validate_invoice


class TestInvoiceHandler(unittest.TestCase):
    def test_valid_idr_invoice(self):
        self.assertTrue(validate_invoice({"amount": 150000, "currency": "IDR"}))

    def test_invalid_amount(self):
        self.assertFalse(validate_invoice({"amount": -10, "currency": "IDR"}))

    def test_unsupported_currency(self):
        self.assertFalse(validate_invoice({"amount": 50, "currency": "EUR"}))


if __name__ == "__main__":
    unittest.main()
EOF
fi

if [[ ! -f "${U1_WS}/docs/changelog.md" ]]; then
  cat <<'EOF' > "${U1_WS}/docs/changelog.md"
# Changelog Pemeliharaan

- Inisialisasi modul validasi billing-api dan unit test dasar.
EOF
fi

chown -R lin_user01:lin_user01 /home/lin_user01/workspace
if [[ ! -d "${U1_WS}/.git" ]]; then
  su -s /bin/bash lin_user01 -c "
    cd '${U1_WS}' &&
    git init -q &&
    git config user.name 'Arif Developer' &&
    git config user.email 'lin_user01@internal.corp' &&
    git add -A &&
    git commit -q -m 'chore: initial billing-api service structure'
  "
fi

# --- lin_user02: SysAdmin Ops & Backups ---
mkdir -p /home/lin_user02/ops/notes /home/lin_user02/backups
if [[ ! -f /home/lin_user02/ops/notes/daily_check.log ]]; then
  echo "$(date '+%F %T') [OK] Host service baseline initialized" > /home/lin_user02/ops/notes/daily_check.log
fi
chown -R lin_user02:lin_user02 /home/lin_user02/ops /home/lin_user02/backups

# --- lin_user03: QA Releases & Health Logs ---
mkdir -p /home/lin_user03/releases/staging /home/lin_user03/releases/current /home/lin_user03/qa_logs
if [[ ! -f /home/lin_user03/releases/app_build.tar.gz ]]; then
  TMP_REL_BUILD=$(mktemp -d)
  echo "build=1.4.0" > "${TMP_REL_BUILD}/VERSION.txt"
  echo "service=billing-api" >> "${TMP_REL_BUILD}/VERSION.txt"
  tar -czf /home/lin_user03/releases/app_build.tar.gz -C "${TMP_REL_BUILD}" VERSION.txt
  rm -rf "${TMP_REL_BUILD}"
fi
if [[ ! -f /home/lin_user03/qa_logs/service.log ]]; then
  for i in 1 2 3 4 5; do
    echo "$(date '+%F %T') [INFO] GET /health HTTP/1.1 200 OK latency=2ms seq=${i}" >> /home/lin_user03/qa_logs/service.log
  done
fi
if [[ ! -f /home/lin_user03/qa_logs/qa_summary.txt ]]; then
  echo "$(date '+%F %T') Release staging baseline verified" > /home/lin_user03/qa_logs/qa_summary.txt
fi
chown -R lin_user03:lin_user03 /home/lin_user03/releases /home/lin_user03/qa_logs

echo "[7/8] Memasang layanan dummy health (127.0.0.1:8080/health), daemon simulasi & pengaman Wazuh non-RCE..."
mkdir -p "${SIM_DIR}"

if [[ -f "${SCRIPT_DIR}/health_server.py" ]]; then
  if [[ "${SCRIPT_DIR}" != "${SIM_DIR}" ]]; then
    install -m 0755 "${SCRIPT_DIR}/health_server.py" "${SIM_DIR}/health_server.py"
  else
    chmod 0755 "${SIM_DIR}/health_server.py"
  fi
else
  cat <<'EOF' > "${SIM_DIR}/health_server.py"
#!/usr/bin/env python3
"""Server health HTTP lokal ultra-ringan pada 127.0.0.1:8080/health."""
from http.server import BaseHTTPRequestHandler, HTTPServer
import json


class HealthHandler(BaseHTTPRequestHandler):
    def do_HEAD(self):
        if self.path in ("/health", "/"):
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    def do_GET(self):
        if self.path in ("/health", "/"):
            body = json.dumps({"status": "ok", "service": "billing-api"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()

    def log_message(self, format, *args):
        return


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8080), HealthHandler).serve_forever()
EOF
  chmod 0755 "${SIM_DIR}/health_server.py"
fi

if [[ -f "${SCRIPT_DIR}/ueba_normal_daemon.py" ]]; then
  if [[ "${SCRIPT_DIR}" != "${SIM_DIR}" ]]; then
    install -m 0755 "${SCRIPT_DIR}/ueba_normal_daemon.py" "${SIM_DIR}/ueba_normal_daemon.py"
  else
    chmod 0755 "${SIM_DIR}/ueba_normal_daemon.py"
  fi
fi

if [[ -f "${SCRIPT_DIR}/ueba-health-dummy.service" ]]; then
  install -m 0644 "${SCRIPT_DIR}/ueba-health-dummy.service" /etc/systemd/system/ueba-health-dummy.service
else
  cat <<'EOF' > /etc/systemd/system/ueba-health-dummy.service
[Unit]
Description=Local Billing Service Health Endpoint (127.0.0.1:8080)
After=network.target

[Service]
Type=simple
User=lin_user03
ExecStart=/usr/bin/python3 /opt/ueba-agent-sim/health_server.py
Restart=always
RestartSec=3
MemoryMax=32M

[Install]
WantedBy=multi-user.target
EOF
fi

if [[ -f "${SCRIPT_DIR}/ueba-normal-sim.service" ]]; then
  install -m 0644 "${SCRIPT_DIR}/ueba-normal-sim.service" /etc/systemd/system/ueba-normal-sim.service
fi

# Nonaktifkan RCE pada wazuh-agent (Scope Lock v3.0) tanpa menimpa pengaturan kunci yang ada
if [[ -d /var/ossec/etc ]]; then
  touch /var/ossec/etc/local_internal_options.conf
  grep -qxF "logcollector.remote_commands=0" /var/ossec/etc/local_internal_options.conf \
    || echo "logcollector.remote_commands=0" >> /var/ossec/etc/local_internal_options.conf
  grep -qxF "wazuh_command.remote_commands=0" /var/ossec/etc/local_internal_options.conf \
    || echo "wazuh_command.remote_commands=0" >> /var/ossec/etc/local_internal_options.conf
fi

echo "[8/8] Menyiapkan direktori log ground truth /var/log/ueba_sim & logrotate..."
mkdir -p "${LOG_DIR}"
chmod 750 "${LOG_DIR}"
touch "${LOG_DIR}/normal_sessions.jsonl"
chmod 640 "${LOG_DIR}/normal_sessions.jsonl"

cat <<'EOF' > /etc/logrotate.d/ueba-sim-groundtruth
/var/log/ueba_sim/*.jsonl {
    weekly
    rotate 8
    compress
    delaycompress
    missingok
    notifempty
    copytruncate
}
EOF

systemctl daemon-reload
systemctl enable --now ueba-health-dummy.service

echo "=========================================================================="
echo "[SELESAI] Provisioning steril & workspace simulasi Linux berhasil."
echo "Checklist berikutnya:"
echo "  1. Pastikan ueba_normal_daemon.py berada di ${SIM_DIR}/ueba_normal_daemon.py"
echo "  2. Uji jadwal 14 hari: python3 ${SIM_DIR}/ueba_normal_daemon.py --dry-run-plan --days 14"
echo "  3. Uji 1 sesi cepat  : sudo python3 ${SIM_DIR}/ueba_normal_daemon.py --run-session-now --user lin_user01 --fast"
echo "  4. Verifikasi /var/log/audit/audit.log, /var/log/auth.log, & archives.json di VPS"
echo "  5. Aktifkan daemon 24/7: sudo systemctl enable --now ueba-normal-sim.service"
echo "=========================================================================="
