#!/usr/bin/env bash
# ==============================================================================
# TAHAP 1 (v3.0): Skrip Setup & Hardening VM Agent Linux Azure (LIN-AZURE-01)
# Target: Ubuntu 22.04/24.04 Server Minimal (Azure Free Tier 1 vCPU / 1 GB RAM)
# Fitur:
#   1. Alokasi Swapfile 2 GB (mencegah OOM saat sudo apt)
#   2. Sinkronisasi Zona Waktu (default: Asia/Makassar)
#   3. Konfigurasi auditd terfilter auid>=1000 + file watch sensitif
#   4. Pembuatan 3 akun simulasi (lin_user01, lin_user02, lin_user03)
#   5. Instalasi Tailscale & Wazuh Agent (tanpa RCE: remote_commands=0)
# ==============================================================================

set -euo pipefail

TARGET_TZ="${TARGET_TZ:-Asia/Makassar}"
WAZUH_MANAGER_IP="${WAZUH_MANAGER_IP:-100.x.y.z}"
WAZUH_AGENT_NAME="${WAZUH_AGENT_NAME:-LIN-AZURE-01}"
WAZUH_AGENT_GROUP="${WAZUH_AGENT_GROUP:-linux-group}"

if [[ "${EUID}" -ne 0 ]]; then
  echo "[ERROR] Jalankan skrip ini dengan sudo/root."
  exit 1
fi

echo "[1/6] Memeriksa dan menyiapkan Swapfile 2 GB untuk stabilitas RAM 1 GB..."
if ! swapon --show | grep -q "/swapfile"; then
  fallocate -l 2G /swapfile
  chmod 600 /swapfile
  mkswap /swapfile
  swapon /swapfile
  if ! grep -q "^/swapfile " /etc/fstab; then
    echo "/swapfile none swap sw 0 0" >> /etc/fstab
  fi
  sysctl -w vm.swappiness=20
  echo "vm.swappiness=20" > /etc/sysctl.d/99-ueba-swap.conf
fi

echo "[2/6] Menyelaraskan zona waktu sistem ke ${TARGET_TZ}..."
timedatectl set-timezone "${TARGET_TZ}"

echo "[3/6] Memasang auditd, openssh-server, curl, dan utilitas dasar..."
apt-get update -y
DEBIAN_FRONTEND=noninteractive apt-get install -y auditd audispd-plugins openssh-server curl gnupg apt-transport-https git python3

echo "[4/6] Menerapkan aturan auditd terfilter UID manusia (auid>=1000) & file watch sensitif..."
cat <<'EOF' > /etc/audit/rules.d/99-ueba-linux.rules
# Bersihkan aturan lama
-D
-b 8192

# 1. Monitor eksekusi perintah (execve) khusus akun manusia (auid>=1000, bukan daemon sistem)
-a always,exit -F arch=b64 -S execve -F auid>=1000 -F auid!=4294967295 -k ueba_exec
-a always,exit -F arch=b32 -S execve -F auid>=1000 -F auid!=4294967295 -k ueba_exec

# 2. Monitor akses berkas kredensial & konfigurasi sensitif
-w /etc/shadow -p rwxa -k ueba_sensitive_file
-w /etc/gshadow -p rwxa -k ueba_sensitive_file
-w /etc/sudoers -p rwxa -k ueba_sensitive_file
-w /etc/sudoers.d/ -p rwxa -k ueba_sensitive_file
-w /etc/crontab -p wa -k ueba_cron_persist
-w /etc/cron.d/ -p wa -k ueba_cron_persist
-w /var/spool/cron/crontabs/ -p wa -k ueba_cron_persist
EOF

# Retensi lokal log auditd sebagai zero-data-loss backup selama 14 hari
sed -i 's/^max_log_file =.*/max_log_file = 50/' /etc/audit/auditd.conf || true
sed -i 's/^num_logs =.*/num_logs = 20/' /etc/audit/auditd.conf || true
sed -i 's/^max_log_file_action =.*/max_log_file_action = ROTATE/' /etc/audit/auditd.conf || true

augenrules --load || service auditd restart
systemctl enable --now auditd ssh

echo "[5/6] Membuat 3 akun simulasi Linux (lin_user01, lin_user02, lin_user03)..."
for u in lin_user01 lin_user02 lin_user03; do
  if ! id -u "${u}" >/dev/null 2>&1; then
    useradd -m -s /bin/bash "${u}"
  fi
done
# Hanya lin_user02 yang menjadi Linux_Sudoer_Admin
usermod -aG sudo lin_user02
gpasswd -d lin_user01 sudo >/dev/null 2>&1 || true
gpasswd -d lin_user03 sudo >/dev/null 2>&1 || true

# Siapkan direktori kerja rutin non-sensitif
mkdir -p /srv/webapp /var/backups /opt/releases
chown -R lin_user01:lin_user01 /srv/webapp
chown -R lin_user02:lin_user02 /var/backups
chown -R lin_user03:lin_user03 /opt/releases

echo "[6/6] Memasang Tailscale & memastikan opsi Wazuh Agent non-RCE..."
if ! command -v tailscale >/dev/null 2>&1; then
  curl -fsSL https://tailscale.com/install.sh | sh
fi

if ! dpkg -s wazuh-agent >/dev/null 2>&1; then
  curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
  chmod 644 /usr/share/keyrings/wazuh.gpg
  echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list
  apt-get update -y
  WAZUH_MANAGER="${WAZUH_MANAGER_IP}" WAZUH_AGENT_NAME="${WAZUH_AGENT_NAME}" WAZUH_AGENT_GROUP="${WAZUH_AGENT_GROUP}" \
    DEBIAN_FRONTEND=noninteractive apt-get install -y wazuh-agent
fi

# Pastikan Remote Command Execution (RCE) dinonaktifkan sesuai Scope Lock v3.0
echo "logcollector.remote_commands=0" > /var/ossec/etc/local_internal_options.conf
echo "wazuh_command.remote_commands=0" >> /var/ossec/etc/local_internal_options.conf

systemctl daemon-reload
systemctl enable wazuh-agent

echo "=========================================================================="
echo "[SELESAI] Setup dasar ${WAZUH_AGENT_NAME} selesai."
echo "Langkah manual wajib berikutnya:"
echo "  1. Jalankan: sudo tailscale up"
echo "  2. Daftarkan agent via wazuh-authd (TCP 1515) dengan authd.pass ke IP Tailscale Manager."
echo "  3. TUTUP Port SSH 22 untuk 0.0.0.0/0 pada Azure NSG (akses SSH & uji hydra WAJIB via IP Tailscale!)."
echo "  4. Atur kata sandi/SSH key masing-masing akun lin_user01..lin_user03."
echo "=========================================================================="
