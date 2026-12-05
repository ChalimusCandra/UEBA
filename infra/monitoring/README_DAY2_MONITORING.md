# Panduan Day-2 Observability: Monitor Transparansi Resource VM (UEBA Sentinel)

Arsitektur monitoring resource UEBA dirancang dalam **2 lapisan ultra-ringan** agar tidak membebani VM berkapasitas hemat (misalnya Azure VM 2 vCPU / 4 GB RAM atau VPS Wazuh Manager):

- **Layer-1 (Zero Extra Installation):** Backend FastAPI otomatis mengumpulkan pemakaian CPU, RAM, Swap, Disk, ukuran `ueba_soc.db`, dan *uptime* menggunakan `psutil`, serta menarik status daemon Wazuh Manager dan metrik **Syscollector** (`/syscollector/{id}/hardware` & `/os`) melalui REST API `:55000`.
- **Layer-2 (Heartbeat Ringan 60 Detik):** Skrip bash [ueba_host_heartbeat.sh](file:///./ueba_host_heartbeat.sh) mengirim metrik `/proc` dan ukuran `archives.json` / `alerts.json` setiap 60 detik dengan *Service API Key* berizin minimal (`host_metrics_only`).

---

## 1. Buat Service API Key Khusus Monitoring (Least-Privilege)

1. Buka **UEBA SOC Dashboard** → menu **Sistem ▾** → **Manajemen API Key**.
2. Pada panel **Generate Service API Key**, isi:
   - **Nama Kunci:** misal `vps-wazuh-heartbeat` atau `lin-azure-01-heartbeat`
   - **Scope Izin:** pilih **`host_metrics_only`** *(hanya diizinkan mengirim `POST /api/v1/system/host-metrics`, otomatis ditolak `403 Forbidden` jika dipakai memanggil endpoint admin, triage, atau deteksi).*
3. Salin plaintext kunci pada dialog **Show-Once** (karena hanya ditampilkan satu kali saat dibuat).

---

## 2. Pasang di VPS Wazuh Manager / VM Linux (`LIN-AZURE-01`)

Salin `ueba_host_heartbeat.sh` ke `/usr/local/bin/ueba_host_heartbeat.sh`:

```bash
sudo install -m 0755 ueba_host_heartbeat.sh /usr/local/bin/ueba_host_heartbeat.sh
```

Buat file konfigurasi dengan hak akses ketat (`0600`):

```bash
sudo tee /etc/ueba-heartbeat.env >/dev/null <<'EOF'
# Ganti dengan URL Backend UEBA Anda (via Tailscale atau HTTPS domain)
UEBA_API_BASE="https://ueba.domainanda.com"
# Gunakan Service Key ber-scope host_metrics_only
UEBA_METRICS_API_KEY="ueba_svc_ISI_KUNCI_DARI_SHOW_ONCE"
# Peran node: 'wazuh_manager' untuk VPS Wazuh, atau 'monitored_vm' untuk endpoint
UEBA_HOST_ROLE="wazuh_manager"
# Opsional: isi nama agent jika ini VM endpoint, misalnya LIN-AZURE-01
UEBA_AGENT_ID=""
EOF
sudo chmod 600 /etc/ueba-heartbeat.env
```

Uji eksekusi manual satu kali:

```bash
sudo /usr/local/bin/ueba_host_heartbeat.sh && echo "Heartbeat sukses!"
```

---

## 3. Jadwalkan Setiap 60 Detik (`systemd timer` / `cron`)

Opsi praktis memakai `cron` root (dibutuhkan jika membaca `/var/ossec/logs/archives/archives.json`):

```bash
(sudo crontab -l 2>/dev/null; echo "* * * * * /usr/local/bin/ueba_host_heartbeat.sh") | sudo crontab -
```

Metrik akan langsung muncul di tab **Monitor Resource VM** pada SOC Dashboard, lengkap dengan peringatan otomatis bila:
- **RAM >= 85%** atau **Disk >= 85%**
- **Swap >= 60%** (indikasi memori tertekan / berisiko OOM)
- **`archives.json` >= 2048 MB** (segera aktifkan rotasi/kompresi log Wazuh harian)
- **Heartbeat stale > 180 detik** (node terindikasi berhenti atau jaringan terputus)
