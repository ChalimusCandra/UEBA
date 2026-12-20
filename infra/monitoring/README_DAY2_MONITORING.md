# Panduan Day-2 Observability: Monitor Transparansi Resource VM (UEBA Sentinel)

Arsitektur monitoring resource UEBA dirancang dalam **2 lapisan ultra-ringan** agar tidak membebani VM berkapasitas hemat (misalnya Azure VM 2 vCPU / 4 GB RAM, VPS Windows, maupun VPS Wazuh Manager):

- **Layer-1 (Zero Extra Installation):** Backend FastAPI otomatis mengumpulkan pemakaian CPU, RAM, Swap, Disk, ukuran `ueba_soc.db`, dan *uptime* host backend menggunakan `psutil`, serta menarik status daemon Wazuh Manager dan snapshot **Syscollector** (`/syscollector/{id}/hardware` & `/os`) tiap ~5 menit. *(Catatan: API Syscollector Wazuh hanya menyediakan core CPU & RAM, sehingga CPU %, Swap/Pagefile, dan Disk akan tampil **"Tidak diukur"** sampai Layer-2 diaktifkan.)*
- **Layer-2 (Heartbeat Ringan 60 Detik):**
  - **Linux (`LIN-AZURE-01` / Manager):** skrip bash [ueba_host_heartbeat.sh](file:///./ueba_host_heartbeat.sh) mengirim metrik `/proc` & `df` setiap 60 detik via `cron`.
  - **Windows (`WIN-NEW-03` / `WIN-NEW-04`):** skrip PowerShell [ueba_host_heartbeat.ps1](file:///./ueba_host_heartbeat.ps1) + installer [register_win_heartbeat_task.ps1](file:///./register_win_heartbeat_task.ps1) mengirim CPU %, RAM, Pagefile/Swap, Disk (`C:`), dan *uptime* via 1 proses persisten `AtStartup` (`-LoopSeconds 60` sebagai `SYSTEM`) agar tidak melahirkan 1.440 `powershell.exe`/hari di Sysmon/4688.

---

## 1. Buat Service API Key Khusus Monitoring (Least-Privilege)

1. Buka **UEBA SOC Dashboard** → menu **Sistem ▾** → **Manajemen API Key**.
2. Pada panel **Generate Service API Key**, isi:
   - **Nama Kunci:** misal `lin-azure-01-heartbeat` atau `win-endpoints-heartbeat`
   - **Scope Izin:** pilih **`host_metrics_only`** *(hanya diizinkan mengirim `POST /api/v1/system/host-metrics`, otomatis ditolak `403 Forbidden` jika dipakai memanggil endpoint admin, triage, atau deteksi).*
3. Salin plaintext kunci pada dialog **Show-Once** (karena hanya ditampilkan satu kali saat dibuat).

---

## 2. Pasang di VM Linux (`LIN-AZURE-01` / VPS Wazuh Manager)

Salin `ueba_host_heartbeat.sh` ke `/usr/local/bin/ueba_host_heartbeat.sh`:

```bash
sudo install -m 0755 ueba_host_heartbeat.sh /usr/local/bin/ueba_host_heartbeat.sh
```

Buat file konfigurasi dengan hak akses ketat (`0600`). **Pastikan `UEBA_HOST_NAME` cocok dengan nama agent Wazuh (case-sensitive)** agar menimpa kartu `syscollector_5m` yang sama (tidak membuat kartu ganda):

```bash
sudo tee /etc/ueba-heartbeat.env >/dev/null <<'EOF'
# URL Backend UEBA via Tailscale / HTTPS domain
UEBA_API_BASE="https://manager.tailcbb0f7.ts.net"
# Service Key ber-scope host_metrics_only
UEBA_METRICS_API_KEY="ueba_svc_ISI_KUNCI_DARI_SHOW_ONCE"
# Samakan persis dengan nama agent Wazuh (mis. LIN-AZURE-01)
UEBA_HOST_NAME="LIN-AZURE-01"
# Peran node: 'endpoint' untuk VM agent, atau 'wazuh_manager' untuk VPS Wazuh
UEBA_HOST_ROLE="endpoint"
# Opsional: ID numerik agent Wazuh (mis. 001)
UEBA_AGENT_ID="001"
EOF
sudo chmod 600 /etc/ueba-heartbeat.env
```

Uji kirim manual satu kali lalu jadwalkan setiap 60 detik (`cron` root memiliki `auid=4294967295` sehingga tidak mengotori profiling `auditd`):

```bash
sudo /usr/local/bin/ueba_host_heartbeat.sh --test
(sudo crontab -l 2>/dev/null; echo "* * * * * /usr/local/bin/ueba_host_heartbeat.sh") | sudo crontab -
```

---

## 3. Pasang di VM / Laptop Windows (`WIN-NEW-03`, `WIN-NEW-04`, dll.)

Salin `ueba_host_heartbeat.ps1` dan `register_win_heartbeat_task.ps1` ke satu folder yang sama di host Windows, lalu buka **PowerShell (Run as Administrator)**:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force

# (Opsional) Uji pembacaan metrik lokal tanpa mengirim ke server:
.\ueba_host_heartbeat.ps1 -DryRun

# Pasang sebagai Scheduled Task persisten (ACL env dikunci SYSTEM + Administrators saja):
.\register_win_heartbeat_task.ps1 -Install -StartNow `
  -ApiBase "https://manager.tailcbb0f7.ts.net" `
  -ApiKey "ueba_svc_ISI_KUNCI_DARI_SHOW_ONCE" `
  -HostName "WIN-NEW-03" `
  -AgentId "004"

# Cek status & 10 baris log terakhir:
.\register_win_heartbeat_task.ps1 -Status

# Uji kirim 1x secara sinkron:
.\register_win_heartbeat_task.ps1 -RunOnceTest

# Cabut task bila tidak diperlukan:
.\register_win_heartbeat_task.ps1 -Uninstall
```

*(Ganti `-HostName` sesuai nama agent Wazuh, misalnya `WIN-NEW-04` untuk laptop utama, dan `-DiskDrive "C:"` bila perlu memantau partisi lain.)*

---

## 4. Ambang Peringatan Otomatis di Dashboard

Metrik akan langsung muncul di tab **Monitor Resource VM** (`ONLINE · X dtk lalu`, `Sumber: Heartbeat 60s`), lengkap dengan peringatan otomatis bila:
- **RAM >= 85%** (CRITICAL `>= 93%`) atau **Disk >= 85%** (CRITICAL `>= 92%`)
- **Swap / Pagefile >= 60%** (indikasi memori tertekan / berisiko OOM)
- **`archives.json` >= 2048 MB** (segera aktifkan rotasi/kompresi log Wazuh harian)
- **Heartbeat stale > 180 detik** (node terindikasi berhenti atau jaringan terputus)
