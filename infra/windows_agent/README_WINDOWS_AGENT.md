# Panduan Endpoint Windows v3.0 (Opsi W-1 · 18 Fitur)

Direktori `infra/windows_agent/` menyediakan paket pembangkit telemetri Windows v3.0 yang **rendah noise**, mendukung **VirtualBox On-Demand** sekaligus **Windows VPS 24/7**, dan selaras 100% dengan kontrak **Opsi W-1 (18 Fitur Windows v3.0)**.

---

## 1. Isi Paket & Peran Berkas

| Berkas | Fungsi |
| :--- | :--- |
| `sysmon_ueba_v3.xml` | Konfigurasi Sysmon (EID `1, 3, 11, 13, 22`) dengan filter noise Defender/Wazuh/OS/OpenSSH loopback. |
| `setup_win_agent.ps1` | Provisioning idempoten: timezone UTC+08, 5 akun (`user_01`–`user_05`), workspace `C:\UEBA-Lab`, **NTFS Deny + SACL (`4656`/`4663`)**, `auditpol`, `ProcessCreationIncludeCmdLine`, Sysmon, OpenSSH loopback (`127.0.0.1`), dan blokir Firewall TCP 22 eksternal. |
| `ueba_windows_daemon.py` | Simulator aktivitas normal berbasis **CMU GHOSTS** + *Mid-Day Aware Stochastic Planner* (4 mode CLI: `--dry-run-plan`, `--run-session-now`, `--run-batch`, `--daemon`). |
| `register_windows_task.ps1` | Helper Scheduled Task opsional (`-Install` / `-Uninstall` / `-Status`) khusus saat nanti berjalan **24/7 di Windows VPS**. |

---

## 2. Prasyarat di VM Windows & Wazuh Manager

1. **Python 3.10+ (Install for all users + Add to PATH)** agar dapat dipanggil di dalam sesi OpenSSH oleh `user_01`–`user_05`.
2. **Sysmon64.exe** (Sysinternals) ditempatkan di `C:\Tools\Sysmon\Sysmon64.exe` (atau bersama skrip ini) sebelum menjalankan `setup_win_agent.ps1`.
3. **Wazuh Agent (`WazuhSvc`)** sudah terdaftar ke grup **`windows-group`** sehingga menerima kebijakan [`../wazuh_manager/windows_agent.conf`](../wazuh_manager/windows_agent.conf) (`Security` EID `4624/4625/4634/4648/4656/4663/4672/4688/4698/4720/4732/4798`, `System` EID `7045`, `Sysmon` EID `1/3/11/13/22`).
4. **Provisioning Awal (Jalankan 1x di PowerShell Administrator sebagai akun operator, bukan `user_01..05`):**
   ```powershell
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
   cd C:\path\ke\ueba-wazuh-system\infra\windows_agent
   .\setup_win_agent.ps1 -UseLabDefaultPasswords -StartHealthServerNow
   ```

---

## 3. Skenario A — VirtualBox *On-Demand* (Laptop Lokal)

Dirancang agar Anda tidak perlu menyalakan VM Windows 24/7 di laptop:

- **Pratinjau jadwal stokastik 14 hari & pengujian Mid-Day Aware (mis. mulai pukul `14:00`):**
  ```powershell
  python C:\UEBA-Lab\Scripts\ueba_windows_daemon.py --dry-run-plan --days 14 --seed 20261207
  python C:\UEBA-Lab\Scripts\ueba_windows_daemon.py --dry-run-plan --days 1 --start-time 14:00
  ```
- **Jalankan 1 sesi cepat untuk 1 akun (`user_01` / `user_03`), lalu selesai:**
  ```powershell
  python C:\UEBA-Lab\Scripts\ueba_windows_daemon.py --run-session-now --user user_01 --fast
  python C:\UEBA-Lab\Scripts\ueba_windows_daemon.py --run-session-now --user user_03 --fast
  ```
- **Jalankan 1 blok sesi realistis untuk semua 5 akun secara paralel lalu berhenti otomatis (VM siap dimatikan):**
  ```powershell
  # Mode cepat (demo/uji konektivitas ~20-40 detik):
  python C:\UEBA-Lab\Scripts\ueba_windows_daemon.py --run-batch --users all --parallel --fast

  # Mode tempo manusiawi nyata (~15-35 menit untuk semua user):
  python C:\UEBA-Lab\Scripts\ueba_windows_daemon.py --run-batch --users all --parallel
  ```
- **Jalankan mode `--daemon` sementara selama VM menyala siang/sore hari:**
  ```powershell
  python C:\UEBA-Lab\Scripts\ueba_windows_daemon.py --daemon
  ```
  *(Mid-Day Aware Planner langsung mengundi jadwal tersisa untuk hari yang sama tanpa menunggu `00:05` besok. Tekan `Ctrl+C` saat ingin mematikan VM.)*

---

## 4. Skenario B — Windows VPS 24/7

Saat nanti ditempatkan pada VPS Windows 24/7, daftarkan `--daemon` sebagai Windows Scheduled Task:

```powershell
# Pasang & langsung aktifkan Scheduled Task (AtStartup as SYSTEM)
.\register_windows_task.ps1 -Install -StartNow

# Cek status task
.\register_windows_task.ps1 -Status

# Cabut task bila tidak diperlukan
.\register_windows_task.ps1 -Uninstall
```

---

## 5. Checklist Verifikasi End-to-End (Windows -> Wazuh Manager -> Collector)

1. **Pastikan OpenSSH hanya listen di loopback (`127.0.0.1:22`):**
   ```powershell
   netstat -ano | findstr ":22"
   # Harus terlihat 127.0.0.1:22 LISTENING (BUKAN 0.0.0.0:22)
   ```
2. **Verifikasi Event Log Security & Sysmon lokal di VM Windows:**
   ```powershell
   Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4624,4672,4688} -MaxEvents 10
   Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; ID=1,11,13,22} -MaxEvents 10
   ```
3. **Verifikasi SACL (EID `4656`/`4663`) & ACL `Restricted` berjalan dengan benar (opsional, dari user standar akan gagal):**
   - Akses normal `user_01` ke `C:\UEBA-Lab\Personal\user_01` **tidak** memicu `4656`/`4663` karena SACL hanya memantau *Failure*.
   - Upaya akses tanpa izin ke `C:\UEBA-Lab\Restricted\` memicu Event ID `4656`/`4663` di `Security`.
4. **Cek *Ground Truth* sesi normal di VM Windows:**
   ```powershell
   Get-Content C:\ProgramData\UEBA-Sim\normal_sessions.jsonl -Tail 5
   ```
5. **Verifikasi masuknya log Windows di VPS Wazuh Manager (`/var/ossec/logs/archives/archives.json`) & `ueba-collector`:**
   ```bash
   sudo grep -i '"eventchannel"' /var/ossec/logs/archives/archives.json | tail -n 5
   sudo journalctl -u ueba-collector -n 30 --no-pager
   ```
