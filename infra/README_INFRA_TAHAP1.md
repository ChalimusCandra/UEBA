# Panduan Infrastruktur Tahap 1 — Sistem UEBA Multi-Agent (v3.0)

Dokumen ini merangkum langkah konfigurasi sisi VM (Wazuh Manager, Azure Cloud `LIN-AZURE-01`, dan VM Lokal `LIN-NEW-02`) yang mendampingi refaktor Backend Tahap 1.

## 1. Konfigurasi Wazuh Manager (VM Laptop 16 GB RAM)
1. **Aktifkan autentikasi *enrollment* `wazuh-authd` (`TCP 1515`):**
   ```bash
   echo "<PASSWORD_ENROLLMENT_KUAT>" | sudo tee /var/ossec/etc/authd.pass
   sudo chmod 640 /var/ossec/etc/authd.pass
   sudo chown root:wazuh /var/ossec/etc/authd.pass
   ```
   Pastikan `<use_password>yes</use_password>` aktif pada blok `<auth>` di `/var/ossec/etc/ossec.conf`.
2. **Buat grup OS & salin `agent.conf` terpusat (`remote_commands=0`):**
   ```bash
   sudo /var/ossec/bin/agent_groups -a -g windows-group -q
   sudo /var/ossec/bin/agent_groups -a -g linux-group -q
   sudo cp windows_agent.conf /var/ossec/etc/shared/windows-group/agent.conf
   sudo cp linux_agent.conf /var/ossec/etc/shared/linux-group/agent.conf
   sudo systemctl restart wazuh-manager
   ```
3. **Isi kredensial Wazuh REST API (`:55000`) pada berkas `.env` FastAPI:**
   Salin `WAZUH_API_URL`, `WAZUH_API_USER`, dan `WAZUH_API_PASS` dari `.env.example`, lalu uji konektivitas lewat `GET /api/v1/agents?sync_wazuh=true`.

## 2. Konfigurasi `LIN-AZURE-01` (Azure Free Tier — 1 vCPU / 1 GB RAM)
1. Buat VM Ubuntu Server 22.04/24.04 Minimal (`Standard_B1s`, Free Services 750 jam/bulan).
2. Pasang **Azure Cost Budget Alert** di portal Azure pada ambang **\$25**, **\$50**, dan **\$75**.
3. Jalankan skrip hardening [setup_lin_azure_01.sh](file:///C:/Users/ANDRA/Documents/UEBA/ueba-wazuh-system/infra/linux_agent/setup_lin_azure_01.sh) dengan `sudo` untuk menyiapkan Swapfile 2 GB, timezone lokal, aturan `auditd` `auid>=1000`, 3 akun simulasi, Tailscale, dan Wazuh Agent non-RCE.
4. **Sterilisasi Keamanan NSG Azure:** Setelah Tailscale aktif (`100.x.y.z`), **hapus/tutup aturan Inbound Port 22 dari `Any` (`0.0.0.0/0`)** pada Azure Network Security Group agar *botnet scanner* internet tidak mengotori dataset normal 14 hari.

## 3. Konfigurasi `LIN-NEW-02` (VM Ubuntu Minimal 512–768 MB di Laptop)
* **Wajib menggunakan VM penuh (VirtualBox / VMware / Hyper-V), bukan Docker Container pada Windows/WSL2**, agar subsistem kernel `auditd` (`NETLINK_AUDIT`) dan `systemd` berjalan identik dengan `LIN-AZURE-01`.
* Biarkan agent **belum terdaftar** di Wazuh Manager sampai Tahap 2 (*Guided Bootstrap Deployment* via OTT) sehingga proses *live enrollment* dan transisi `NEW` → `PROFILING` dapat didemonstrasikan pada Sidang Proposal.
