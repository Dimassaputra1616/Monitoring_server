# Product Requirements Document (PRD)
## SentinelPulse — Server Health & Security Monitoring Platform

| Metadata | Detail |
| :--- | :--- |
| **Nama Produk** | SentinelPulse |
| **Versi Dokumen** | 1.0 (Production-Ready Blueprint) |
| **Tanggal** | 14 Desember 2026 |
| **Status** | Final Draft (Siap Eksekusi) |
| **Target Stack** | Backend: Laravel (API) \| Frontend: Next.js (Tailwind CSS) \| Database: PostgreSQL \| Agent: Bash/Python |

---

## 1. Ringkasan Eksekutif & Latar Belakang Masalah

### 1.1 Latar Belakang
Meningkatnya penggunaan otomasi dan AI oleh penyerang (*threat actors*) membuat server yang terhubung ke internet terus-menerus menjadi target *scanning* port massal, *brute-force* SSH, hingga eksploitasi celah keamanan secara otomatis dalam hitungan menit. Di sisi lain, tim IT/SysAdmin membutuhkan visibilitas *real-time* tidak hanya terhadap performa infrastruktur (CPU, RAM, Disk, Service), tetapi juga terhadap aktivitas mencurigakan di level sistem operasi.

### 1.2 Solusi
**SentinelPulse** adalah platform web monitoring terpusat yang menggabungkan **Infrastructure Health Monitoring** dan **Security Pulse (Intrusion Detection Ringan)**. Sistem ini menggunakan *agent* ringan di setiap server target yang mengirimkan metrik performa serta log keamanan secara berkala ke *Command Center*, lengkap dengan sistem peringatan otomatis (*alerting*) melalui Webhook (n8n, Telegram, WhatsApp).

---

## 2. Tujuan & Metrik Keberhasilan (KPI)

*   **Mean Time to Detect (MTTD):** Mendeteksi lonjakan *brute-force* SSH, *service down*, atau lonjakan CPU/RAM dalam waktu **$\le 2$ menit**.
*   **Overhead Agent Rendah:** Konsumsi resource *agent* di server target harus **$< 1\%$ CPU** dan **$< 30\text{ MB}$ RAM**.
*   **Keandalan Alert:** Tingkat keberhasilan pengiriman notifikasi kritis ke Telegram/n8n mencapai **$\ge 99.5\%$**.
*   **Zero-Exposure Dashboard:** Panel monitoring aman dari akses publik ilegal dengan autentikasi ketat dan dukungan *Zero Trust* (Cloudflare Tunnel / VPN).

---

## 3. Target Pengguna & User Stories

### Persona Utama: SysAdmin / DevOps / Full-Stack Engineer
*   **US-01 (Health Monitoring):** Sebagai SysAdmin, saya ingin melihat penggunaan CPU, RAM, Disk, dan status *service* (`nginx`, `postgresql`, `docker`, `ssh`) dari semua server dalam satu dashboard agar saya tahu jika ada server yang mulai *overload*.
*   **US-02 (Security Radar):** Sebagai SysAdmin, saya ingin melihat daftar IP yang melakukan *failed SSH login* dan status *ban* Fail2ban/CrowdSec agar saya bisa memantau pola serangan bot/hacker.
*   **US-03 (Anomaly Detection):** Sebagai SysAdmin, saya ingin mendapat peringatan jika ada port baru yang mendadak terbuka atau file krusial (`/etc/passwd`, `.env`) berubah tanpa izin.
*   **US-04 (Automated Alerting):** Sebagai SysAdmin, saya ingin menerima notifikasi instan ke Telegram/WhatsApp (via n8n/Webhook) saat server mati (*offline*) lebih dari 3 menit atau saat terjadi serangan *brute-force* masif.

---

## 4. Arsitektur Sistem

```text
[ Server Target 1..N (Linux/VPS) ]
   └── Lightweight Agent (Cron / Systemd Timer tiap 60 detik)
         ├── Collect: CPU, RAM, Disk, Load Avg, Service Status
         └── Collect: auth.log (Failed SSH), Fail2ban, Open Ports, File Hash
               │
               ▼ (HTTPS POST + Bearer API Key)
[ Backend API — Laravel + PostgreSQL ]
   ├── Auth & Rate Limiting Middleware
   ├── Ingestion Engine (Simpan ke metric_logs & security_events)
   ├── Alert Evaluator (Cek Threshold & Heartbeat Server)
   └── Webhook Dispatcher ──► [ n8n / Telegram / WhatsApp ]
               │
               ▼ (REST API / WebSocket)
[ Frontend Command Center — Next.js + Tailwind CSS ]
   └── Dashboard Real-time (Di belakang Cloudflare Tunnel / Zero Trust)
```

---

## 5. Spesifikasi Fitur (Functional Requirements)

### 5.1 Phase 1 — Minimum Viable Product (MVP)

#### A. Server Management & Agent Provisioning
*   Tambah, edit, dan hapus node server pada dashboard.
*   Auto-generate **API Key** unik per server dan perintah *one-liner install script* untuk memudahkan pemasangan agent di server Linux (Ubuntu/Debian).
*   Deteksi status server: `ONLINE`, `WARNING`, `CRITICAL`, dan `OFFLINE` (jika tidak ada *heartbeat* $> 3$ menit).

#### B. Infrastructure Health Monitoring
*   Metrik berkala (interval 1 menit):
    *   CPU Usage (%) & Load Average (1m, 5m, 15m).
    *   RAM & Swap Usage (MB & %).
    *   Disk Usage per *mount point* utama (`/`).
    *   Status *systemd services* yang dipantau (contoh: `ssh`, `nginx`, `postgresql`, `docker`, `cloudflared`).
*   Visualisasi grafik historis (1 jam, 24 jam, 7 hari terakhir).

#### C. Security Pulse (Anti-Bot & Intrusion Radar)
*   **SSH Brute-Force Tracker:** Parsing `/var/log/auth.log` untuk menghitung jumlah *failed login* per menit dan mengekstrak Top Attacker IP beserta *username* yang dicoba.
*   **Firewall & Ban Status:** Membaca status `ufw` dan jumlah IP yang sedang diblokir oleh `fail2ban` atau `crowdsec`.
*   **Open Port Watcher:** Membandingkan daftar port *listening* (`ss -tulpn`) dengan *baseline* yang disetujui; memicu alert jika muncul port asing.
*   **File Integrity Monitoring (FIM) Ringan:** Mengecek perubahan *SHA-256 hash* pada file sensitif yang didaftarkan (misal: `/etc/ssh/sshd_config`, `/etc/passwd`, `.env` produksi).

#### D. Alerting & Escalation Rules
*   Aturan ambang batas (*threshold*) yang dapat dikonfigurasi per server:
    *   CPU $> 85\%$ selama 3 menit berturut-turut.
    *   RAM $> 90\%$ atau Disk $> 85\%$.
    *   *Failed SSH login* $> 15$ kali dalam 1 menit.
    *   *Service* krusial berstatus `inactive` / `failed`.
*   *Cooldown mechanism* (misal 15 menit) agar tidak terjadi *spam* notifikasi untuk insiden yang sama.
*   Pengiriman payload JSON ke Webhook URL (mendukung integrasi langsung ke **n8n** atau Bot Telegram).

### 5.2 Phase 2 — Future Roadmap (Post-MVP)
*   **Docker Container Monitoring:** Memantau status, CPU, dan RAM per *container*.
*   **AI Log Anomaly Summary:** Integrasi LLM untuk merangkum pola serangan harian dan memberikan rekomendasi aturan firewall otomatis.
*   **Remote Mitigation Action:** Tombol satu klik di dashboard untuk mengirim perintah *ban IP* langsung ke agent server (dengan persetujuan 2FA).
*   **Multi-Tenant / Role-Based Access Control (RBAC):** Peran `Admin`, `Operator`, dan `Viewer`.

---

## 6. Desain Database (PostgreSQL)

### 6.1 Tabel `servers`
| Kolom | Tipe Data | Keterangan |
| :--- | :--- | :--- |
| `id` | `UUID` (PK) | Identitas unik server |
| `name` | `VARCHAR(100)` | Nama alias server (misal: `prod-web-01`) |
| `hostname` | `VARCHAR(150)` | Hostname OS |
| `ip_address` | `INET` | IP publik/internal server |
| `api_key_hash` | `VARCHAR(255)` | Hash API Key untuk autentikasi agent |
| `status` | `VARCHAR(20)` | `online`, `warning`, `critical`, `offline` |
| `monitored_services` | `JSONB` | Daftar service yang dipantau (misal: `["nginx","postgresql"]`) |
| `last_seen_at` | `TIMESTAMP` | Waktu terakhir agent mengirim data |
| `created_at` / `updated_at` | `TIMESTAMP` | Standar timestamps |

### 6.2 Tabel `metric_logs`
*(Disarankan menggunakan indexing pada `(server_id, created_at DESC)` dan retensi data 30 hari)*

| Kolom | Tipe Data | Keterangan |
| :--- | :--- | :--- |
| `id` | `BIGSERIAL` (PK) | Auto-increment ID |
| `server_id` | `UUID` (FK) | Referensi ke `servers.id` |
| `cpu_usage` | `NUMERIC(5,2)` | Persentase CPU |
| `ram_usage` | `NUMERIC(5,2)` | Persentase RAM |
| `disk_usage` | `NUMERIC(5,2)` | Persentase Disk utama |
| `load_average` | `VARCHAR(30)` | Format `0.45, 0.30, 0.25` |
| `services_status` | `JSONB` | Contoh: `{"nginx": "active", "postgresql": "active"}` |
| `created_at` | `TIMESTAMP` | Waktu pencatatan |

### 6.3 Tabel `security_events`
| Kolom | Tipe Data | Keterangan |
| :--- | :--- | :--- |
| `id` | `BIGSERIAL` (PK) | Auto-increment ID |
| `server_id` | `UUID` (FK) | Referensi ke `servers.id` |
| `event_type` | `VARCHAR(50)` | `ssh_bruteforce`, `new_open_port`, `file_modified`, `ip_banned` |
| `severity` | `VARCHAR(20)` | `low`, `medium`, `high`, `critical` |
| `source_ip` | `INET` (Nullable) | IP penyerang jika relevan |
| `summary` | `TEXT` | Ringkasan kejadian |
| `payload` | `JSONB` | Detail mentah (potongan log, daftar port, hash) |
| `is_resolved` | `BOOLEAN` | Status penanganan insiden (default: `false`) |
| `created_at` | `TIMESTAMP` | Waktu kejadian |

### 6.4 Tabel `alert_rules` & `alert_logs`
*   **`alert_rules`**: Menyimpan konfigurasi *threshold*, tipe metrik, `webhook_url`, `cooldown_minutes`, dan status aktif/nonaktif.
*   **`alert_logs`**: Menyimpan riwayat notifikasi yang terkirim beserta status HTTP respons dari webhook.

---

## 7. Spesifikasi API & Kontrak Data

### 7.1 Endpoint Ingestion Agent
*   **Method & URL:** `POST /api/v1/agent/ingest`
*   **Headers:**
    *   `Authorization: Bearer <SERVER_API_KEY>`
    *   `Content-Type: application/json`
*   **Contoh Request Payload:**
```json
{
  "timestamp": "2026-12-14T13:50:00+07:00",
  "metrics": {
    "cpu_usage": 24.5,
    "ram_usage": 61.2,
    "disk_usage": 48.0,
    "load_average": "0.42, 0.38, 0.31",
    "services": {
      "ssh": "active",
      "nginx": "active",
      "postgresql": "active",
      "docker": "active"
    }
  },
  "security": {
    "failed_ssh_last_min": 18,
    "top_attacker_ips": ["185.220.101.4", "45.155.205.91"],
    "fail2ban_banned_count": 12,
    "open_ports": [22, 80, 443],
    "modified_files": []
  }
}
```
*   **Response Sukses (`200 OK`):**
```json
{
  "status": "ok",
  "alerts_triggered": 1
}
```

### 7.2 Endpoint Dashboard (Next.js Frontend)
*   `GET /api/v1/dashboard/summary` — Ringkasan total server online/offline, rata-rata health, dan jumlah insiden keamanan 24 jam terakhir.
*   `GET /api/v1/servers/{id}/metrics?range=24h` — Data deret waktu (*time-series*) untuk grafik performa.
*   `GET /api/v1/security-events?severity=high&resolved=false` — Daftar insiden keamanan aktif.
*   `PATCH /api/v1/security-events/{id}/resolve` — Menandai insiden sudah ditangani.

---

## 8. Kebutuhan Non-Fungsional & Keamanan Sistem (Security by Design)

1.  **Enkripsi Transmisi:** Seluruh komunikasi antara Agent, API Laravel, dan Dashboard Next.js wajib menggunakan **HTTPS (TLS 1.3)**.
2.  **Keamanan API Key:** API Key agent disimpan dalam bentuk *hash* (SHA-256) di database, tidak pernah disimpan dalam *plain text*.
3.  **Rate Limiting:** Endpoint `/api/v1/agent/ingest` dibatasi maksimal 5 request/menit per API Key untuk mencegah penyalahgunaan atau *flooding*.
4.  **Dashboard Hardening:**
    *   Akses login dashboard wajib menggunakan autentikasi aman (Laravel Sanctum + dukungan 2FA / Passkey).
    *   Disarankan menaruh dashboard di belakang **Cloudflare Tunnel (Zero Trust)** sehingga tidak ada port aplikasi yang terbuka langsung ke internet publik.
5.  **Data Retention & Pruning:** Scheduled Job di Laravel berjalan setiap malam untuk menghapus data `metric_logs` yang lebih tua dari 30 hari agar ukuran database PostgreSQL tetap optimal.

---

## 9. Rencana Implementasi (Timeline Estimasi: 4 Minggu)

*   **Minggu 1 — Fondasi Backend & Database:**
    *   Setup proyek Laravel + PostgreSQL.
    *   Buat migrasi tabel (`servers`, `metric_logs`, `security_events`, `alert_rules`).
    *   Bangun endpoint `POST /api/v1/agent/ingest` lengkap dengan autentikasi API Key.
*   **Minggu 2 — Pengembangan Agent Linux & Alerting:**
    *   Tulis skrip Bash/Python agent untuk membaca metrik OS, `auth.log`, `fail2ban`, dan `ss -tulpn`.
    *   Bangun *Alert Evaluator* & integrasi Webhook ke n8n / Telegram.
    *   Buat Laravel Scheduler untuk deteksi server `OFFLINE` (*heartbeat monitor*).
*   **Minggu 3 — Command Center UI (Next.js):**
    *   Bangun halaman Overview (kartu status server & radar keamanan).
    *   Bangun halaman Detail Server (grafik CPU/RAM/Disk & tabel status *service*).
    *   Bangun halaman Security Events & pengaturan Alert Rules.
*   **Minggu 4 — Pengujian, Hardening & Deployment:**
    *   Simulasi serangan *brute-force* SSH dan *stress test* CPU untuk memverifikasi kecepatan alert.
    *   Deploy menggunakan Docker Compose + Cloudflare Tunnel.