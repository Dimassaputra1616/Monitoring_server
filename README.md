# SentinelPulse — Server Health & Security Monitoring Platform

Implementasi lengkap **SentinelPulse v1.0** berdasarkan spesifikasi [PRD SentinelPulse](./prd_sentinelpulse_server_security_monitoring.md): platform pemantauan infrastruktur Linux terpusat yang menggabungkan **Infrastructure Health Telemetry**, **Security Pulse (Intrusion & Anomaly Radar)**, dan **Automated Webhook Alerting** (n8n, Telegram, Generic JSON Webhook).

---

## Struktur Repositori

```text
.
├── prd_sentinelpulse_server_security_monitoring.md   # Dokumen PRD referensi utama
├── docker-compose.yml                                # PostgreSQL 16 + Laravel API + Scheduler + Next.js + Cloudflared
├── backend/                                          # Backend REST API (Laravel 12 + Sanctum + PostgreSQL)
│   ├── app/Console/Commands/                         # Heartbeat offline monitor (1m) & retensi metrik 30 hari
│   ├── app/Http/Controllers/Api/V1/                  # Endpoint Auth, Agent Ingest, Dashboard, Servers, Security, Alerts
│   ├── app/Http/Middleware/AuthenticateServerAgent.php # Validasi SHA-256 Bearer Key + Rate Limit 5 req/menit
│   ├── app/Models/                                   # Server (UUID), MetricLog, SecurityEvent, AlertRule, AlertLog
│   ├── app/Services/                                 # AgentIngestionService, AlertEvaluatorService, WebhookDispatcherService
│   ├── database/migrations/                          # Skema PostgreSQL (UUID, INET, JSONB, Composite DESC Index)
│   └── tests/Feature/SentinelPulseApiTest.php        # Automated Feature Tests (Ingest, Cooldown, Rate Limit, Pruning)
├── agent/                                            # Lightweight Linux Agent (< 1% CPU, < 30 MB RAM, Python 3 stdlib)
│   ├── sentinelpulse-agent.py                        # Kolektor CPU/RAM/Disk/Systemd + auth.log + Fail2ban/UFW + ss + FIM SHA-256
│   ├── install.sh                                    # Skrip instalasi one-liner Ubuntu/Debian + systemd timer 60 detik
│   ├── systemd/                                      # Unit sentinelpulse-agent.service & sentinelpulse-agent.timer
│   └── tests/test_agent.py                           # Unit tests parser metrik, SSH log, ss -tulpn, dan FIM SHA-256
└── frontend/                                         # Command Center UI (Next.js 15 App Router + TypeScript + Tailwind CSS)
    └── src/
        ├── app/login/                                # Autentikasi operator (Laravel Sanctum)
        ├── app/(dashboard)/                          # Command Overview, Server Fleet, Server Detail, Security Pulse, Alerts
        ├── components/                               # AppShell, TelemetryChart (1h/24h/7d), ProvisionServerModal, StatusBadge
        └── lib/                                      # Typed API Client, Auth Context, Formatter
```

---

## Fitur Utama yang Diimplementasikan

1. **Server Management & Agent Provisioning**
   - Pembuatan node server dengan auto-generate **API Key** unik (disimpan hanya sebagai hash `SHA-256` di database) dan **one-liner installer script** Ubuntu/Debian.
   - Deteksi otomatis status `ONLINE`, `WARNING`, `CRITICAL`, dan `OFFLINE` (via scheduled job `sentinelpulse:check-heartbeats` jika tidak ada heartbeat > 3 menit).
2. **Infrastructure Health Monitoring**
   - Pengumpulan metrik tiap 60 detik: CPU Usage (%), Load Average (`1m, 5m, 15m`), RAM & Swap Usage, Disk Usage (`/`), serta status unit `systemd` (`ssh`, `nginx`, `postgresql`, `docker`, `cloudflared`).
   - Grafik deret waktu (*time-series*) interaktif untuk rentang `1H`, `24H`, dan `7D`.
3. **Security Pulse (Anti-Bot & Intrusion Radar)**
   - **SSH Brute-Force Tracker:** Membaca `/var/log/auth.log` (atau fallback `journalctl`) untuk menghitung percobaan gagal login SSH/menit, IP penyerang teratas, dan *username* target.
   - **Firewall & Ban Status:** Memantau status `ufw` serta jumlah IP aktif yang diblokir `fail2ban` / `crowdsec`.
   - **Open Port Watcher:** Membandingkan port listening (`ss -tulpn`) terhadap *approved baseline* dan memicu insiden `new_open_port` bila muncul port asing.
   - **File Integrity Monitoring (FIM):** Memverifikasi hash `SHA-256` pada file sensitif (`/etc/passwd`, `/etc/ssh/sshd_config`, `.env`) baik di sisi agent maupun server.
4. **Alerting & Escalation Engine**
   - Evaluasi aturan global maupun spesifik per server (termasuk *consecutive window*, contoh: `CPU > 85% selama 3 menit berturut-turut`).
   - Mekanisme *cooldown* per-(aturan, server) untuk mencegah *alert fatigue/spam*.
   - Pengiriman payload JSON ke **n8n**, **Telegram**, atau **Generic Webhook** lengkap dengan pencatatan audit HTTP status di `alert_logs`.
5. **Security by Design**
   - Hashing API Key agent (`SHA-256`), *rate limiting* ketat `5 request/menit` per API key pada `/api/v1/agent/ingest`, autentikasi dashboard via **Laravel Sanctum**, retensi otomatis `metric_logs` 30 hari (`sentinelpulse:prune-metrics`), dan dukungan profil **Cloudflare Tunnel (Zero Trust)**.

---

## Cara Menjalankan

### Opsi A — Docker Compose (PostgreSQL 16 + API + Scheduler + Frontend)

```bash
docker compose up -d --build
```

- **Command Center UI (Single-Origin + API Proxy):** http://localhost:3000
- **Backend REST API (Direct):** http://localhost:8000/api/v1
- *(Opsional Zero-Trust Cloudflare Tunnel dengan domain sendiri)*: `CLOUDFLARE_TUNNEL_TOKEN=<token> docker compose --profile zerotrust up -d`

### Publikasi Online Tanpa Domain & Tanpa IP Publik

Karena frontend sudah mem-proxy `/api/v1/*` ke backend (*single-origin* di port `3000`), seluruh dashboard, API, dan agent cukup diekspos lewat **1 tunnel** ke port `3000`:

1. **Cloudflare Quick Tunnel (Gratis, tanpa akun & tanpa domain):**
   ```bash
   docker compose --profile quicktunnel up -d --build
   docker logs -f sentinelpulse-quicktunnel
   ```
   Ambil URL `https://*.trycloudflare.com` dari log. *(Catatan: URL berubah saat container tunnel di-restart).*

2. **Tailscale Funnel (Gratis, URL `.ts.net` permanen tanpa domain & tanpa IP publik):**
   ```bash
   docker compose up -d --build
   tailscale funnel 3000
   ```
   URL `https://<nama-mesin>.<tailnet>.ts.net` tetap sama walau server restart sehingga cocok untuk VPS agent jangka panjang.

### Opsi B — Menjalankan Secara Lokal (Development)

1. **Backend Laravel:**
   ```bash
   cd backend
   php artisan migrate --seed
   php artisan serve --port=8000
   # Di terminal terpisah (untuk heartbeat offline detector & metric pruning):
   php artisan schedule:work
   ```

2. **Frontend Next.js Command Center:**
   ```bash
   cd frontend
   npm run dev
   ```
   Buka http://localhost:3000 dan masuk menggunakan akun SysAdmin bawaan hasil *seeder*:
   - **Email:** `admin@sentinelpulse.local`
   - **Password:** `SentinelPulse!2026`

3. **Uji Coba Linux Agent (Dry-Run di Mesin Lokal):**
   ```bash
   python3 agent/sentinelpulse-agent.py --dry-run
   ```

---

## Menjalankan Pengujian Otomatis

```bash
# 1. Backend Feature Tests (Laravel + PHPUnit)
cd backend && php artisan test

# 2. Linux Agent Unit Tests (Python unittest)
python3 -m unittest discover -s agent/tests -v

# 3. Frontend TypeScript & Production Build Check
cd frontend && npm run typecheck && npm run build
```
# Monitoring_server
