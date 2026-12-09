# VeriLink Web Application (Dengan Database SQLite)

Aplikasi web **VeriLink** kini dilengkapi server backend (`server.py`) dan database **SQLite** (`verilink.db`) untuk menyimpan akun pengguna secara permanen dengan aturan **1 Nomor HP = 1 Akun**, manajemen sesi login, serta riwayat pemindaian URL per pengguna.

## Struktur Folder
- `server.py` — Web server + REST API (Python 3 bawaan, tanpa perlu `pip install`).
- `static/index.html` — Antarmuka VeriLink (Sign In, Buat Akun, dan Dashboard 9-Tahap Hybrid LightGBM).
- `verilink.db` — File database SQLite (otomatis dibuat saat server pertama kali dijalankan).

## Cara Menjalankan di Komputer / Server
1. Pastikan **Python 3** sudah terpasang.
2. Buka terminal di folder `verilink-web`, lalu jalankan:
   ```bash
   python3 server.py
   ```
3. Buka browser dan akses:
   ```
   http://localhost:8000
   ```

## Skema Database (`verilink.db`)
- **`users`**: `id`, `name`, `name_lower` (unik), `phone` (unik — 1 nomor HP hanya untuk 1 akun), `password_hash` (PBKDF2-HMAC-SHA256), `salt`, `created_at`.
- **`sessions`**: `token`, `user_id`, `created_at`, `expires_at` (cookie `HttpOnly`).
- **`scan_history`**: `id`, `user_id`, `url`, `status`, `safe`, `risk_score`, `keywords`, `created_at`.

## Endpoint API
- `POST /api/register` — Daftar akun baru (Nama, Nomor HP unik, Password).
- `POST /api/login` — Masuk dengan Username & Password.
- `POST /api/logout` — Keluar & hapus sesi dari database.
- `GET /api/me` — Cek status sesi login aktif.
- `GET /api/scans` & `POST /api/scans` — Ambil & simpan riwayat pemindaian URL pengguna.
- `GET /api/health` — Cek status server & jumlah akun terdaftar.
