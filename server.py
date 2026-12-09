#!/usr/bin/env python3
"""
VeriLink Web Server & SQLite Database Backend
Menyimpan akun pengguna (1 Nomor HP = 1 Akun), sesi login, dan riwayat pemindaian URL.
Tidak memerlukan library pihak ketiga (hanya Python 3 standard library).
"""

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
DB_PATH = Path(os.environ.get("VERILINK_DB_PATH", str(BASE_DIR / "verilink.db")))
PORT = int(os.environ.get("PORT", "8000"))
HOST = os.environ.get("HOST", "0.0.0.0")
SESSION_COOKIE = "verilink_session"
SESSION_DAYS = 7


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db() -> None:
    with get_conn() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                name_lower TEXT NOT NULL UNIQUE,
                phone TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                url TEXT NOT NULL,
                status TEXT NOT NULL,
                safe INTEGER NOT NULL,
                risk_score INTEGER NOT NULL DEFAULT 0,
                keywords TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            );
            """
        )


def normalize_phone(raw: str) -> str:
    digits = re.sub(r"[^0-9]", "", raw or "")
    if digits.startswith("62"):
        digits = "0" + digits[2:]
    return digits


def hash_password(password: str, salt: str | None = None) -> tuple[str, str]:
    if salt is None:
        salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 120_000)
    return dk.hex(), salt


def verify_password(password: str, stored_hash: str, salt: str) -> bool:
    candidate, _ = hash_password(password, salt)
    return hmac.compare_digest(candidate, stored_hash)


def format_rel_time(iso_str: str) -> str:
    try:
        dt = datetime.fromisoformat(iso_str)
        diff = datetime.now(timezone.utc) - dt
        secs = int(diff.total_seconds())
        if secs < 60:
            return "Baru saja"
        if secs < 3600:
            return f"{secs // 60} menit yang lalu"
        if secs < 86400:
            return f"{secs // 3600} jam yang lalu"
        return f"{secs // 86400} hari yang lalu"
    except Exception:
        return "Baru saja"


class VeriLinkHandler(BaseHTTPRequestHandler):
    server_version = "VeriLinkServer/1.0"

    def log_message(self, format: str, *args) -> None:
        # Ringkas agar log terminal tetap bersih
        print(f"[{self.log_date_time_string()}] {format % args}")

    def send_json(self, status: int, payload: dict, extra_headers: dict | None = None) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def read_json_body(self) -> dict | None:
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > 1_048_576:
                return {}
            raw = self.rfile.read(length).decode("utf-8")
            return json.loads(raw)
        except Exception:
            return None

    def get_session_token(self) -> str | None:
        raw_cookie = self.headers.get("Cookie", "")
        if not raw_cookie:
            return None
        jar = cookies.SimpleCookie()
        try:
            jar.load(raw_cookie)
        except Exception:
            return None
        morsel = jar.get(SESSION_COOKIE)
        return morsel.value if morsel else None

    def get_authenticated_user(self) -> dict | None:
        token = self.get_session_token()
        if not token:
            return None
        with get_conn() as conn:
            row = conn.execute(
                """
                SELECT u.id, u.name, u.phone, s.expires_at
                FROM sessions s
                JOIN users u ON u.id = s.user_id
                WHERE s.token = ?
                """,
                (token,),
            ).fetchone()
            if not row:
                return None
            try:
                if datetime.fromisoformat(row["expires_at"]) < datetime.now(timezone.utc):
                    conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
                    return None
            except Exception:
                return None
            return {"id": row["id"], "name": row["name"], "phone": row["phone"]}

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/health":
            with get_conn() as conn:
                count = conn.execute("SELECT COUNT(*) AS c FROM users").fetchone()["c"]
            self.send_json(200, {"status": "ok", "database": DB_PATH.name, "users_count": count})
            return

        if path == "/api/me":
            user = self.get_authenticated_user()
            if not user:
                self.send_json(401, {"authenticated": False, "error": "Sesi tidak aktif."})
                return
            self.send_json(200, {"authenticated": True, "user": user})
            return

        if path == "/api/scans":
            user = self.get_authenticated_user()
            if not user:
                self.send_json(401, {"error": "Silakan login terlebih dahulu."})
                return
            with get_conn() as conn:
                rows = conn.execute(
                    """
                    SELECT id, url, status, safe, risk_score, keywords, created_at
                    FROM scan_history
                    WHERE user_id = ?
                    ORDER BY id DESC
                    LIMIT 20
                    """,
                    (user["id"],),
                ).fetchall()
            items = [
                {
                    "id": r["id"],
                    "url": r["url"],
                    "status": r["status"],
                    "safe": bool(r["safe"]),
                    "risk_score": r["risk_score"],
                    "keywords": r["keywords"],
                    "time": format_rel_time(r["created_at"]),
                }
                for r in rows
            ]
            self.send_json(200, {"scans": items})
            return

        if path in ("/", "/index.html"):
            index_file = STATIC_DIR / "index.html"
            if not index_file.exists():
                self.send_json(404, {"error": "static/index.html tidak ditemukan."})
                return
            data = index_file.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        self.send_json(404, {"error": "Endpoint tidak ditemukan."})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/register":
            data = self.read_json_body()
            if data is None:
                self.send_json(400, {"error": "Format JSON tidak valid."})
                return

            name = str(data.get("name", "")).strip()
            phone = normalize_phone(str(data.get("phone", "")).strip())
            password = str(data.get("password", ""))

            if len(name) < 2:
                self.send_json(400, {"error": "Nama minimal 2 karakter."})
                return
            if len(phone) < 9 or len(phone) > 15:
                self.send_json(400, {"error": "Nomor HP tidak valid. Masukkan 9–15 digit angka."})
                return
            if len(password) < 4:
                self.send_json(400, {"error": "Password minimal 4 karakter."})
                return

            name_lower = name.lower()
            pw_hash, salt = hash_password(password)
            now = utc_now_iso()

            with get_conn() as conn:
                if conn.execute("SELECT 1 FROM users WHERE phone = ?", (phone,)).fetchone():
                    self.send_json(
                        409,
                        {"error": "Nomor HP ini sudah terdaftar. 1 nomor HP hanya dapat digunakan untuk 1 akun.", "code": "PHONE_EXISTS"},
                    )
                    return
                if conn.execute("SELECT 1 FROM users WHERE name_lower = ?", (name_lower,)).fetchone():
                    self.send_json(
                        409,
                        {"error": "Username/Nama ini sudah digunakan. Silakan pilih nama lain.", "code": "NAME_EXISTS"},
                    )
                    return

                cur = conn.execute(
                    """
                    INSERT INTO users (name, name_lower, phone, password_hash, salt, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (name, name_lower, phone, pw_hash, salt, now),
                )
                user_id = cur.lastrowid

            self.send_json(
                201,
                {
                    "message": f'Akun "{name}" ({phone}) berhasil disimpan ke database! Silakan Sign In.',
                    "user": {"id": user_id, "name": name, "phone": phone},
                },
            )
            return

        if path == "/api/login":
            data = self.read_json_body()
            if data is None:
                self.send_json(400, {"error": "Format JSON tidak valid."})
                return

            username = str(data.get("username", "")).strip()
            password = str(data.get("password", ""))
            if not username or not password:
                self.send_json(400, {"error": "Username dan Password wajib diisi."})
                return

            with get_conn() as conn:
                row = conn.execute(
                    "SELECT id, name, phone, password_hash, salt FROM users WHERE name_lower = ?",
                    (username.lower(),),
                ).fetchone()

                if not row:
                    self.send_json(
                        404,
                        {
                            "error": "Akun belum terdaftar. Jika belum mempunyai akun, silakan buat akun terlebih dahulu.",
                            "code": "USER_NOT_FOUND",
                        },
                    )
                    return

                if not verify_password(password, row["password_hash"], row["salt"]):
                    self.send_json(401, {"error": "Password salah. Silakan periksa kembali kata sandi Anda.", "code": "WRONG_PASSWORD"})
                    return

                token = secrets.token_urlsafe(32)
                now = datetime.now(timezone.utc)
                expires = now + timedelta(days=SESSION_DAYS)
                conn.execute(
                    "INSERT INTO sessions (token, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
                    (token, row["id"], now.isoformat(), expires.isoformat()),
                )

            cookie = f"{SESSION_COOKIE}={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_DAYS * 86400}"
            self.send_json(
                200,
                {
                    "message": f"Selamat datang, {row['name']}!",
                    "user": {"id": row["id"], "name": row["name"], "phone": row["phone"]},
                },
                extra_headers={"Set-Cookie": cookie},
            )
            return

        if path == "/api/logout":
            token = self.get_session_token()
            if token:
                with get_conn() as conn:
                    conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
            cookie = f"{SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"
            self.send_json(200, {"message": "Anda telah keluar dari sesi VeriLink."}, extra_headers={"Set-Cookie": cookie})
            return

        if path == "/api/scans":
            user = self.get_authenticated_user()
            if not user:
                self.send_json(401, {"error": "Silakan login terlebih dahulu."})
                return
            data = self.read_json_body()
            if data is None:
                self.send_json(400, {"error": "Format JSON tidak valid."})
                return
            url = str(data.get("url", "")).strip()
            status = str(data.get("status", "Legitimate")).strip()
            safe = 1 if data.get("safe", True) else 0
            risk_score = int(data.get("risk_score", 0))
            keywords = str(data.get("keywords", "")).strip()
            if not url:
                self.send_json(400, {"error": "URL wajib diisi."})
                return

            now = utc_now_iso()
            with get_conn() as conn:
                cur = conn.execute(
                    """
                    INSERT INTO scan_history (user_id, url, status, safe, risk_score, keywords, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (user["id"], url, status, safe, risk_score, keywords, now),
                )
                scan_id = cur.lastrowid

            self.send_json(
                201,
                {
                    "scan": {
                        "id": scan_id,
                        "url": url,
                        "status": status,
                        "safe": bool(safe),
                        "risk_score": risk_score,
                        "keywords": keywords,
                        "time": "Baru saja",
                    }
                },
            )
            return

        self.send_json(404, {"error": "Endpoint tidak ditemukan."})


def main() -> None:
    init_db()
    server = ThreadingHTTPServer((HOST, PORT), VeriLinkHandler)
    print(f"VeriLink Web Server berjalan di http://localhost:{PORT}")
    print(f"Database SQLite aktif di: {DB_PATH}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServer dihentikan.")
        server.server_close()


if __name__ == "__main__":
    main()
