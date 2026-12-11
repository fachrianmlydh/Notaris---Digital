"""Database SQLite: tiga tabel (users, documents, activity_log)."""
import os
import sqlite3
from datetime import datetime

# Database disimpan di folder yang sama dengan program, di mana pun program dijalankan
DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "notaris.db")


def _buka():
    conn = sqlite3.connect(DB)
    conn.row_factory = sqlite3.Row  # baris bisa dibaca dengan nama kolom
    return conn


def sekarang() -> str:
    return datetime.now().isoformat(sep=" ", timespec="seconds")


def eksekusi(sql, params=()):
    """INSERT/UPDATE. Selalu pakai tanda tanya (?) untuk nilai, bukan f-string,
    supaya aman dari SQL injection."""
    conn = _buka()
    try:
        cur = conn.execute(sql, params)
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def ambil_satu(sql, params=()):
    conn = _buka()
    try:
        return conn.execute(sql, params).fetchone()
    finally:
        conn.close()


def ambil_semua(sql, params=()):
    conn = _buka()
    try:
        return conn.execute(sql, params).fetchall()
    finally:
        conn.close()


def init_db():
    conn = _buka()
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        role TEXT NOT NULL CHECK (role IN ('pembuat', 'verifikator')),
        salt BLOB NOT NULL,
        password_hash BLOB NOT NULL,
        public_key_pem BLOB,
        private_key_enc_pem BLOB,
        created_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS documents (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        creator_id INTEGER NOT NULL REFERENCES users(id),
        filename TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        signature BLOB NOT NULL,
        signed_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS activity_log (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        aksi TEXT NOT NULL,
        detail TEXT,
        hasil TEXT,
        waktu TEXT NOT NULL
    );
    """)
    conn.commit()
    conn.close()


def catat_log(user_id, aksi, detail, hasil):
    eksekusi(
        "INSERT INTO activity_log (user_id, aksi, detail, hasil, waktu) VALUES (?,?,?,?,?)",
        (user_id, aksi, detail, hasil, sekarang()),
    )