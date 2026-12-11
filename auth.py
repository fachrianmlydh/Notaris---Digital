"""Registrasi dan login."""
import sqlite3

import crypto_utils as kripto
import db

PERAN = ("pembuat", "verifikator")


class AuthError(Exception):
    pass


def daftar(username: str, password: str, role: str) -> int:
    username = username.strip()
    if not username:
        raise AuthError("Nama pengguna tidak boleh kosong.")
    if len(password) < 8:
        raise AuthError("Kata sandi minimal 8 karakter.")
    if role not in PERAN:
        raise AuthError("Peran tidak valid.")

    salt, hash_pw = kripto.hash_password(password)
    publik = privat = None
    if role == "pembuat":  # hanya Pembuat yang perlu kunci RSA
        publik, privat = kripto.buat_kunci(password)

    try:
        user_id = db.eksekusi(
            "INSERT INTO users (username, role, salt, password_hash, public_key_pem,"
            " private_key_enc_pem, created_at) VALUES (?,?,?,?,?,?,?)",
            (username, role, salt, hash_pw, publik, privat, db.sekarang()),
        )
    except sqlite3.IntegrityError:
        raise AuthError("Nama pengguna sudah dipakai.")
    db.catat_log(user_id, "daftar", f"peran {role}", "berhasil")
    return user_id


def login(username: str, password: str) -> dict:
    user = db.ambil_satu("SELECT * FROM users WHERE username = ?", (username.strip(),))
    if user is None or not kripto.cek_password(password, user["salt"], user["password_hash"]):
        db.catat_log(user["id"] if user else None, "login", username.strip(), "gagal")
        raise AuthError("Nama pengguna atau kata sandi salah.")
    db.catat_log(user["id"], "login", "", "berhasil")
    return {"id": user["id"], "username": user["username"], "role": user["role"]}