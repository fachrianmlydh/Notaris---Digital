"""Semua fungsi kriptografi ada di sini, dipisah dari tampilan dan database.

Tiga teknik yang dipakai:
1. SHA-256        -> sidik jari dokumen
2. RSA-2048 (PSS) -> tanda tangan digital
3. PBKDF2-SHA256  -> penyimpanan kata sandi
"""
from __future__ import annotations

import hashlib
import hmac
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils

ITERASI_PBKDF2 = 600_000  # rekomendasi OWASP untuk PBKDF2-HMAC-SHA256


class KataSandiSalah(Exception):
    """Kunci privat tidak bisa dibuka karena kata sandi salah."""


# ---------- 1. Hash dokumen (SHA-256) ----------
def hash_dokumen(data: bytes) -> bytes:
    """Sidik jari dokumen: 32 byte. Ubah 1 huruf saja, hasilnya berubah total."""
    return hashlib.sha256(data).digest()


# ---------- 2. Kata sandi (PBKDF2) ----------
def hash_password(password: str, salt: bytes | None = None):
    """Mengembalikan (salt, hash). Salt acak, jadi password sama -> hash beda."""
    salt = salt or os.urandom(16)
    hasil = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERASI_PBKDF2)
    return salt, hasil


def cek_password(password: str, salt: bytes, hash_tersimpan: bytes) -> bool:
    _, hasil = hash_password(password, salt)
    return hmac.compare_digest(hasil, hash_tersimpan)  # perbandingan aman


# ---------- 3. Kunci RSA ----------
def buat_kunci(password: str):
    """Buat pasangan kunci RSA-2048.

    Mengembalikan (kunci_publik_pem, kunci_privat_pem_terenkripsi).
    Kunci privat dienkripsi dengan kata sandi pemilik, jadi aman disimpan di database.
    """
    privat = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    privat_pem = privat.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(password.encode()),
    )
    publik_pem = privat.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return publik_pem, privat_pem


def _pss():
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)


# ---------- 4. Tanda tangan ----------
def tandatangani(digest: bytes, privat_pem: bytes, password: str) -> bytes:
    """Tanda tangani hash dokumen dengan kunci privat (butuh kata sandi pemilik)."""
    try:
        privat = serialization.load_pem_private_key(privat_pem, password=password.encode())
    except (ValueError, TypeError):
        raise KataSandiSalah("Kata sandi salah, kunci privat tidak bisa dibuka.")
    return privat.sign(digest, _pss(), utils.Prehashed(hashes.SHA256()))


def verifikasi(digest: bytes, tanda_tangan: bytes, publik_pem: bytes) -> bool:
    """True kalau tanda tangan cocok dengan hash dan kunci publik ini."""
    publik = serialization.load_pem_public_key(publik_pem)
    try:
        publik.verify(tanda_tangan, digest, _pss(), utils.Prehashed(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False