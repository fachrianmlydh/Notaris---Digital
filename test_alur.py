"""Uji alur lengkap tanpa tampilan. Jalankan:  python test_alur.py"""
import os

import auth
import crypto_utils as kripto
import db
import layanan

db.DB = "uji.db"  # pakai database sementara
if os.path.exists(db.DB):
    os.remove(db.DB)
db.init_db()


def cek(kondisi, pesan):
    assert kondisi, "GAGAL: " + pesan
    print("[OK]", pesan)


def harus_error(jenis, fungsi, *args):
    try:
        fungsi(*args)
    except jenis:
        return True
    return False


# --- Registrasi dan login ---
budi = auth.daftar("budi", "sandi-budi-123", "pembuat")
ani = auth.daftar("ani", "sandi-ani-4567", "pembuat")
sari = auth.daftar("sari", "sandi-sari-890", "verifikator")
cek(harus_error(auth.AuthError, auth.daftar, "budi", "xxxxxxxx", "pembuat"), "nama pengguna ganda ditolak")
cek(harus_error(auth.AuthError, auth.daftar, "dodi", "pendek", "pembuat"), "kata sandi < 8 karakter ditolak")
cek(auth.login("budi", "sandi-budi-123")["role"] == "pembuat", "login benar berhasil")
cek(harus_error(auth.AuthError, auth.login, "budi", "salah-salah"), "login dengan kata sandi salah ditolak")

# --- Password tidak disimpan apa adanya ---
baris = db.ambil_satu("SELECT * FROM users WHERE username='budi'")
cek(b"sandi-budi-123" not in baris["password_hash"], "kata sandi tidak tersimpan apa adanya")
cek(baris["private_key_enc_pem"].startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY"), "kunci privat tersimpan terenkripsi")

# --- Kontrol akses peran ---
surat = b"Surat keterangan aktif kuliah. Status: AKTIF."
cek(harus_error(layanan.AksesDitolak, layanan.tandatangani_dokumen, sari, "surat.txt", surat, "sandi-sari-890"),
    "Verifikator tidak boleh menandatangani")
cek(harus_error(layanan.AksesDitolak, layanan.periksa_dokumen, budi, "surat.txt", surat),
    "Pembuat tidak boleh memeriksa")
cek(harus_error(kripto.KataSandiSalah, layanan.tandatangani_dokumen, budi, "surat.txt", surat, "bukan-sandi-budi"),
    "kata sandi salah -> kunci privat tidak terbuka")

# --- Tiga skenario uji dari proposal ---
layanan.tandatangani_dokumen(budi, "surat.txt", surat, "sandi-budi-123")

h1 = layanan.periksa_dokumen(sari, "surat.txt", surat)
cek(h1["valid"] and h1["pembuat"] == "budi", "SKENARIO 1: dokumen asli -> VALID (dibuat budi)")

h2 = layanan.periksa_dokumen(sari, "surat-edit.txt", surat.replace(b"AKTIF", b"TIDAK"))
cek(not h2["valid"], "SKENARIO 2: dokumen diubah -> TIDAK VALID")

# Skenario 3: ani menandatangani, lalu catatannya dipalsukan seolah-olah milik budi
doc_ani = b"Dokumen milik ani."
layanan.tandatangani_dokumen(ani, "ani.txt", doc_ani, "sandi-ani-4567")
db.eksekusi("UPDATE documents SET creator_id = ? WHERE filename = 'ani.txt'", (budi,))
h3 = layanan.periksa_dokumen(sari, "ani.txt", doc_ani)
cek(not h3["valid"], "SKENARIO 3: tanda tangan dipalsukan -> TIDAK VALID")

# Hash berbeda untuk 1 karakter berbeda
cek(kripto.hash_dokumen(b"abc") != kripto.hash_dokumen(b"abd"), "ubah 1 huruf -> hash berubah total")

n = db.ambil_semua("SELECT * FROM activity_log")
cek(len(n) > 0, f"log aktivitas tercatat ({len(n)} baris)")

print("\nSemua uji lulus.")
os.remove(db.DB)