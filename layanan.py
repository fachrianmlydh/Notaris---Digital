"""Fitur utama: tandatangani dokumen (Pembuat) dan periksa dokumen (Verifikator)."""
import crypto_utils as kripto
import db


class AksesDitolak(Exception):
    pass


def _user(user_id):
    return db.ambil_satu("SELECT * FROM users WHERE id = ?", (user_id,))


def tandatangani_dokumen(user_id: int, nama_berkas: str, data: bytes, password: str) -> dict:
    user = _user(user_id)
    if user is None or user["role"] != "pembuat":  # kontrol akses berdasarkan peran
        raise AksesDitolak("Hanya Pembuat yang boleh menandatangani dokumen.")
    if not data:
        raise ValueError("Berkas kosong.")

    digest = kripto.hash_dokumen(data)                                   # 1. hash
    try:
        ttd = kripto.tandatangani(digest, user["private_key_enc_pem"], password)  # 2. tanda tangan
    except kripto.KataSandiSalah:
        db.catat_log(user_id, "tandatangani", nama_berkas, "gagal: kata sandi salah")
        raise

    waktu = db.sekarang()
    db.eksekusi(
        "INSERT INTO documents (creator_id, filename, sha256, signature, signed_at)"
        " VALUES (?,?,?,?,?)",
        (user_id, nama_berkas, digest.hex(), ttd, waktu),
    )
    db.catat_log(user_id, "tandatangani", nama_berkas, "berhasil")
    return {"sha256": digest.hex(), "signature": ttd, "signed_at": waktu}


def periksa_dokumen(user_id: int, nama_berkas: str, data: bytes) -> dict:
    user = _user(user_id)
    if user is None or user["role"] != "verifikator":
        raise AksesDitolak("Hanya Verifikator yang boleh memeriksa dokumen.")

    digest = kripto.hash_dokumen(data)                                   # 1. hitung hash ulang
    baris = db.ambil_semua(                                              # 2. cari catatan yang cocok
        "SELECT d.signature, d.signed_at, u.username, u.public_key_pem"
        " FROM documents d JOIN users u ON u.id = d.creator_id WHERE d.sha256 = ?",
        (digest.hex(),),
    )

    if not baris:
        hasil = {"valid": False, "alasan": "Dokumen belum terdaftar atau isinya sudah diubah."}
    else:
        hasil = {"valid": False, "alasan": "Tanda tangan tidak cocok dengan kunci publik pembuat."}
        for b in baris:                                                  # 3. cek tanda tangan
            if kripto.verifikasi(digest, b["signature"], b["public_key_pem"]):
                hasil = {"valid": True, "pembuat": b["username"], "waktu": b["signed_at"], "alasan": ""}
                break

    hasil["sha256"] = digest.hex()
    db.catat_log(user_id, "periksa", nama_berkas, "valid" if hasil["valid"] else "tidak valid")
    return hasil