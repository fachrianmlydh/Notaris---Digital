"""Notaris Digital - antarmuka Streamlit.

Jalankan dari folder proyek:  streamlit run app.py
"""
import streamlit as st

import auth
import crypto_utils as kripto
import db
import layanan

st.set_page_config(page_title="Notaris Digital", page_icon="🔏")
db.init_db()

if "user" not in st.session_state:
    st.session_state.user = None  # None = belum login


# ---------------------------------------------------------------- Masuk / Daftar
def halaman_masuk():
    st.title("🔏 Notaris Digital")
    st.write(
        "Pastikan sebuah dokumen asli dan belum diubah. "
        "Pembuat menandatangani dokumen, Verifikator memeriksanya."
    )
    tab_masuk, tab_daftar = st.tabs(["Masuk", "Daftar"])

    with tab_masuk:
        with st.form("form_masuk"):
            username = st.text_input("Nama pengguna", key="masuk_user")
            password = st.text_input("Kata sandi", type="password", key="masuk_pass")
            kirim = st.form_submit_button("Masuk")
        if kirim:
            try:
                st.session_state.user = auth.login(username, password)
                st.rerun()
            except auth.AuthError as e:
                st.error(str(e))

    with tab_daftar:
        with st.form("form_daftar"):
            username = st.text_input("Nama pengguna", key="daftar_user")
            password = st.text_input("Kata sandi (minimal 8 karakter)", type="password", key="daftar_pass")
            peran = st.selectbox("Peran", ["Pembuat", "Verifikator"], key="daftar_peran")
            kirim = st.form_submit_button("Buat akun")
        st.caption("Akun Pembuat otomatis mendapat sepasang kunci RSA-2048. "
                   "Kunci privat disimpan terenkripsi dengan kata sandimu.")
        if kirim:
            try:
                with st.spinner("Membuat akun dan kunci RSA..."):
                    auth.daftar(username, password, peran.lower())
                st.success("Akun dibuat. Silakan masuk lewat tab Masuk.")
            except auth.AuthError as e:
                st.error(str(e))


# ---------------------------------------------------------------- Halaman Pembuat
def beranda_pembuat(user):
    st.header(f"Halo, {user['username']}")
    st.write("Daftarkan dokumen dengan menandatanganinya. "
             "Verifikator kemudian bisa memeriksa keasliannya.")
    jumlah = db.ambil_satu("SELECT COUNT(*) AS n FROM documents WHERE creator_id = ?", (user["id"],))["n"]
    pem = db.ambil_satu("SELECT public_key_pem FROM users WHERE id = ?", (user["id"],))["public_key_pem"]
    sidik = kripto.hash_dokumen(pem).hex()[:16]
    c1, c2 = st.columns(2)
    c1.metric("Dokumen ditandatangani", jumlah)
    c2.write("**Sidik jari kunci publik RSA-2048**")
    c2.code(" ".join(sidik[i:i + 4] for i in range(0, 16, 4)))
    st.caption("Kunci privatmu tersimpan terenkripsi dan hanya terbuka dengan kata sandimu.")


def tandatangani(user):
    st.header("Tandatangani dokumen")
    with st.form("form_ttd"):
        berkas = st.file_uploader("Berkas dokumen", key="ttd_berkas")
        password = st.text_input("Kata sandi (untuk membuka kunci privat)", type="password", key="ttd_pass")
        kirim = st.form_submit_button("Tandatangani")
    if not kirim:
        return
    if berkas is None:
        st.warning("Pilih berkas dulu.")
        return
    try:
        hasil = layanan.tandatangani_dokumen(user["id"], berkas.name, berkas.getvalue(), password)
    except kripto.KataSandiSalah as e:
        st.error(str(e))
    except (ValueError, layanan.AksesDitolak) as e:
        st.error(str(e))
    else:
        st.success("Dokumen terdaftar dan ditandatangani.")
        st.write("**Berkas:**", berkas.name)
        st.write("**Sidik jari (SHA-256):**")
        st.code(hasil["sha256"])
        st.write("**Tanda tangan (RSA-PSS, 64 karakter pertama):**")
        st.code(hasil["signature"].hex()[:64] + "...")
        st.write("**Waktu:**", hasil["signed_at"])


def riwayat(user):
    st.header("Riwayat tanda tangan")
    baris = db.ambil_semua(
        "SELECT filename, sha256, signed_at FROM documents WHERE creator_id = ? ORDER BY id DESC",
        (user["id"],),
    )
    if not baris:
        st.info("Belum ada dokumen yang ditandatangani.")
        return
    st.dataframe(
        [{"Berkas": b["filename"], "Sidik jari (SHA-256)": b["sha256"][:16] + "...", "Waktu": b["signed_at"]}
         for b in baris],
    )


# ---------------------------------------------------------------- Halaman Verifikator
def beranda_verifikator(user):
    st.header(f"Halo, {user['username']}")
    st.write("Periksa apakah sebuah dokumen sama persis dengan yang pernah ditandatangani Pembuat.")
    st.markdown(
        "**Cara memeriksa**\n"
        "1. Pilih berkas yang ingin diperiksa.\n"
        "2. Sistem menghitung sidik jari berkas dan mengecek tanda tangannya.\n"
        "3. Hasilnya Valid atau Tidak valid."
    )
    st.caption("Sistem hanya bisa memeriksa dokumen yang sudah didaftarkan Pembuat. "
               "Dokumen yang belum terdaftar atau sudah diubah dinyatakan Tidak valid.")


def periksa(user):
    st.header("Periksa dokumen")
    berkas = st.file_uploader("Berkas yang ingin diperiksa", key="periksa_berkas")
    if st.button("Periksa", key="periksa_tombol"):
        if berkas is None:
            st.warning("Pilih berkas dulu.")
            return
        hasil = layanan.periksa_dokumen(user["id"], berkas.name, berkas.getvalue())
        if hasil["valid"]:
            st.success(f"VALID. Ditandatangani oleh {hasil['pembuat']} pada {hasil['waktu']}.")
        else:
            st.error(f"TIDAK VALID. {hasil['alasan']}")
        st.write("**Sidik jari berkas ini (SHA-256):**")
        st.code(hasil["sha256"])


# ---------------------------------------------------------------- Log (kedua peran)
def log_aktivitas(user):
    st.header("Log aktivitas")
    baris = db.ambil_semua(
        "SELECT waktu, aksi, detail, hasil FROM activity_log WHERE user_id = ? ORDER BY id DESC LIMIT 100",
        (user["id"],),
    )
    if not baris:
        st.info("Belum ada aktivitas.")
        return
    st.dataframe(
        [{"Waktu": b["waktu"], "Aksi": b["aksi"], "Detail": b["detail"], "Hasil": b["hasil"]} for b in baris],
    )


MENU = {
    "pembuat": {
        "Beranda": beranda_pembuat,
        "Tandatangani dokumen": tandatangani,
        "Riwayat": riwayat,
        "Log aktivitas": log_aktivitas,
    },
    "verifikator": {
        "Beranda": beranda_verifikator,
        "Periksa dokumen": periksa,
        "Log aktivitas": log_aktivitas,
    },
}

# ---------------------------------------------------------------- Program utama
user = st.session_state.user
if user is None:
    halaman_masuk()
    st.stop()

with st.sidebar:
    st.write(f"**{user['username']}** ({user['role']})")
    pilihan = st.radio("Menu", list(MENU[user["role"]]), key="menu")
    if st.button("Keluar"):
        st.session_state.user = None
        st.session_state.pop("menu", None)
        st.rerun()

MENU[user["role"]][pilihan](user)