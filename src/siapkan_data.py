"""
00_siapkan_data.py — Membuat seluruh DATA DUMMY yang dipakai proyek.

Tidak ada data pribadi, kata sandi, atau OTP asli. Semua isi dibuat-buat
untuk keperluan latihan di lab.

Menghasilkan:
  data/dokumen_layanan.txt  : teks panjang (korpus) untuk uji Vigenere
  data/pesan_rahasia.txt    : pesan dummy yang dilindungi
  data/data_nilai_dummy.csv : data tabular dummy (nilai mahasiswa fiktif)
  gambar/citra_asli.png     : citra sampul (cover) dummy untuk steganografi
"""

from __future__ import annotations

import random
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw, ImageFilter

from .common import DATA, GAMBAR, Tee

# --------------------------------------------------------------- korpus teks
KALIMAT = [
    "Layanan akademik kampus kini terhubung melalui satu portal tunggal yang dapat diakses dari mana saja.",
    "Mahasiswa mengunggah berkas tugas, melihat jadwal kuliah, dan memeriksa nilai melalui sistem informasi akademik.",
    "Dosen pengampu membuka kelas, membagikan materi, dan memberikan umpan balik atas pekerjaan mahasiswa.",
    "Bagian keuangan mengirim tagihan, menerima pembayaran, dan menerbitkan kuitansi digital secara berkala.",
    "Perpustakaan mencatat peminjaman buku, memperpanjang masa pinjam, serta mengingatkan tenggat pengembalian.",
    "Unit teknologi informasi memelihara server, jaringan, dan basis data yang menopang seluruh layanan tersebut.",
    "Setiap permintaan dari peramban menuju server melewati jaringan publik yang tidak sepenuhnya tepercaya.",
    "Penyadap dapat merekam lalu lintas data, mengubah isi pesan, atau memalsukan identitas pengirim.",
    "Karena itu kerahasiaan, integritas, dan autentikasi menjadi tiga kebutuhan pokok yang harus dipenuhi.",
    "Kerahasiaan menjaga agar isi dokumen hanya terbaca oleh pihak yang berhak menerimanya.",
    "Integritas memastikan bahwa pesan yang diterima sama persis dengan pesan yang dikirim, tanpa perubahan sekecil apa pun.",
    "Autentikasi membuktikan bahwa pengirim benar-benar pihak yang diklaim dan pesan berasal dari sumber yang sah.",
    "Ancaman harvest now decrypt later berarti penyerang menyalin data terenkripsi hari ini untuk dibuka di masa depan.",
    "Data nilai, hasil penelitian, dan dokumen layanan kampus sering harus dirahasiakan bertahun-tahun.",
    "Kemajuan komputer kuantum menuntut perencanaan migrasi ke kriptografi pascakuantum sejak sekarang.",
    "Kata sandi yang lemah dapat ditebak dengan serangan kamus, sehingga perlu diturunkan menjadi kunci yang kuat.",
    "Fungsi derivasi kunci memperlambat penyerang karena setiap tebakan membutuhkan waktu komputasi yang besar.",
    "Garam acak memastikan dua kata sandi yang sama tetap menghasilkan kunci yang berbeda.",
    "Kode autentikasi pesan berbasis hash mendeteksi setiap perubahan isi maupun header paket.",
    "Perbandingan waktu konstan mencegah penyerang menebak nilai autentikasi melalui perbedaan waktu respons.",
    "Enkripsi modern dengan mode galois menyatukan kerahasiaan dan integritas dalam satu operasi.",
    "Nonce tidak boleh dipakai ulang dengan kunci yang sama karena dapat membocorkan hubungan antar plaintext.",
    "Cipher klasik seperti vigenere mudah dipecahkan karena pola frekuensi huruf masih tampak jelas.",
    "Analisis frekuensi membandingkan sebaran huruf ciphertext dengan sebaran huruf bahasa aslinya.",
    "Indeks kebetulan mengukur kerataan sebaran huruf dan membantu menebak panjang kunci.",
    "Uji chi square menghitung seberapa jauh sebaran pengamatan menyimpang dari sebaran yang diharapkan.",
    "Steganografi menyembunyikan keberadaan pesan, bukan hanya isinya, di dalam media sampul.",
    "Metode least significant bit mengganti bit paling rendah pada setiap kanal warna citra.",
    "Mata manusia sulit melihat perubahan satu tingkat warna, sehingga citra tampak sama seperti aslinya.",
    "Nisbah puncak sinyal terhadap derau mengukur mutu citra hasil penyisipan pesan.",
    "Kompresi jpeg bersifat lossy dan menghapus detail halus, termasuk bit pesan yang disisipkan.",
    "Perubahan ukuran citra juga menggeser posisi bit sehingga pesan hasil ekstraksi rusak.",
    "Uji histogram dan chi square dapat mendeteksi kejanggalan sebaran nilai piksel akibat penyisipan.",
    "Manajemen kunci mencakup pembuatan, penyimpanan, distribusi, pemakaian, rotasi, dan penghancuran kunci.",
    "Kunci sebaiknya disimpan di tempat terpisah dari data terenkripsi dan tidak pernah ditulis di dalam kode.",
    "Rotasi kunci membatasi dampak kebocoran dan memenuhi kebijakan keamanan organisasi.",
    "Standar pascakuantum yang dirilis nist pada tahun dua ribu dua puluh empat menjadi acuan migrasi global.",
    "Autentikasi tanpa kata sandi berbasis passkey memakai kunci publik dan kunci privat di perangkat pengguna.",
    "Kunci privat tetap berada di perangkat dan tidak pernah dikirim ke server, sehingga pencurian kata sandi menjadi sia-sia.",
    "Seluruh pengujian pada proyek ini menggunakan data dummy milik kelompok sendiri di lingkungan laboratorium.",
]


def buat_korpus() -> str:
    """Menyusun korpus ±4.000 huruf dengan urutan kalimat diacak (tetap)."""
    rnd = random.Random(2026)
    kalimat = KALIMAT[:]
    rnd.shuffle(kalimat)
    bagian = []
    for i in range(0, len(kalimat), 6):
        bagian.append(" ".join(kalimat[i : i + 6]))
    teks = "\n\n".join(bagian)
    # pastikan panjang cukup untuk analisis statistik
    while len(teks) < 4200:
        rnd.shuffle(kalimat)
        teks += "\n\n" + " ".join(kalimat[:6])
    return teks


# ------------------------------------------------------------- citra sampul
def buat_citra_sampul(lebar: int = 900, tinggi: int = 600) -> Image.Image:
    """Membuat citra pemandangan dummy (gradasi langit, gunung, danau, rumput).

    Citra ini berfungsi sebagai media sampul. Tekstur halus sengaja ditambahkan
    agar histogramnya menyerupai foto asli (banyak nilai piksel unik).
    """
    rnd = np.random.default_rng(42)
    y, x = np.mgrid[0:tinggi, 0:lebar].astype(np.float32)
    yn = y / tinggi
    xn = x / lebar

    # langit: gradasi biru tua -> jingga muda
    langit = np.zeros((tinggi, lebar, 3), np.float32)
    langit[..., 0] = 40 + 200 * yn ** 1.4            # R
    langit[..., 1] = 90 + 140 * yn ** 1.2            # G
    langit[..., 2] = 160 + 60 * (1 - yn)             # B

    # matahari dengan pendar
    cx, cy, r = 0.74 * lebar, 0.26 * tinggi, 46
    jarak = np.sqrt((x - cx) ** 2 + (y - cy) ** 2)
    pendar = np.clip(1 - jarak / (r * 6), 0, 1) ** 2
    for i, kekuatan in enumerate((1.0, 0.85, 0.6)):
        langit[..., i] = np.clip(langit[..., i] + 90 * pendar * kekuatan, 0, 255)
    langit[jarak < r] = [255, 244, 214]

    # lapisan gunung (tiga lapis, makin dekat makin gelap)
    gunung = langit.copy()
    for lapis, (dasar, tinggi_puncak, warna) in enumerate([
        (0.62, 0.30, (86, 104, 120)),
        (0.70, 0.22, (64, 82, 78)),
        (0.79, 0.16, (46, 66, 52)),
    ]):
        profil = np.zeros(lebar, np.float32)
        xs = np.arange(lebar, dtype=np.float32) / lebar
        for k in range(5):
            amp = rnd.uniform(0.35, 1.0) * tinggi_puncak
            fasa = rnd.uniform(0, 6.28)
            freq = rnd.uniform(1.2, 4.5) * (2.4 ** k) / 12
            profil += amp * np.sin(freq * xs * 2 * np.pi + fasa) / (k + 1.6)
        profil = tinggi * (dasar - np.abs(profil) / max(tinggi_puncak, 1e-6) * tinggi_puncak)
        for kol in range(lebar):
            batas = int(np.clip(profil[kol], 0, tinggi - 1))
            r_, g_, b_ = warna
            gunung[batas:, kol, 0] = np.minimum(gunung[batas:, kol, 0], r_ + lapis * 6)
            gunung[batas:, kol, 1] = np.minimum(gunung[batas:, kol, 1], g_ + lapis * 6)
            gunung[batas:, kol, 2] = np.minimum(gunung[batas:, kol, 2], b_ + lapis * 6)

    # danau: memantulkan langit bagian bawah
    citra = gunung.copy()
    batas_danau = int(0.80 * tinggi)
    for baris_ in range(batas_danau, tinggi):
        sumber = 2 * batas_danau - baris_
        sumber = int(np.clip(sumber, 0, tinggi - 1))
        citra[baris_] = citra[sumber] * 0.72 + np.array([10, 18, 26], np.float32)
        # riak air
        riak = 6 * np.sin(baris_ * 0.35 + x[baris_] * 0.025) * np.exp(-(baris_ - batas_danau) / 40)
        citra[baris_] += riak[..., None]

    # rumput pada tepi bawah
    tepi = (tinggi * 0.9 + 12 * np.sin(xs * 18)).astype(int)
    for kol in range(lebar):
        citra[tepi[kol]:, kol] = citra[tepi[kol]:, kol] * 0.35 + np.array([24, 48, 22])

    # tekstur halus khas foto (derau sensor)
    derau = rnd.normal(0, 2.2, (tinggi, lebar, 1))
    citra = np.clip(citra + derau, 0, 255)

    img = Image.fromarray(citra.astype(np.uint8), "RGB")
    img = img.filter(ImageFilter.GaussianBlur(0.6))

    # tambahkan beberapa detail kecil (burung, perahu) agar histogram kaya
    d = ImageDraw.Draw(img)
    d.ellipse((150, 118, 162, 124), fill=(45, 45, 45))
    d.ellipse((168, 112, 178, 118), fill=(45, 45, 45))
    d.ellipse((185, 122, 196, 128), fill=(45, 45, 45))
    d.polygon([(640, 508), (700, 508), (692, 516), (648, 516)], fill=(58, 42, 30))
    d.line((668, 508, 668, 486), fill=(58, 42, 30), width=2)
    d.polygon([(668, 486), (686, 498), (668, 504)], fill=(238, 232, 220))
    return img


def main() -> None:
    log = Tee("log_00_data.txt")
    log.judul("TAHAP 0 — PENYIAPAN DATA DUMMY")

    korpus = buat_korpus()
    p = DATA / "dokumen_layanan.txt"
    p.write_text(korpus, encoding="utf-8")
    log.tulis(f"[OK] Korpus Vigenere : {p.name} ({len(korpus)} karakter, "
              f"{sum(c.isalpha() for c in korpus)} huruf)")

    pesan = (
        "PESAN DUMMY KELOMPOK 3 — RAHASIA LATIHAN\n"
        "=========================================\n"
        "Nilai Ujian Akhir Semester mata kuliah Kriptografi: 87 (delapan puluh tujuh).\n"
        "Jadwal sidang proyek: Jumat, 18 Desember 2026, pukul 09.00 WIB, Ruang Lab Jaringan 2.\n"
        "Kode undangan presentasi: KAMPUS-2026-AMAN (hanya contoh, bukan kode asli).\n"
        "Catatan: seluruh isi pesan ini fiktif dan dibuat hanya untuk latihan steganografi.\n"
    )
    (DATA / "pesan_rahasia.txt").write_text(pesan, encoding="utf-8")
    log.tulis(f"[OK] Pesan dummy    : pesan_rahasia.txt ({len(pesan.encode('utf-8'))} byte)")

    csv = "nim,nama,tugas,uts,uas,nilai_akhir\n"
    for i, (nim, nama, t, uts, uas) in enumerate([
        ("111111111111", "Anggrek", 92, 85, 88), ("222222222222", "Mawar", 88, 79, 84),
        ("333333333333", "Melati", 90, 82, 86), ("444444444444", "Tulip", 85, 80, 83),
        ("555555555555", "Kenanga", 78, 74, 80), ("666666666666", "Kamboja", 95, 90, 93),
        ("777777777777", "Dahlia", 70, 68, 75), ("888888888888", "Teratai", 83, 81, 85),
    ], 1):
        na = round(0.3 * t + 0.3 * uts + 0.4 * uas, 1)
        csv += f"{nim},{nama},{t},{uts},{uas},{na}\n"
    (DATA / "data_nilai_dummy.csv").write_bytes(csv.replace("\n", "\r\n").encode("utf-8"))
    log.tulis(f"[OK] Data tabular   : data_nilai_dummy.csv ({len(csv.splitlines()) - 1} baris data)")

    img = buat_citra_sampul()
    tujuan = GAMBAR / "citra_asli.png"
    img.save(tujuan)
    arr = np.asarray(img)
    log.tulis(f"[OK] Citra sampul   : citra_asli.png {img.width}x{img.height}, "
              f"{arr.size // 1024} KiB, nilai piksel unik = {len(np.unique(arr))}")

    log.tulis("\nSemua data dummy siap dipakai tahap berikutnya.")
    log.tutup()


if __name__ == "__main__":
    main()
