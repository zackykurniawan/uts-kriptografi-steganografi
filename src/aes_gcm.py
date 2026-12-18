"""
02_aes_gcm.py — Enkripsi modern AES-GCM dengan library terverifikasi.

Memakai `cryptography` (pyca/cryptography) yang mengikat OpenSSL; TIDAK ada
implementasi AES buatan sendiri.

Bagian yang dibuktikan:
  1. Penjelasan konkret plaintext, ciphertext, kunci, dan nonce (ukuran + peran).
  2. Enkripsi/dekripsi AES-256-GCM dengan nonce acak 96-bit dan AAD.
  3. Uji negatif: kunci salah, ciphertext diubah, AAD diubah, data terpotong.
  4. Bahaya nonce reuse: dua plaintext dengan kunci+nonce sama dapat dibuka.
  5. Enkripsi berkas (CSV dummy) dan verifikasi keutuhan hasil dekripsi.
  6. Perbandingan throughput AES-128-GCM vs AES-256-GCM.

Keluaran: output/log_02_aes_gcm.txt, output/hasil_02_aes_gcm.json,
          bukti/02_kinerja_aes.png, output/data_nilai.enc
"""

from __future__ import annotations

import os
import secrets
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .common import (
    DATA, OUT, WARNA, Tee, atur_gaya_grafik, baca_teks, hexdump, sha256_hex,
    sidik_jari, simpan_json,
)

AAD = b"kelompok=3;layanan=akademik;versi=1"


# ------------------------------------------------------------------ utilitas
def acak(n: int) -> bytes:
    return secrets.token_bytes(n)


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def enkripsi(data: bytes, kunci: bytes, nonce: bytes, aad: bytes) -> bytes:
    return AESGCM(kunci).encrypt(nonce, data, aad)


def dekripsi(paket: bytes, kunci: bytes, nonce: bytes, aad: bytes) -> bytes:
    return AESGCM(kunci).decrypt(nonce, paket, aad)


def bungkus_berkas(nonce: bytes, ciphertext: bytes) -> bytes:
    """Format berkas: MAGIC(4) | VERSI(1) | panjang nonce(1) | nonce | ciphertext."""
    return b"AESG" + bytes([1, len(nonce)]) + nonce + ciphertext


def buka_berkas(blob: bytes) -> tuple[bytes, bytes]:
    if len(blob) < 6 + 12 + 16 or blob[:4] != b"AESG":
        raise ValueError("Berkas bukan format AESG yang dikenali.")
    versi, n_len = blob[4], blob[5]
    if versi != 1:
        raise ValueError(f"Versi berkas tidak didukung: {versi}")
    if n_len != 12 or len(blob) < 6 + n_len + 16:
        raise ValueError("Panjang nonce atau tag tidak valid.")
    return blob[6 : 6 + n_len], blob[6 + n_len :]


def uji_negatif(nama: str, fn, log: Tee) -> dict:
    """Menjalankan satu skenario serangan; lolos jika InvalidTag dilempar."""
    try:
        fn()
        log.tulis(f"  [GAGAL] {nama}: data tetap diterima (seharusnya ditolak!)")
        return {"skenario": nama, "ditolak": False}
    except InvalidTag:
        log.tulis(f"  [DITOLAK] {nama}: InvalidTag — integritas/autentikasi gagal")
        return {"skenario": nama, "ditolak": True, "pesan": "InvalidTag"}


def ukur_throughput(ukuran_kunci: int, data: bytes, ulangan: int = 25) -> float:
    kunci = os.urandom(ukuran_kunci)
    nonce = os.urandom(12)
    aead = AESGCM(kunci)
    aead.encrypt(nonce, data, AAD)  # pemanasan
    t0 = time.perf_counter()
    for _ in range(ulangan):
        nonce = os.urandom(12)
        aead.encrypt(nonce, data, AAD)
    dt = time.perf_counter() - t0
    # enkripsi + autentikasi; hasilkan MB/detik
    return (len(data) * ulangan) / dt / (1024 * 1024)


def grafik_kinerja(h1: float, h2: float, path) -> None:
    import matplotlib.pyplot as plt

    atur_gaya_grafik()
    fig, ax = plt.subplots(figsize=(7.2, 4.0))
    batang = ax.bar(["AES-128-GCM", "AES-256-GCM"], [h1, h2],
                    color=[WARNA["biru"], WARNA["oranye"]], width=0.55)
    for b, v in zip(batang, [h1, h2]):
        ax.text(b.get_x() + b.get_width() / 2, v + max(h1, h2) * 0.02,
                f"{v:.0f} MB/s", ha="center", fontweight="bold")
    ax.set_ylim(0, max(h1, h2) * 1.18)
    ax.set_ylabel("Throughput enkripsi (MB/detik)")
    ax.set_title("Kinerja AES-GCM (1 MB per operasi, mode perangkat lunak)")
    fig.savefig(path)
    plt.close(fig)


# --------------------------------------------------------------------- main
def main() -> None:
    log = Tee("log_02_aes_gcm.txt")
    log.judul("TAHAP 2 — ENKRIPSI MODERN AES-256-GCM")

    # 1) penjelasan komponen
    log.sub("1. Plaintext, ciphertext, kunci, dan nonce")
    pesan = baca_teks("pesan_rahasia.txt").encode("utf-8")
    kunci = os.urandom(32)
    nonce = os.urandom(12)
    log.tulis(f"Plaintext : {len(pesan)} byte — data asli yang dapat dibaca.")
    log.tulis(f"            \"{pesan.decode().splitlines()[0]}\"")
    log.tulis(f"Kunci     : {len(kunci)} byte (256 bit) — RAHASIA.")
    log.tulis(f"            Nilai tidak ditampilkan; sidik jari = {sidik_jari(kunci)}")
    log.tulis(f"Nonce     : {len(nonce)} byte (96 bit) = {nonce.hex()}")
    log.tulis("            Bukan rahasia, tetapi WAJIB unik untuk setiap enkripsi.")
    log.tulis(f"AAD       : {AAD!r} — data ikut diautentikasi, tidak dienkripsi.")

    # 2) enkripsi / dekripsi
    log.sub("2. Enkripsi dan dekripsi")
    t0 = time.perf_counter()
    paket = enkripsi(pesan, kunci, nonce, AAD)
    t_enc = (time.perf_counter() - t0) * 1000
    ciphertext, tag = paket[:-16], paket[-16:]
    log.tulis(f"Ciphertext: {len(ciphertext)} byte (sama panjang dengan plaintext)")
    log.tulis(hexdump(paket, maks_baris=5))
    log.tulis(f"Tag GCM   : {tag.hex()} ({len(tag)} byte)")
    log.tulis(f"Waktu     : {t_enc:.3f} ms")
    hasil = dekripsi(paket, kunci, nonce, AAD)
    log.tulis(f"Dekripsi benar? {hasil == pesan}  (SHA-256 plaintext {sha256_hex(pesan)[:16]}…)")

    # 3) uji negatif
    log.sub("3. Uji negatif — setiap perubahan harus ditolak")
    paket_rusak = bytearray(paket)
    paket_rusak[10] ^= 0x01
    aad_rusak = AAD.replace(b"versi=1", b"versi=2")
    nonce_salah = bytes([nonce[0] ^ 0xFF]) + nonce[1:]
    kunci_salah = bytes([kunci[0] ^ 0x01]) + kunci[1:]
    tag_rusak = paket[:-1] + bytes([paket[-1] ^ 0x80])

    uji = [
        uji_negatif("Kunci berbeda 1 bit", lambda: dekripsi(paket, kunci_salah, nonce, AAD), log),
        uji_negatif("Ciphertext diubah 1 bit", lambda: dekripsi(bytes(paket_rusak), kunci, nonce, AAD), log),
        uji_negatif("AAD diubah (versi=2)", lambda: dekripsi(paket, kunci, nonce, aad_rusak), log),
        uji_negatif("Nonce diubah", lambda: dekripsi(paket, kunci, nonce_salah, AAD), log),
        uji_negatif("Tag diubah 1 bit", lambda: dekripsi(tag_rusak, kunci, nonce, AAD), log),
        uji_negatif("Ciphertext terpotong", lambda: dekripsi(paket[:-20], kunci, nonce, AAD), log),
    ]

    # 4) nonce reuse
    log.sub("4. Bahaya memakai ulang nonce dengan kunci yang sama")
    p1 = b"TRANSFER: Rp1.000.000 ke rekening 111-222 (dummy)"
    p2 = b"TRANSFER: Rp9.999.999 ke rekening 999-888 (dummy)"
    n_sama = os.urandom(12)
    kunci_demo = AESGCM.generate_key(bit_length=256)  # Terpisah dari kunci normal.
    c1 = enkripsi(p1, kunci_demo, n_sama, None)
    c2 = enkripsi(p2, kunci_demo, n_sama, None)
    log.tulis(f"P1 = {p1.decode()}")
    log.tulis(f"P2 = {p2.decode()}")
    log.tulis(f"Nonce sama dipakai dua kali dengan kunci demo terpisah: {n_sama.hex()}")
    x = xor(c1[:-16], c2[:-16])
    xp = xor(p1, p2)
    log.tulis(f"C1 XOR C2 = {x.hex()[:64]}…")
    log.tulis(f"P1 XOR P2 = {xp.hex()[:64]}…")
    log.tulis(f"Keduanya identik? {x == xp}")
    pulih = xor(x, p1)
    log.tulis(f"Jika P1 diketahui, P2 dapat dipulihkan: {pulih.decode()!r}")
    log.tulis(f"P2 pulih sempurna? {pulih[: len(p2)] == p2}")
    log.tulis("Kesimpulan: GCM bukan 'nonce-misuse resistant'. Nonce 96-bit acak")
    log.tulis("atau penghitung unik wajib dijamin oleh pemanggil.")

    # 5) enkripsi berkas
    log.sub("5. Enkripsi berkas CSV dummy")
    asli = (DATA / "data_nilai_dummy.csv").read_bytes()
    n_f = os.urandom(12)
    blob = bungkus_berkas(n_f, enkripsi(asli, kunci, n_f, AAD))
    tujuan = OUT / "data_nilai.enc"
    tujuan.write_bytes(blob)
    log.tulis(f"Berkas asli : {len(asli)} byte, SHA-256 {sha256_hex(asli)[:24]}…")
    log.tulis(f"Berkas .enc : {len(blob)} byte (header 6 + nonce 12 + ciphertext+tag)")
    n_baca, c_baca = buka_berkas(tujuan.read_bytes())
    kembali = dekripsi(c_baca, kunci, n_baca, AAD)
    log.tulis(f"Dekripsi berkas benar? {kembali == asli} "
              f"(SHA-256 {sha256_hex(kembali)[:24]}…)")

    # 6) kinerja
    log.sub("6. Perbandingan throughput AES-128-GCM vs AES-256-GCM")
    data_1mb = os.urandom(1024 * 1024)
    h128 = ukur_throughput(16, data_1mb)
    h256 = ukur_throughput(32, data_1mb)
    log.tulis(f"  AES-128-GCM : {h128:8.1f} MB/detik")
    log.tulis(f"  AES-256-GCM : {h256:8.1f} MB/detik")
    log.tulis(f"  Selisih     : {abs(h128 - h256) / max(h128, h256) * 100:.1f}% "
              f"(praktis setara; keamanan 256-bit lebih tinggi)")
    grafik_kinerja(h128, h256, OUT.parent / "bukti" / "02_kinerja_aes.png")

    simpan_json("hasil_02_aes_gcm.json", {
        "panjang_plaintext": len(pesan),
        "dekripsi_identik": hasil == pesan,
        "panjang_kunci": len(kunci) * 8,
        "panjang_nonce": len(nonce) * 8,
        "panjang_ciphertext": len(ciphertext),
        "panjang_tag": len(tag),
        "sidik_jari_kunci": sidik_jari(kunci),
        "nonce_hex": nonce.hex(),
        "tag_hex": tag.hex(),
        "sha256_plaintext": sha256_hex(pesan),
        "waktu_enkripsi_ms": round(t_enc, 3),
        "uji_negatif": uji,
        "nonce_reuse": {
            "terbukti_xor_sama": bool(x == xp),
            "p2_terpulihkan": bool(pulih[: len(p2)] == p2),
            "p2_pulih": pulih[: len(p2)].decode(errors="replace"),
        },
        "berkas": {"asli_byte": len(asli), "terenkripsi_byte": len(blob),
                   "dekripsi_identik": bool(kembali == asli)},
        "throughput_aes128_mbps": round(h128, 1),
        "throughput_aes256_mbps": round(h256, 1),
    })
    log.tulis("\n[GRAFIK] bukti/02_kinerja_aes.png")
    log.tulis("Catatan: data_nilai.enc adalah artefak demo satu sesi; kunci acak tidak disimpan.")
    log.tutup()
    if not (hasil == pesan and kembali == asli and all(u["ditolak"] for u in uji)
            and x == xp and pulih[:len(p2)] == p2):
        raise RuntimeError("Eksperimen AES-GCM tidak memenuhi pemeriksaan.")


if __name__ == "__main__":
    main()
