"""
04_kunci_hmac.py — Manajemen kunci (PBKDF2 + salt) dan integritas pesan (HMAC).

Skema: Encrypt-then-MAC
  kunci_master = PBKDF2-HMAC-SHA256(sandi, salt, 600.000 iterasi, 64 byte)
  kunci_enkripsi = 32 byte pertama, kunci_mac = 32 byte kedua
  ciphertext = AES-256-CBC(kunci_enkripsi, IV acak, PKCS#7)
  tag        = HMAC-SHA256(kunci_mac, JSON kanonik seluruh field kecuali tag)

Bagian yang dibuktikan:
  1. Derivasi kunci dari kata sandi dengan salt acak (sandi tidak ditulis di kode).
  2. Paket terenkripsi + autentikasi, dekripsi normal berhasil.
  3. Pengujian manipulasi ciphertext, salt, IV, tag, seluruh metadata, sandi dan KDF.
  4. Rotasi kunci: paket lama dibuka lalu dienkripsi ulang dengan salt/kunci baru.
  5. Pemeriksaan diagnostik kunci demo tidak ditemukan dalam source code.
  6. Perbandingan biaya PBKDF2 (beberapa jumlah iterasi) dan Argon2id.

Keluaran: output/log_04_kunci_hmac.txt, output/hasil_04_kunci_hmac.json,
          output/paket_pesan.json, data/kunci_meta.json, bukti/04_pbkdf2.png
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import time
from datetime import datetime, timedelta, timezone
import re

from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .common import (
    DATA, KODE_DIR, OUT, WARNA, Tee, ambil_frasa, atur_gaya_grafik, baca_teks,
    simpan_json, sidik_jari, frasa_acak,
)

ITERASI = 600_000
KONTEKS = b"layanan=nilai-akademik;kelompok=3;versi=1"
FORMAT = "PKG2"
ITERASI_MIN = ITERASI
ITERASI_MAX = 1_200_000
MAX_CT_BYTES = 8 * 1024 * 1024
KDF = "PBKDF2-HMAC-SHA256"
CIPHER = "AES-256-CBC"
MAC = "HMAC-SHA256"
FIELDS = frozenset({"format", "kdf", "iterasi", "cipher", "mac", "konteks",
                    "kid", "salt", "iv", "ciphertext", "tag", "dibuat"})


class IntegritasGagal(Exception):
    pass


# ------------------------------------------------------------------- KDF
def turunkan_kunci(sandi: str, salt: bytes, iterasi: int = ITERASI) -> tuple[bytes, bytes]:
    dk = hashlib.pbkdf2_hmac("sha256", sandi.encode("utf-8"), salt, iterasi, dklen=64)
    return dk[:32], dk[32:]


# --------------------------------------------------------------- paket
def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(teks: str) -> bytes:
    return base64.b64decode(teks.encode("ascii"), validate=True)


def _data_mac(paket: dict) -> bytes:
    """Representasi kanonik, mencakup seluruh metadata dan ciphertext selain tag."""
    return json.dumps({k: v for k, v in paket.items() if k != "tag"},
                      sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def _cek_iterasi(iterasi: int) -> None:
    # Validasi SEBELUM PBKDF2. bool bukan int yang sah untuk parameter paket.
    if type(iterasi) is not int or not ITERASI_MIN <= iterasi <= ITERASI_MAX:
        raise IntegritasGagal("Parameter iterasi tidak sah atau di luar kebijakan.")


def _cek_b64(teks: str, *, panjang: int | None = None, maksimum: int | None = None) -> bytes:
    if not isinstance(teks, str):
        raise IntegritasGagal("Field base64 bukan string.")
    if maksimum is not None and len(teks) > ((maksimum + 2) // 3) * 4:
        raise IntegritasGagal("Ukuran field melebihi batas.")
    if panjang is not None and len(teks) != ((panjang + 2) // 3) * 4:
        raise IntegritasGagal("Panjang field tidak sah.")
    try:
        data = _unb64(teks)
    except (ValueError, TypeError, UnicodeError) as exc:
        raise IntegritasGagal("Encoding base64 tidak sah.") from exc
    if _b64(data) != teks or (panjang is not None and len(data) != panjang):
        raise IntegritasGagal("Field base64 tidak kanonik atau panjang salah.")
    if maksimum is not None and len(data) > maksimum:
        raise IntegritasGagal("Ukuran field melebihi batas.")
    return data


def enkripsi_paket(pesan: bytes, sandi: str, iterasi: int = ITERASI) -> dict:
    _cek_iterasi(iterasi)
    if not isinstance(pesan, bytes) or len(pesan) >= MAX_CT_BYTES:
        raise ValueError("Pesan harus bytes dan lebih kecil dari 8 MiB.")
    if not isinstance(sandi, str) or not sandi:
        raise ValueError("Frasa sandi harus string tak kosong.")
    salt, iv = os.urandom(16), os.urandom(16)
    k_enc, k_mac = turunkan_kunci(sandi, salt, iterasi)
    padder = padding.PKCS7(128).padder()
    data = padder.update(pesan) + padder.finalize()
    enc = Cipher(algorithms.AES(k_enc), modes.CBC(iv)).encryptor()
    ct = enc.update(data) + enc.finalize()
    paket = {
        "format": FORMAT, "kdf": KDF, "iterasi": iterasi,
        "cipher": CIPHER, "mac": MAC, "konteks": KONTEKS.decode(),
        "kid": sidik_jari(k_enc), "salt": _b64(salt), "iv": _b64(iv),
        "ciphertext": _b64(ct),
        "dibuat": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }
    paket["tag"] = _b64(hmac.new(k_mac, _data_mac(paket), hashlib.sha256).digest())
    return paket


def buka_paket(paket: dict, sandi: str) -> bytes:
    if type(paket) is not dict or set(paket) != FIELDS:
        raise IntegritasGagal("Field paket tidak sesuai skema.")
    for nama, nilai in {"format": FORMAT, "kdf": KDF, "cipher": CIPHER,
                        "mac": MAC, "konteks": KONTEKS.decode()}.items():
        if paket[nama] != nilai:
            raise IntegritasGagal(f"Metadata {nama} tidak sesuai kebijakan.")
    iterasi = paket["iterasi"]
    _cek_iterasi(iterasi)
    if not isinstance(sandi, str) or not sandi:
        raise IntegritasGagal("Frasa sandi tidak sah.")
    if not isinstance(paket["kid"], str) or not re.fullmatch(r"[0-9a-f]{16}", paket["kid"]):
        raise IntegritasGagal("ID kunci tidak sah.")
    try:
        waktu = datetime.fromisoformat(paket["dibuat"])
        if waktu.tzinfo is None or waktu.isoformat(timespec="seconds") != paket["dibuat"]:
            raise ValueError("timestamp tidak kanonik")
    except (ValueError, TypeError) as exc:
        raise IntegritasGagal("Timestamp tidak sah.") from exc
    salt = _cek_b64(paket["salt"], panjang=16)
    iv = _cek_b64(paket["iv"], panjang=16)
    ct = _cek_b64(paket["ciphertext"], maksimum=MAX_CT_BYTES)
    tag = _cek_b64(paket["tag"], panjang=32)
    if not ct or len(ct) % 16:
        raise IntegritasGagal("Ciphertext CBC memiliki panjang tidak sah.")
    k_enc, k_mac = turunkan_kunci(sandi, salt, iterasi)

    # Autentikasi seluruh paket sebelum membuka ciphertext.
    tag_harap = hmac.new(k_mac, _data_mac(paket), hashlib.sha256).digest()
    if not hmac.compare_digest(tag_harap, tag):
        raise IntegritasGagal("HMAC tidak cocok — pesan/metadata berubah atau sandi salah.")
    if not hmac.compare_digest(paket["kid"], sidik_jari(k_enc)):
        raise IntegritasGagal("ID kunci tidak cocok.")
    try:
        dec = Cipher(algorithms.AES(k_enc), modes.CBC(iv)).decryptor()
        data = dec.update(ct) + dec.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        return unpadder.update(data) + unpadder.finalize()
    except ValueError as exc:
        raise IntegritasGagal("Paket tidak dapat didekripsi.") from exc


def rotasi_paket(paket: dict, sandi_lama: str, sandi_baru: str) -> dict:
    """Simulasi rotasi: sandi baru independen; paket baru memuat salt/IV baru."""
    if sandi_lama == sandi_baru:
        raise ValueError("Gunakan frasa sandi baru yang independen.")
    return enkripsi_paket(buka_paket(paket, sandi_lama), sandi_baru, paket["iterasi"])


def coba(nama: str, fn, log: Tee) -> dict:
    try:
        fn()
        log.tulis(f"  [GAGAL] {nama:38s} → pesan tetap diterima (SEHARUSNYA DITOLAK)")
        return {"skenario": nama, "ditolak": False, "alasan": None}
    except IntegritasGagal as e:
        log.tulis(f"  [DITOLAK] {nama:36s} → {e}")
        return {"skenario": nama, "ditolak": True, "alasan": str(e)}


def grafik_pbkdf2(hasil: list[dict], path) -> None:
    import matplotlib.pyplot as plt

    atur_gaya_grafik()
    it = [h["iterasi"] for h in hasil]
    dt = [h["ms"] for h in hasil]
    fig, ax = plt.subplots(figsize=(8, 4))
    warna = [WARNA["merah"] if h["iterasi"] == ITERASI else WARNA["biru"] for h in hasil]
    b = ax.bar([f"{v // 1000}k" for v in it], dt, color=warna, width=0.55)
    for bar, d in zip(b, dt):
        ax.text(bar.get_x() + bar.get_width() / 2, d + 8, f"{d:.0f} ms",
                ha="center", fontsize=9, fontweight="bold")
    ax.set_xlabel("Jumlah iterasi PBKDF2-HMAC-SHA256")
    ax.set_ylabel("Waktu derivasi (ms)")
    ax.set_title("Biaya PBKDF2 per tebakan sandi (merah = 600k, rekomendasi OWASP)")
    fig.savefig(path)
    plt.close(fig)


# --------------------------------------------------------------------- main
def main() -> None:
    log = Tee("log_04_kunci_hmac.txt")
    log.judul("TAHAP 4 — MANAJEMEN KUNCI (PBKDF2) DAN INTEGRITAS PESAN (HMAC)")

    sandi = ambil_frasa()
    sumber = "variabel lingkungan PROYEK_KRIPTO_PASSPHRASE" if os.environ.get(
        "PROYEK_KRIPTO_PASSPHRASE") else "frasa dummy acak sesi ini (tidak disimpan)"
    log.sub("1. Kata sandi dan derivasi kunci")
    log.tulis(f"Sumber sandi : {sumber}")
    log.tulis(f"Nilai sandi  : TIDAK ditampilkan (panjang {len(sandi)} karakter)")
    salt = os.urandom(16)
    t0 = time.perf_counter()
    k_enc, k_mac = turunkan_kunci(sandi, salt, ITERASI)
    waktu = (time.perf_counter() - t0) * 1000
    log.tulis(f"KDF          : PBKDF2-HMAC-SHA256, {ITERASI:,} iterasi, salt 16 byte")
    log.tulis(f"Salt (acak)  : {salt.hex()}")
    log.tulis(f"Panjang kunci: 64 byte → 32 byte enkripsi + 32 byte MAC")
    log.tulis(f"ID kunci     : {sidik_jari(k_enc)} (fingerprint, bukan kunci)")
    log.tulis(f"Waktu derivasi: {waktu:.1f} ms")

    log.tulis("\nSalt berbeda → kunci berbeda walau sandi sama:")
    salt2 = os.urandom(16)
    k2, _ = turunkan_kunci(sandi, salt2)
    log.tulis(f"  salt A = {salt.hex()[:16]}… → kid {sidik_jari(k_enc)}")
    log.tulis(f"  salt B = {salt2.hex()[:16]}… → kid {sidik_jari(k2)}")

    # 2) enkripsi normal
    log.sub("2. Enkripsi paket dan dekripsi normal")
    pesan = baca_teks("pesan_rahasia.txt").encode("utf-8")
    paket = enkripsi_paket(pesan, sandi)
    (OUT / "paket_pesan.json").write_text(json.dumps(paket, indent=2, ensure_ascii=False),
                                          encoding="utf-8")
    log.tulis(f"ID paket awal: {paket['kid']} (salt berbeda dari demo derivasi)")
    log.tulis(f"Plaintext  : {len(pesan)} byte")
    log.tulis(f"Ciphertext : {len(_unb64(paket['ciphertext']))} byte (AES-256-CBC + padding)")
    log.tulis(f"Tag HMAC   : {paket['tag'][:32]}… ({len(_unb64(paket['tag']))} byte)")
    log.tulis(f"Berkas     : output/paket_pesan.json")
    hasil = buka_paket(paket, sandi)
    log.tulis(f"Dekripsi benar? {hasil == pesan}")

    paket2 = enkripsi_paket(pesan, sandi)
    log.tulis(f"Enkripsi ulang pesan sama → ciphertext berbeda? "
              f"{paket2['ciphertext'] != paket['ciphertext']} (salt & IV acak)")

    # 3) uji manipulasi
    log.sub("3. Uji manipulasi — semua harus DITOLAK sebelum didekripsi")
    import copy

    def rusak(**ubah):
        p = copy.deepcopy(paket)
        for jalur, nilai in ubah.items():
            if jalur == "ciphertext_bit":
                ct = bytearray(_unb64(p["ciphertext"]))
                ct[len(ct) // 2] ^= 0x01
                p["ciphertext"] = _b64(bytes(ct))
            elif jalur == "ciphertext_potong":
                ct = _unb64(p["ciphertext"])
                p["ciphertext"] = _b64(ct[: len(ct) // 2])
            elif jalur == "salt":
                s = bytearray(_unb64(p["salt"]))
                s[0] ^= 0x80
                p["salt"] = _b64(bytes(s))
            elif jalur == "iv":
                iv = bytearray(_unb64(p["iv"]))
                iv[0] ^= 0x80
                p["iv"] = _b64(bytes(iv))
            elif jalur == "tag":
                t = bytearray(_unb64(p["tag"]))
                t[-1] ^= 0x01
                p["tag"] = _b64(bytes(t))
            else:
                p[jalur] = nilai
        return p

    tabel_uji = [
        coba("Ciphertext diubah 1 bit", lambda: buka_paket(rusak(ciphertext_bit=True), sandi), log),
        coba("Ciphertext dipotong separuh", lambda: buka_paket(rusak(ciphertext_potong=True), sandi), log),
        coba("Salt diubah", lambda: buka_paket(rusak(salt=True), sandi), log),
        coba("IV diubah", lambda: buka_paket(rusak(iv=True), sandi), log),
        coba("Tag HMAC diubah", lambda: buka_paket(rusak(tag=True), sandi), log),
        coba("Iterasi 600.000 → 599.999", lambda: buka_paket(rusak(iterasi=599_999), sandi), log),
        coba("Konteks diubah", lambda: buka_paket(rusak(konteks="layanan=nilai;versi=2"), sandi), log),
        coba("ID kunci (kid) diubah", lambda: buka_paket(rusak(kid="0000000000000000"), sandi), log),
        coba("Sandi salah", lambda: buka_paket(paket, sandi + "x"), log),
        coba("Cipher diubah", lambda: buka_paket(rusak(cipher="INVALID"), sandi), log),
        coba("MAC diubah", lambda: buka_paket(rusak(mac="INVALID"), sandi), log),
        coba("Timestamp diubah", lambda: buka_paket(rusak(dibuat="2099-01-01T00:00:00+00:00"), sandi), log),
        coba("Iterasi berlebihan", lambda: buka_paket(rusak(iterasi=ITERASI_MAX + 1), sandi), log),
        coba("Iterasi pecahan", lambda: buka_paket(rusak(iterasi=600000.9), sandi), log),
    ]
    log.tulis("\nCatatan: MAC diperiksa lebih dulu, sehingga ciphertext palsu tidak pernah")
    log.tulis("sempat didekripsi. Batas iterasi/ukuran diperiksa sebelum KDF.")
    log.tulis("Replay paket sah tidak dicegah: memerlukan state/nomor urut di aplikasi.")

    # 4) rotasi kunci
    log.sub("4. Rotasi kunci")
    sandi_baru = os.environ.get("PROYEK_KRIPTO_PASSPHRASE_BARU") or frasa_acak()
    t0 = time.perf_counter()
    paket_baru = rotasi_paket(paket, sandi, sandi_baru)
    log.tulis(f"Kunci lama : {paket['kid']}")
    log.tulis(f"Kunci baru : {paket_baru['kid']}")
    log.tulis(f"Salt baru  : {paket_baru['salt'][:24]}…")
    log.tulis(f"Kid berubah: {paket['kid'] != paket_baru['kid']}")
    rotasi_utuh = buka_paket(paket_baru, sandi_baru) == pesan
    log.tulis(f"Pesan tetap utuh setelah rotasi: {rotasi_utuh}")
    log.tulis(f"Paket lama masih dapat dibuka dengan kunci lama: {buka_paket(paket, sandi) == pesan}")
    log.tulis(f"Durasi rotasi: {(time.perf_counter() - t0) * 1000:.1f} ms")

    # Simpan paket lama sebagai artefak lab dan paket baru sebagai paket aktif.
    (OUT / "paket_pesan_lama.json").write_text(json.dumps(paket, indent=2, ensure_ascii=False),
                                                encoding="utf-8")
    (OUT / "paket_pesan.json").write_text(json.dumps(paket_baru, indent=2, ensure_ascii=False),
                                           encoding="utf-8")
    meta = {
        "kid_aktif": paket_baru["kid"], "kdf": KDF, "iterasi": paket_baru["iterasi"],
        "salt_aktif": paket_baru["salt"], "dibuat": paket_baru["dibuat"],
        "rotasi_berikutnya": (datetime.now(timezone.utc) + timedelta(days=90)).date().isoformat(),
        "catatan": "Paket aktif hasil rotasi; sandi/kunci tidak disimpan. Paket lama hanya untuk demo."
    }
    (DATA / "kunci_meta.json").write_text(json.dumps(meta, indent=2, ensure_ascii=False),
                                         encoding="utf-8")
    log.tulis("Paket baru disimpan sebagai paket aktif; paket lama hanya artefak simulasi.")

    # 5) bukti kunci tidak ada di kode
    log.sub("5. Bukti kunci/sandi tidak tertulis di kode")
    kode_gabung = "\n".join(p.read_text(encoding="utf-8", errors="ignore")
                            for p in KODE_DIR.glob("*.py"))
    log.tulis(f"Hex kunci enkripsi ditemukan di source? {k_enc.hex() in kode_gabung}")
    log.tulis(f"Bentuk base64 kunci ditemukan di source? {_b64(k_enc) in kode_gabung}")
    log.tulis(f"Nilai sandi ditemukan di source?          {sandi in kode_gabung}")
    log.tulis("Metadata di data/kunci_meta.json hanya berisi salt + parameter KDF (bukan rahasia).")

    # 6) biaya KDF
    log.sub("6. Memilih parameter KDF (biaya per tebakan sandi)")
    hasil_bench = []
    for it in (100_000, 310_000, 600_000, 1_200_000):
        t0 = time.perf_counter()
        turunkan_kunci(sandi, salt, it)
        ms = (time.perf_counter() - t0) * 1000
        hasil_bench.append({"iterasi": it, "ms": round(ms, 1),
                            "tebakan_per_detik": round(1000 / ms, 2)})
        log.tulis(f"  {it:>9,} iterasi → {ms:6.1f} ms/tebakan ({1000 / ms:5.2f} tebakan/detik)")
    log.tulis(f"Parameter proyek: 600.000 iterasi ≈ {hasil_bench[2]['ms']:.0f} ms "
              f"(rekomendasi OWASP untuk PBKDF2-HMAC-SHA256).")

    t0 = time.perf_counter()
    argon = Argon2id(salt=salt, length=64, iterations=3, lanes=1, memory_cost=65536).derive(sandi.encode())
    ms_argon = (time.perf_counter() - t0) * 1000
    log.tulis(f"Pembanding Argon2id (m=64 MiB, t=3, p=1): {ms_argon:.0f} ms, "
              f"kid {sidik_jari(argon)}")
    log.tulis("Argon2id memakai 64 MiB; waktu satu mesin bukan estimasi biaya serangan.")

    grafik_pbkdf2(hasil_bench, OUT.parent / "bukti" / "04_pbkdf2.png")

    simpan_json("hasil_04_kunci_hmac.json", {
        "kdf": "PBKDF2-HMAC-SHA256",
        "iterasi": ITERASI,
        "salt_demo_hex": salt.hex(),
        "panjang_kunci_byte": 64,
        "kid_demo": sidik_jari(k_enc),
        "salt_paket_awal_hex": _unb64(paket["salt"]).hex(),
        "kid_paket_awal": paket["kid"],
        "waktu_derivasi_ms": round(waktu, 1),
        "panjang_plaintext": len(pesan),
        "dekripsi_identik": hasil == pesan,
        "kid_aktif": paket_baru["kid"],
        "format_paket": FORMAT,
        "panjang_ciphertext": len(_unb64(paket["ciphertext"])),
        "panjang_tag": len(_unb64(paket["tag"])),
        "uji_manipulasi": tabel_uji,
        "rotasi": {"kid_lama": paket["kid"], "kid_baru": paket_baru["kid"],
                   "berhasil": paket["kid"] != paket_baru["kid"] and rotasi_utuh},
        "benchmark": hasil_bench,
        "argon2id_ms": round(ms_argon, 1),
        "kunci_di_source": k_enc.hex() in kode_gabung,
    })
    log.tulis("\n[GRAFIK] bukti/04_pbkdf2.png")
    log.tutup()
    if not (hasil == pesan and rotasi_utuh and all(u["ditolak"] for u in tabel_uji)):
        raise RuntimeError("Eksperimen KDF/HMAC tidak memenuhi pemeriksaan.")


if __name__ == "__main__":
    main()
