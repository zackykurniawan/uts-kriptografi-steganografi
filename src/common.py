"""
common.py — Modul bersama untuk proyek Kriptografi & Steganografi.

Menyediakan:
  * lokasi folder proyek,
  * logger yang menulis ke layar dan ke berkas log (bukti eksekusi),
  * fungsi bantu (hash, hexdump, JSON, sidik jari kunci),
  * tabel frekuensi huruf Bahasa Indonesia untuk analisis Vigenere.

Semua data yang dipakai adalah DATA DUMMY milik kelompok sendiri.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import sys
import textwrap
from datetime import datetime
from pathlib import Path

# ---------------------------------------------------------------- lokasi folder
KODE_DIR = Path(__file__).resolve().parent
ROOT = Path(os.environ.get("KRIPTO_PROJECT_ROOT", str(KODE_DIR.parent))).resolve()
DATA = ROOT / "data"
OUT = ROOT / "output"
BUKTI = ROOT / "bukti"
GAMBAR = ROOT / "gambar"

for _d in (DATA, OUT, BUKTI, GAMBAR):
    _d.mkdir(parents=True, exist_ok=True)


# ---------------------------------------------------------------------- logger
class Tee:
    """Menulis teks ke stdout sekaligus ke berkas log (bukti eksekusi)."""

    def __init__(self, nama_log: str):
        self.path = OUT / nama_log
        self.f = open(self.path, "w", encoding="utf-8")
        self._tulis_header()

    def _tulis_header(self) -> None:
        baris = "=" * 78
        self.f.write(f"{baris}\n")
        self.f.write("PROYEK KRIPTOGRAFI & STEGANOGRAFI — DATA DUMMY KELOMPOK\n")
        self.f.write(f"Berkas log : {self.path.name}\n")
        self.f.write(f"Waktu      : {datetime.now():%Y-%m-%d %H:%M:%S}\n")
        self.f.write(f"{baris}\n\n")
        self.f.flush()

    def tulis(self, teks: str = "") -> None:
        print(teks)
        self.f.write(teks + "\n")
        self.f.flush()

    def judul(self, teks: str) -> None:
        garis = "=" * 78
        self.tulis(f"\n{garis}\n{teks}\n{garis}")

    def sub(self, teks: str) -> None:
        self.tulis(f"\n--- {teks} " + "-" * max(0, 70 - len(teks)))

    def tutup(self) -> None:
        self.f.write(f"\n[SELESAI] {datetime.now():%Y-%m-%d %H:%M:%S}\n")
        self.f.close()


# ------------------------------------------------------------------ utilitas
def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(teks: str) -> bytes:
    return base64.b64decode(teks.encode("ascii"))


def sidik_jari(kunci: bytes, panjang: int = 16) -> str:
    """Fingerprint diagnostik (bukan bukti identitas atau kunci)."""
    return hashlib.sha256(b"kunci-id|" + kunci).hexdigest()[:panjang]


def potong(data: bytes, n: int = 32) -> str:
    """Representasi hex pendek untuk ditampilkan di layar."""
    h = data.hex()
    return h if len(h) <= n * 2 else f"{h[: n * 2]}… ({len(data)} byte)"


def hexdump(data: bytes, lebar: int = 16, maks_baris: int = 6) -> str:
    """Hexdump ringkas (dibatasi beberapa baris)."""
    baris = []
    for i in range(0, min(len(data), lebar * maks_baris), lebar):
        pot = data[i : i + lebar]
        heks = " ".join(f"{b:02x}" for b in pot)
        ascii_ = "".join(chr(b) if 32 <= b < 127 else "." for b in pot)
        baris.append(f"{i:08x}  {heks:<{lebar * 3}}  {ascii_}")
    if len(data) > lebar * maks_baris:
        baris.append(f"… total {len(data)} byte")
    return "\n".join(baris)


def simpan_json(nama: str, obj: dict) -> Path:
    p = OUT / nama
    with open(p, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2, allow_nan=False)
    return p


def baca_json(nama: str) -> dict:
    with open(OUT / nama, encoding="utf-8") as f:
        return json.load(f)


def baca_teks(nama: str) -> str:
    return (DATA / nama).read_text(encoding="utf-8")


def frasa_acak() -> str:
    """Frasa dummy acak berentropi tinggi; tidak direkam atau dicetak."""
    import secrets
    return secrets.token_urlsafe(32)


def ambil_frasa() -> str:
    """Kata sandi TIDAK ditulis di kode.

    Diambil dari variabel lingkungan PROYEK_KRIPTO_PASSPHRASE. Jika tidak ada
    (mis. saat demo otomatis), dipakai frasa dummy acak khusus sesi latihan.
    """
    dari_env = os.environ.get("PROYEK_KRIPTO_PASSPHRASE")
    if dari_env:
        return dari_env
    return frasa_acak()


# ------------------------------------------------- frekuensi huruf Indonesia
# Tabel acuan frekuensi huruf Bahasa Indonesia (persen, dinormalisasi di kode).
FREKUENSI_INDONESIA = {
    "a": 19.8, "b": 3.2, "c": 1.4, "d": 3.6, "e": 7.0, "f": 0.5,
    "g": 2.6, "h": 2.1, "i": 6.3, "j": 1.4, "k": 3.4, "l": 2.4,
    "m": 3.3, "n": 7.4, "o": 2.2, "p": 2.4, "q": 0.1, "r": 4.3,
    "s": 3.7, "t": 5.6, "u": 4.1, "v": 0.4, "w": 1.1, "x": 0.2,
    "y": 2.0, "z": 0.3,
}

ABJAD = "abcdefghijklmnopqrstuvwxyz"

# Palet warna konsisten untuk grafik
WARNA = {
    "biru": "#1f4e79", "oranye": "#c55a11", "hijau": "#2e7d32",
    "merah": "#b71c1c", "abu": "#7f7f7f", "ungu": "#6a1b9a",
}


def atur_gaya_grafik() -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    plt.rcParams.update({
        "font.family": "DejaVu Sans",
        "font.size": 10,
        "axes.titlesize": 12,
        "axes.titleweight": "bold",
        "axes.grid": True,
        "grid.alpha": 0.25,
        "figure.dpi": 130,
        "savefig.bbox": "tight",
    })


def bungkus(teks: str, lebar: int = 76) -> str:
    return "\n".join(textwrap.wrap(teks, lebar))
