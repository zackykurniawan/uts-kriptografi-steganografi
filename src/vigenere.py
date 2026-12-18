"""
01_vigenere.py — Cipher klasik Vigenère dan kelemahannya.

Bagian yang dibuktikan:
  1. Enkripsi & dekripsi Vigenère pada korpus dummy.
  2. Analisis frekuensi: sebaran huruf ciphertext masih mengikuti bahasa asli.
  3. Indeks Kebetulan (Index of Coincidence) untuk menebak panjang kunci.
  4. Serangan chi-square per kolom untuk memulihkan kunci TANPA mengetahui kunci.
  5. Serangan known-plaintext: beberapa huruf plaintext membocorkan aliran kunci.
  6. Tabel pengaruh panjang ciphertext terhadap keberhasilan serangan.

Keluaran: output/log_01_vigenere.txt, output/hasil_01_vigenere.json,
          bukti/01_frekuensi.png, bukti/01_indeks_kebetulan.png
"""

from __future__ import annotations

import time

import numpy as np

from .common import (
    ABJAD, DATA, FREKUENSI_INDONESIA, GAMBAR, OUT, WARNA, Tee,
    atur_gaya_grafik, baca_teks, simpan_json,
)

KUNCI_ASLI = "KAMPUS"


# --------------------------------------------------------------- inti cipher
def bersihkan_kunci(kunci: str) -> str:
    k = "".join(c for c in kunci.lower() if c in ABJAD)
    if not k:
        raise ValueError("Kunci Vigenere harus memuat minimal satu huruf.")
    return k


def enkripsi(teks: str, kunci: str) -> str:
    """Vigenère A-Z/a-z; karakter lain dipertahankan tanpa memajukan kunci."""
    k = bersihkan_kunci(kunci)
    hasil, i = [], 0
    for ch in teks:
        if ch in ABJAD or ch in ABJAD.upper():
            geser = ord(k[i % len(k)]) - 97
            dasar = ord("A") if ch.isupper() else ord("a")
            hasil.append(chr((ord(ch) - dasar + geser) % 26 + dasar))
            i += 1
        else:
            hasil.append(ch)
    return "".join(hasil)


def dekripsi(teks: str, kunci: str) -> str:
    k = bersihkan_kunci(kunci)
    hasil, i = [], 0
    for ch in teks:
        if ch in ABJAD or ch in ABJAD.upper():
            geser = ord(k[i % len(k)]) - 97
            dasar = ord("A") if ch.isupper() else ord("a")
            hasil.append(chr((ord(ch) - dasar - geser) % 26 + dasar))
            i += 1
        else:
            hasil.append(ch)
    return "".join(hasil)


# ----------------------------------------------------------- alat statistik
def hanya_huruf(teks: str) -> str:
    return "".join(c.lower() for c in teks if c in ABJAD or c in ABJAD.upper())


def frekuensi(teks: str) -> dict[str, float]:
    """Persentase kemunculan tiap huruf a-z (total 100%)."""
    huruf = hanya_huruf(teks)
    n = len(huruf) or 1
    hitung = {c: 0 for c in ABJAD}
    for c in huruf:
        hitung[c] += 1
    return {c: 100.0 * hitung[c] / n for c in ABJAD}


def indeks_kebetulan(teks: str) -> float:
    """IC = sum n_i(n_i-1) / (N(N-1)); bahasa alami ≈ 0,065–0,075."""
    huruf = hanya_huruf(teks)
    n = len(huruf)
    if n < 2:
        return 0.0
    hitung = {c: huruf.count(c) for c in ABJAD}
    return sum(v * (v - 1) for v in hitung.values()) / (n * (n - 1))


def ic_rata_kolom(teks: str, panjang: int) -> float:
    huruf = hanya_huruf(teks)
    kolom = [huruf[i::panjang] for i in range(panjang)]
    nilai = [indeks_kebetulan(k) for k in kolom if len(k) > 2]
    return float(np.mean(nilai)) if nilai else 0.0


def tebak_panjang_kunci(teks: str, maks: int = 20) -> list[tuple[int, float]]:
    return [(p, ic_rata_kolom(teks, p)) for p in range(1, maks + 1)]


def pilih_panjang_kunci(tabel: list[tuple[int, float]]) -> tuple[int, list[int]]:
    """Pilih puncak IC terkecil yang menonjol.

    Kelipatan panjang kunci (6, 12, 18, ...) juga menghasilkan IC tinggi karena
    kolomnya tetap sejajar. Penyerang memilih puncak PERTAMA yang kuat, bukan
    nilai tertinggi, supaya tidak melebih-lebihkan panjang kunci.
    """
    nilai = dict(tabel)
    maks_ic = max(v for _, v in tabel)
    ambang = max(0.060, 0.85 * maks_ic)
    puncak = []
    for p, v in tabel:
        if p < 2 or v < ambang:
            continue
        kiri = nilai.get(p - 1, 0.0)
        kanan = nilai.get(p + 1, 0.0)
        if v >= kiri and v >= kanan:
            puncak.append(p)
    if puncak:
        return min(puncak), puncak
    return max(tabel, key=lambda x: x[1])[0], [max(tabel, key=lambda x: x[1])[0]]


def sederhanakan_kunci(kunci: str) -> str:
    """KAMPUSKAMPUS -> KAMPUS (cari periode terkecil)."""
    for p in range(1, len(kunci) + 1):
        if all(kunci[i] == kunci[i % p] for i in range(len(kunci))):
            return kunci[:p]
    return kunci


ACUAN = np.array([FREKUENSI_INDONESIA[c] for c in ABJAD], dtype=float)
ACUAN = ACUAN / ACUAN.sum()


def skor_chi_square(kolom: str) -> float:
    """Makin kecil skornya, makin mirip sebaran kolom dengan bahasa Indonesia."""
    n = len(kolom)
    if n == 0:
        return float("inf")
    obs = np.array([kolom.count(c) for c in ABJAD], dtype=float)
    eks = ACUAN * n
    with np.errstate(divide="ignore", invalid="ignore"):
        skor = np.where(eks > 0, (obs - eks) ** 2 / eks, 0.0)
    return float(skor.sum())


def pecahkan_kunci(ciphertext: str, panjang: int) -> tuple[str, list[dict]]:
    """Untuk tiap kolom pilih geseran dengan chi-square terkecil."""
    huruf = hanya_huruf(ciphertext)
    kunci, rincian = [], []
    for i in range(panjang):
        kolom = huruf[i::panjang]
        skor = []
        for geser in range(26):
            # batalkan geseran kandidat lalu bandingkan dengan acuan
            asli = "".join(chr((ord(c) - 97 - geser) % 26 + 97) for c in kolom)
            skor.append((skor_chi_square(asli), geser))
        skor.sort()
        terbaik, kedua = skor[0], skor[1]
        kunci.append(chr(terbaik[1] + 97))
        rincian.append({
            "kolom": i + 1, "geser": terbaik[1], "huruf": chr(terbaik[1] + 97),
            "chi2_terbaik": round(terbaik[0], 2), "chi2_kedua": round(kedua[0], 2),
            "selisih": round(kedua[0] - terbaik[0], 2), "n_huruf": len(kolom),
        })
    return "".join(kunci), rincian


def serangan_known_plaintext(plaintext: str, ciphertext: str, n: int = 18) -> str:
    """Dengan n huruf plaintext diketahui, aliran kunci langsung terbaca."""
    p, c = hanya_huruf(plaintext)[:n], hanya_huruf(ciphertext)[:n]
    aliran = "".join(chr((ord(ci) - ord(pi)) % 26 + 97) for pi, ci in zip(p, c))
    # cari periode terkecil dari aliran kunci
    for periode in range(1, len(aliran) + 1):
        if all(aliran[i] == aliran[i % periode] for i in range(len(aliran))):
            return aliran[:periode]
    return aliran


# ------------------------------------------------------------------- grafik
def grafik_frekuensi(freq_asli, freq_cipher, path) -> None:
    import matplotlib.pyplot as plt

    atur_gaya_grafik()
    huruf = list(ABJAD)
    x = np.arange(len(huruf))
    lebar = 0.28
    fig, ax = plt.subplots(figsize=(11, 4.6))
    ax.bar(x - lebar, [freq_asli[h] for h in huruf], lebar,
           label="Plaintext", color=WARNA["biru"])
    ax.bar(x, [freq_cipher[h] for h in huruf], lebar,
           label="Ciphertext Vigenère", color=WARNA["oranye"])
    ax.bar(x + lebar, [FREKUENSI_INDONESIA[h] for h in huruf], lebar,
           label="Acuan Bahasa Indonesia", color=WARNA["abu"], alpha=0.6)
    ax.set_xticks(x, huruf)
    ax.set_xlabel("Huruf")
    ax.set_ylabel("Frekuensi (%)")
    ax.set_title("Analisis Frekuensi: pola huruf masih tampak pada ciphertext Vigenère")
    ax.legend()
    fig.savefig(path)
    plt.close(fig)


def grafik_ic(hasil: list[tuple[int, float]], kunci_asli: int, path) -> None:
    import matplotlib.pyplot as plt

    atur_gaya_grafik()
    p = [h[0] for h in hasil]
    ic = [h[1] for h in hasil]
    fig, ax = plt.subplots(figsize=(9, 4.2))
    warna = [WARNA["merah"] if v == kunci_asli else WARNA["biru"] for v in p]
    ax.bar(p, ic, color=warna)
    ax.axhline(1 / 26, color=WARNA["abu"], ls="--", lw=1.2,
               label="Acuan acak (1/26 ≈ 0,0385)")
    ax.axhline(np.mean([h[1] for h in hasil if h[0] == kunci_asli]),
               color=WARNA["hijau"], ls=":", lw=1.5, label="IC pada panjang kunci benar")
    ax.set_xticks(p)
    ax.set_xlabel("Tebakan panjang kunci")
    ax.set_ylabel("Indeks Kebetulan rata-rata kolom")
    ax.set_title("Indeks Kebetulan per panjang kunci (puncak = 6 → panjang kunci terbongkar)")
    ax.legend()
    fig.savefig(path)
    plt.close(fig)


# --------------------------------------------------------------------- main
def main() -> None:
    log = Tee("log_01_vigenere.txt")
    log.judul("TAHAP 1 — CIPHER KLASIK VIGENÈRE DAN ANALISIS FREKUENSI")

    teks = baca_teks("dokumen_layanan.txt")
    huruf_asli = hanya_huruf(teks)
    log.tulis(f"Korpus            : dokumen_layanan.txt")
    log.tulis(f"Panjang teks      : {len(teks)} karakter ({len(huruf_asli)} huruf)")
    log.tulis(f"Kunci (untuk uji) : {KUNCI_ASLI!r} (hanya diketahui untuk verifikasi)")

    # 1) enkripsi
    log.sub("1. Enkripsi dan dekripsi")
    t0 = time.perf_counter()
    cipher = enkripsi(teks, KUNCI_ASLI)
    t_enc = (time.perf_counter() - t0) * 1000
    t0 = time.perf_counter()
    kembali = dekripsi(cipher, KUNCI_ASLI)
    t_dec = (time.perf_counter() - t0) * 1000
    log.tulis(f"Plaintext  (200 char):\n  {teks[:200].replace(chr(10), ' ')}")
    log.tulis(f"Ciphertext (200 char):\n  {cipher[:200].replace(chr(10), ' ')}")
    log.tulis(f"Waktu enkripsi {t_enc:.2f} ms, dekripsi {t_dec:.2f} ms")
    log.tulis(f"Verifikasi dekripsi identik dengan plaintext: {kembali == teks}")

    # 2) frekuensi
    log.sub("2. Analisis frekuensi")
    f_asli, f_cipher = frekuensi(teks), frekuensi(cipher)
    urut_asli = sorted(f_asli.items(), key=lambda kv: -kv[1])[:8]
    urut_ciph = sorted(f_cipher.items(), key=lambda kv: -kv[1])[:8]
    log.tulis("Huruf tersering plaintext : " + ", ".join(f"{h}={v:.2f}%" for h, v in urut_asli))
    log.tulis("Huruf tersering ciphertext: " + ", ".join(f"{h}={v:.2f}%" for h, v in urut_ciph))
    log.tulis("Huruf 'a' plaintext {:.2f}%  ->  ciphertext {:.2f}%".format(f_asli["a"], f_cipher["a"]))
    log.tulis("Huruf 'n' plaintext {:.2f}%  ->  ciphertext {:.2f}%".format(f_asli["n"], f_cipher["n"]))
    log.tulis("Catatan: kunci berulang mencampur beberapa distribusi Caesar; tiap kolom masih membawa pola bahasa.")

    ic_plain = indeks_kebetulan(teks)
    ic_cipher = indeks_kebetulan(cipher)
    log.tulis(f"\nIC plaintext  = {ic_plain:.4f}  (bahasa alami ≈ 0,065–0,080)")
    log.tulis(f"IC ciphertext = {ic_cipher:.4f}  (bandingkan acuan seragam 0,0385)")

    # 3) tebak panjang kunci
    log.sub("3. Menebak panjang kunci dengan Indeks Kebetulan")
    tabel_ic = tebak_panjang_kunci(cipher, 20)
    panjang_tebakan, daftar_puncak = pilih_panjang_kunci(tabel_ic)
    for p, v in tabel_ic:
        bar = "#" * max(0, int((v - 0.034) * 900))
        tanda = "  <== puncak terpilih" if p == panjang_tebakan else ""
        log.tulis(f"  panjang {p:2d}: IC={v:.4f} {bar}{tanda}")
    log.tulis(f"\nPuncak IC terdeteksi pada panjang: {daftar_puncak} "
              f"(kelipatan panjang kunci ikut menonjol)")
    log.tulis(f"Panjang kunci dipilih: {panjang_tebakan} (sebenarnya {len(KUNCI_ASLI)})")

    # 4) serangan chi-square
    log.sub("4. Memulihkan kunci dengan chi-square per kolom")
    mentah, rincian = pecahkan_kunci(cipher, panjang_tebakan)
    kunci_tebakan = sederhanakan_kunci(mentah)
    for r in rincian:
        log.tulis(f"  kolom {r['kolom']}: geser {r['geser']:2d} -> '{r['huruf']}'  "
                  f"(chi2={r['chi2_terbaik']:.1f}, pembeda={r['selisih']:.1f}, n={r['n_huruf']})")
    log.tulis(f"\nKunci mentah dari {panjang_tebakan} kolom: {mentah.upper()}")
    if mentah != kunci_tebakan:
        log.tulis(f"Setelah disederhanakan (periode terkecil): {kunci_tebakan.upper()}")
    log.tulis(f"Kunci terpulihkan : {kunci_tebakan.upper()}")
    log.tulis(f"Kunci sebenarnya  : {KUNCI_ASLI.upper()}")
    log.tulis(f"Hasil             : {'BERHASIL' if kunci_tebakan.upper() == KUNCI_ASLI.upper() else 'GAGAL'}")

    hasil_dekrip = dekripsi(cipher, kunci_tebakan)
    log.tulis(f"Dekripsi tanpa kunci asli benar? {hasil_dekrip == teks}")
    log.tulis(f"Cuplikan hasil dekripsi:\n  {hasil_dekrip[:180].replace(chr(10), ' ')}")

    # 5) known-plaintext
    log.sub("5. Serangan known-plaintext (18 huruf pertama diketahui)")
    aliran = serangan_known_plaintext(teks, cipher, 18)
    log.tulis(f"Aliran kunci terbaca dari 18 huruf: {aliran.upper()}")
    log.tulis(f"Panjang kunci langsung terlihat   : {len(aliran)} karakter")

    # 6) pengaruh panjang data
    log.sub("6. Berapa banyak ciphertext yang dibutuhkan penyerang?")
    uji = []
    for n_kar in (200, 400, 800, 1200, 2000, 3901):
        potong = hanya_huruf(cipher)[:n_kar]
        ic_p = tebak_panjang_kunci(potong, 20)
        p_tebak, _ = pilih_panjang_kunci(ic_p)
        k_tebak = sederhanakan_kunci(pecahkan_kunci(potong, p_tebak)[0])
        cocok = k_tebak.upper() == KUNCI_ASLI.upper()
        uji.append({"huruf": n_kar, "panjang_kunci": p_tebak, "kunci": k_tebak.upper(), "benar": cocok})
        log.tulis(f"  {n_kar:5d} huruf: panjang kunci tertebak={p_tebak:2d}, "
                  f"kunci={k_tebak.upper():8s} -> {'BENAR' if cocok else 'SALAH'}")
    log.tulis("\nKesimpulan: dengan ciphertext pendek pun kunci sudah terbongkar; "
              "sampel lebih panjang umumnya membuat estimasi statistik lebih stabil.")
    berhasil_pertama = next((u["huruf"] for u in uji if u["benar"]), None)
    if berhasil_pertama:
        log.tulis(f"Serangan pertama kali berhasil pada {berhasil_pertama} huruf ciphertext.")

    # grafik
    grafik_frekuensi(f_asli, f_cipher, OUT.parent / "bukti" / "01_frekuensi.png")
    grafik_ic(tabel_ic, len(KUNCI_ASLI), OUT.parent / "bukti" / "01_indeks_kebetulan.png")
    log.tulis("\n[GRAFIK] bukti/01_frekuensi.png, bukti/01_indeks_kebetulan.png")

    simpan_json("hasil_01_vigenere.json", {
        "korpus": "dokumen_layanan.txt",
        "jumlah_karakter": len(teks),
        "jumlah_huruf": len(huruf_asli),
        "kunci_asli": KUNCI_ASLI.upper(),
        "kunci_terpulihkan": kunci_tebakan.upper(),
        "kunci_mentah": mentah.upper(),
        "berhasil": kunci_tebakan.upper() == KUNCI_ASLI.upper(),
        "panjang_kunci_tertebak": panjang_tebakan,
        "puncak_ic": daftar_puncak,
        "ic_plaintext": round(ic_plain, 4),
        "ic_ciphertext": round(ic_cipher, 4),
        "waktu_enkripsi_ms": round(t_enc, 2),
        "waktu_dekripsi_ms": round(t_dec, 2),
        "aliran_kunci_known_plaintext": aliran.upper(),
        "rincian_kolom": rincian,
        "tabel_panjang_data": uji,
        "contoh_plaintext": teks[:160].replace("\n", " "),
        "contoh_ciphertext": cipher[:160].replace("\n", " "),
    })
    log.tutup()
    if kembali != teks or hasil_dekrip != teks:
        raise RuntimeError("Eksperimen Vigenère tidak berhasil merekonstruksi korpus.")


if __name__ == "__main__":
    main()
