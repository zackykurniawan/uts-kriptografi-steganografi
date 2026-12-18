"""
03_steganografi.py — Steganografi LSB pada citra + analisis kualitas & deteksi.

Skema penyisipan:
  paket = MAGIC "LSB1" | panjang payload (4 byte, big-endian) | SHA-256 payload (32 byte) | payload
  setiap bit paket menggantikan bit LSB kanal R,G,B secara berurutan (1 bit/kanal).

Bagian yang dibuktikan:
  1. Penyisipan & ekstraksi pesan dummy (dengan verifikasi SHA-256).
  2. Kualitas citra: MSE, PSNR, selisih piksel maksimum.
  3. Ketahanan terhadap JPEG (beberapa kualitas) dan perubahan ukuran.
  4. Deteksi dengan histogram dan uji chi-square (Westfeld) per blok.
  5. Pengaruh ukuran payload terhadap PSNR dan kemudahan deteksi.

Keluaran: output/log_03_steganografi.txt, output/hasil_03_steganografi.json,
          gambar/*.png|jpg, bukti/03_*.png
"""

from __future__ import annotations

import numpy as np
from PIL import Image
from scipy.stats import chi2 as chi2_dist

from .common import (
    BUKTI, DATA, GAMBAR, WARNA, Tee, atur_gaya_grafik, baca_teks, sha256_hex,
    simpan_json,
)

MAGIC = b"LSB1"
HEADER = 4 + 4 + 32  # magic + panjang + sha256


# ------------------------------------------------------------- bit & paket
def byte_ke_bit(data: bytes) -> np.ndarray:
    return np.unpackbits(np.frombuffer(data, dtype=np.uint8))


def bit_ke_byte(bit: np.ndarray) -> bytes:
    return np.packbits(bit.astype(np.uint8)).tobytes()


def buat_paket(payload: bytes) -> bytes:
    return MAGIC + len(payload).to_bytes(4, "big") + bytes.fromhex(sha256_hex(payload)) + payload


def kapasitas_byte(arr: np.ndarray) -> int:
    return max(0, arr.size // 8 - HEADER)


# ------------------------------------------------------------------- sisip
def sisipkan(arr: np.ndarray, payload: bytes) -> np.ndarray:
    paket = buat_paket(payload)
    bit = byte_ke_bit(paket)
    if len(bit) > arr.size:
        raise ValueError(f"Payload terlalu besar: butuh {len(bit)} bit, "
                         f"tersedia {arr.size} bit.")
    hasil = arr.copy()
    datar = hasil.reshape(-1)
    datar[: len(bit)] = (datar[: len(bit)] & 0xFE) | bit
    return hasil


def ekstrak_bit(arr: np.ndarray, jumlah_bit: int) -> np.ndarray:
    return arr.reshape(-1)[:jumlah_bit] & 1


def ekstrak(arr: np.ndarray) -> dict:
    """Membaca header lalu payload; mengembalikan status verifikasi."""
    hasil = {"magic_ok": False, "sha_ok": False, "pesan": None, "panjang": None}
    header_bit = ekstrak_bit(arr, HEADER * 8)
    if len(header_bit) < HEADER * 8:
        return hasil
    header = bit_ke_byte(header_bit)
    if header[:4] != MAGIC:
        return hasil
    hasil["magic_ok"] = True
    panjang = int.from_bytes(header[4:8], "big")
    hasil["panjang"] = panjang
    if (HEADER + panjang) * 8 > arr.size:
        return hasil
    total_bit = (HEADER + panjang) * 8
    paket = bit_ke_byte(ekstrak_bit(arr, total_bit))
    payload = paket[HEADER:]
    hasil["sha_ok"] = len(payload) == panjang and sha256_hex(payload) == header[8:40].hex()
    if hasil["sha_ok"]:
        hasil["pesan"] = payload
    return hasil


def ekstrak_paksa(arr: np.ndarray, jumlah_byte: int) -> bytes:
    """Membaca sejumlah byte tanpa memedulikan header (untuk hitung BER)."""
    bit = ekstrak_bit(arr, jumlah_byte * 8)
    return bit_ke_byte(bit) if len(bit) == jumlah_byte * 8 else b""


# ------------------------------------------------------------- kualitas
def mse_psnr(asli: np.ndarray, hasil: np.ndarray) -> tuple[float, float]:
    selisih = asli.astype(np.float64) - hasil.astype(np.float64)
    mse = float(np.mean(selisih ** 2))
    psnr = float("inf") if mse == 0 else 10 * np.log10(255.0 ** 2 / mse)
    return mse, psnr


def ber(nilai: bytes, acuan: bytes) -> float | None:
    """BER untuk paket bit yang sama panjang dan posisinya dapat dibandingkan."""
    if not acuan or len(nilai) != len(acuan):
        return None
    return float(np.mean(byte_ke_bit(nilai) != byte_ke_bit(acuan)))


# --------------------------------------------------------------- deteksi
def chi_square_p(nilai: np.ndarray, min_pasangan: int = 10) -> float:
    """Uji chi-square pasangan nilai (2k, 2k+1) — metode Westfeld.

    Penyisipan LSB membuat jumlah piksel 2k dan 2k+1 cenderung sama. Nilai p
    tinggi berarti pasangan telah "diratakan" → indikasi penyisipan LSB.
    Pasangan dengan sampel sedikit diabaikan agar uji tetap sah.
    """
    hist = np.bincount(nilai.reshape(-1), minlength=256).astype(np.float64)
    pasangan = hist.reshape(128, 2)
    total = pasangan[:, 0] + pasangan[:, 1]
    pakai = total >= min_pasangan
    if pakai.sum() < 2:
        return 0.0
    obs = pasangan[pakai]
    eks = np.repeat(total[pakai] / 2.0, 2).reshape(-1, 2)
    chi2 = float(np.sum((obs - eks) ** 2 / eks))
    df = int(pakai.sum())  # Satu derajat kebebasan untuk tiap pasangan terpakai.
    return float(chi2_dist.sf(chi2, df))


def p_kanal(arr: np.ndarray) -> float:
    """Skor heuristik: p-value maksimum tiga kanal, bukan p-value gabungan terkalibrasi."""
    return max(chi_square_p(arr[..., i]) for i in range(arr.shape[2]))


def peta_chi_square(arr: np.ndarray, ukuran: int = 64) -> np.ndarray:
    """Peta p-value per blok; tiap blok memakai kanal dengan p terbesar."""
    h, w = arr.shape[:2]
    hh, ww = h // ukuran, w // ukuran
    peta = np.zeros((hh, ww))
    for i in range(hh):
        for j in range(ww):
            blok = arr[i * ukuran:(i + 1) * ukuran, j * ukuran:(j + 1) * ukuran]
            peta[i, j] = p_kanal(blok)
    return peta


# ----------------------------------------------------------------- grafik
def grafik_histogram(asli: np.ndarray, stego: np.ndarray, path) -> None:
    import matplotlib.pyplot as plt

    atur_gaya_grafik()
    fig, ax = plt.subplots(1, 2, figsize=(11, 4))
    for a, judul in zip(ax, ["Histogram penuh (0–255)", "Perbesaran nilai 100–150"]):
        a.hist(asli.ravel(), bins=256, range=(0, 256), color=WARNA["biru"],
               alpha=0.55, label="Citra asli", histtype="stepfilled")
        a.hist(stego.ravel(), bins=256, range=(0, 256), color=WARNA["oranye"],
               alpha=0.55, label="Citra stego", histtype="step")
        a.set_xlabel("Intensitas piksel")
        a.set_ylabel("Jumlah piksel")
        a.set_title(judul)
        a.legend()
    ax[1].set_xlim(100, 150)
    fig.suptitle("Histogram grayscale: penyisipan pesan kecil nyaris tidak mengubah sebaran",
                 fontweight="bold")
    fig.savefig(path)
    plt.close(fig)


def grafik_chi(asli: np.ndarray, stego: np.ndarray, path) -> None:
    import matplotlib.pyplot as plt

    atur_gaya_grafik()
    p_asli = peta_chi_square(asli)
    p_stego = peta_chi_square(stego)
    fig, ax = plt.subplots(1, 2, figsize=(11, 4))
    for a, peta, judul in zip(ax, [p_asli, p_stego],
                              ["Citra asli", "Citra stego (payload besar)"]):
        im = a.imshow(peta, cmap="viridis", vmin=0, vmax=1, aspect="auto")
        a.set_title(judul)
        a.set_xlabel("Blok horizontal (64 px)")
        a.set_ylabel("Blok vertikal (64 px)")
        a.grid(False)
        fig.colorbar(im, ax=a, label="p-value chi-square")
    fig.suptitle("Peta deteksi chi-square per blok 64×64 (p tinggi = terindikasi LSB)",
                 fontweight="bold")
    fig.savefig(path)
    plt.close(fig)


def grafik_ketahanan(tabel: list[dict], path) -> None:
    import matplotlib.pyplot as plt

    atur_gaya_grafik()
    label = [t["perlakuan"] for t in tabel]
    nilai = [t["ber"] * 100 if t["ber"] is not None else 0 for t in tabel]
    warna = [WARNA["hijau"] if t["berhasil"] else WARNA["merah"] for t in tabel]
    fig, ax = plt.subplots(figsize=(9, 4.2))
    b = ax.barh(label, nilai, color=warna)
    ax.axvline(50, color=WARNA["abu"], ls="--", lw=1.2, label="Tingkat acak (50%)")
    for bar, t in zip(b, tabel):
        label_status = ("N/A (posisi bit berubah)" if t["ber"] is None
                        else "berhasil" if t["berhasil"]
                        else f"gagal (BER {t['ber']*100:.1f}%)")
        ax.text(min(bar.get_width() + 1.2, 80), bar.get_y() + bar.get_height() / 2,
                label_status, va="center", fontsize=8.5)
    ax.set_xlim(0, 100)
    ax.set_xlabel("Bit Error Rate paket (%) — header + payload")
    ax.set_title("Ketahanan pesan LSB terhadap pengolahan citra")
    ax.legend(loc="lower right")
    fig.savefig(path)
    plt.close(fig)


def grafik_payload(tabel: list[dict], path) -> None:
    import matplotlib.pyplot as plt

    atur_gaya_grafik()
    kb = [t["kb"] for t in tabel]
    psnr = [t["psnr"] for t in tabel]
    det = [t["deteksi_persen"] for t in tabel]
    fig, ax1 = plt.subplots(figsize=(8.6, 4.4))
    ax1.plot(kb, psnr, "o-", color=WARNA["biru"], label="PSNR (dB)")
    ax1.set_xscale("log")
    ax1.set_xlabel("Ukuran payload (KB, skala log)")
    ax1.set_ylabel("PSNR (dB)", color=WARNA["biru"])
    ax1.tick_params(axis="y", labelcolor=WARNA["biru"])
    ax1.set_ylim(48, 80)
    ax2 = ax1.twinx()
    ax2.plot(kb, det, "s--", color=WARNA["merah"], label="Blok terindikasi (%)")
    ax2.set_ylabel("Blok terindikasi chi-square (%)", color=WARNA["merah"])
    ax2.tick_params(axis="y", labelcolor=WARNA["merah"])
    ax2.set_ylim(0, 105)
    ax1.set_title("Trade-off ukuran payload: kualitas tetap tinggi, deteksi makin mudah")
    fig.savefig(path)
    plt.close(fig)


# --------------------------------------------------------------------- main
def main() -> None:
    log = Tee("log_03_steganografi.txt")
    log.judul("TAHAP 3 — STEGANOGRAFI LSB PADA CITRA")

    img_asli = Image.open(GAMBAR / "citra_asli.png").convert("RGB")
    arr_asli = np.asarray(img_asli).copy()
    pesan = baca_teks("pesan_rahasia.txt").encode("utf-8")
    kapasitas = kapasitas_byte(arr_asli)
    log.tulis(f"Citra sampul : {img_asli.width}×{img_asli.height} px, 3 kanal")
    log.tulis(f"Total kanal  : {arr_asli.size:,} byte (bit LSB)")
    log.tulis(f"Kapasitas    : {kapasitas:,} byte payload (header 40 byte)")

    # 1) sisip pesan sebenarnya
    log.sub("1. Penyisipan pesan dummy (kecil)")
    arr_stego = sisipkan(arr_asli, pesan)
    Image.fromarray(arr_stego).save(GAMBAR / "stego_lsb.png")
    mse, psnr = mse_psnr(arr_asli, arr_stego)
    berubah = int(np.sum(arr_asli != arr_stego))
    log.tulis(f"Pesan        : {len(pesan)} byte → {len(buat_paket(pesan))} byte paket")
    log.tulis(f"Piksel/kanal berubah: {berubah:,} dari {arr_asli.size:,} "
              f"({berubah / arr_asli.size * 100:.3f}%)")
    log.tulis(f"MSE          : {mse:.6f}")
    log.tulis(f"PSNR         : {psnr:.2f} dB (distorsi numerik kecil; bukan jaminan tak terlihat)")
    log.tulis(f"Selisih maks : {int(np.max(np.abs(arr_asli.astype(int) - arr_stego.astype(int))))} level")
    log.tulis(f"Berkas       : gambar/stego_lsb.png")

    # 2) ekstraksi
    log.sub("2. Ekstraksi dan verifikasi")
    baca = ekstrak(np.asarray(Image.open(GAMBAR / "stego_lsb.png").convert("RGB")))
    log.tulis(f"Magic header ditemukan : {baca['magic_ok']}")
    log.tulis(f"Panjang payload        : {baca['panjang']} byte")
    log.tulis(f"SHA-256 cocok          : {baca['sha_ok']}")
    log.tulis(f"Pesan identik          : {baca['pesan'] == pesan}")
    if baca["pesan"] != pesan:
        raise RuntimeError("Ekstraksi PNG tidak identik dengan pesan asal.")
    (DATA.parent / "output" / "pesan_terekstrak.txt").write_bytes(baca["pesan"])
    log.tulis(f"Cuplikan pesan         : {baca['pesan'].decode().splitlines()[0]!r}")

    # 3) ketahanan
    log.sub("3. Uji ketahanan terhadap kompresi JPEG dan perubahan ukuran")
    tabel_tahan = []
    tes = [("PNG (tanpa kompresi lossy)", "png", None, 100),
           ("JPEG kualitas 95", "jpg", 95, 95),
           ("JPEG kualitas 90", "jpg", 90, 90),
           ("JPEG kualitas 75", "jpg", 75, 75),
           ("JPEG kualitas 50", "jpg", 50, 50),
           ("Diperkecil 50% (bilinear)", "resize", 50, 50),
           ("Diperbesar 150% (bicubic)", "resize", 150, 150)]
    for nama, jenis, q, _ in tes:
        if jenis == "png":
            simpan = GAMBAR / "stego_uji.png"
            Image.fromarray(arr_stego).save(simpan)
        elif jenis == "jpg":
            simpan = GAMBAR / f"stego_jpeg_q{q}.jpg"
            Image.fromarray(arr_stego).save(simpan, quality=q, subsampling=2)
        else:
            faktor = q / 100
            # Uji stego lama yang diubah ukurannya (bukan disisipkan ulang).
            simpan = GAMBAR / f"stego_resize_{q}.png"
            Image.fromarray(arr_stego).resize(
                (int(img_asli.width * faktor), int(img_asli.height * faktor)),
                Image.BILINEAR if faktor < 1 else Image.BICUBIC).save(simpan)

        hasil = ekstrak(np.asarray(Image.open(simpan).convert("RGB")))
        berhasil = bool(hasil["sha_ok"] and hasil["pesan"] == pesan)
        if jenis in {"jpg", "png"}:
            # BER paket (header + payload), panjang dan posisi tetap.
            paksa = ekstrak_paksa(np.asarray(Image.open(simpan).convert("RGB")),
                                  len(buat_paket(pesan)))
            ber_bit = ber(paksa, buat_paket(pesan))
        else:
            ber_bit = None  # Resize mengubah pemetaan posisi bit.
        tabel_tahan.append({
            "perlakuan": nama, "berhasil": berhasil,
            "ber": round(ber_bit, 4) if ber_bit is not None else None,
            "magic": hasil["magic_ok"], "sha": hasil["sha_ok"],
            "berkas": simpan.name,
        })
        status = "BERHASIL" if berhasil else "GAGAL"
        ber_label = f"{ber_bit * 100:.1f}%" if ber_bit is not None else "N/A (posisi bit berubah)"
        log.tulis(f"  {nama:32s} → {status:8s} BER={ber_label}  "
                  f"(header={hasil['magic_ok']}, sha={hasil['sha_ok']})")
    log.tulis("\nKesimpulan: pada citra uji ini, JPEG dan resize menyebabkan ekstraksi gagal.")

    # 4) deteksi histogram & chi-square
    log.sub("4. Deteksi: histogram dan uji chi-square")
    abu_asli = np.asarray(img_asli.convert("L"))
    abu_stego = np.asarray(Image.open(GAMBAR / "stego_lsb.png").convert("L"))
    arr_stego_baca = np.asarray(Image.open(GAMBAR / "stego_lsb.png").convert("RGB"))
    p_kecil = p_kanal(arr_stego_baca)
    p_asli = p_kanal(arr_asli)
    peta_asli = peta_chi_square(arr_asli)
    peta_kecil = peta_chi_square(arr_stego_baca)
    log.tulis(f"p-value chi-square (maks 3 kanal) — citra asli : {p_asli:.3e}")
    log.tulis(f"p-value chi-square (maks 3 kanal) — stego kecil: {p_kecil:.3e}")
    log.tulis(f"Blok terindikasi (p > 0,05): asli {int((peta_asli > 0.05).sum())}/"
              f"{peta_asli.size}, kecil {int((peta_kecil > 0.05).sum())}/{peta_kecil.size}")
    log.tulis("Bandingkan skor dengan citra asli; metode ini tidak membuktikan pesan mustahil dideteksi.")

    # payload besar untuk menunjukkan deteksi
    rnd = np.random.default_rng(7)
    besar = bytes(rnd.integers(0, 256, 120 * 1024, dtype=np.uint8))
    arr_besar = sisipkan(arr_asli, besar)
    Image.fromarray(arr_besar).save(GAMBAR / "stego_besar.png")
    mse_b, psnr_b = mse_psnr(arr_asli, arr_besar)
    p_besar = p_kanal(arr_besar)
    peta_besar = peta_chi_square(arr_besar)
    log.tulis(f"\nPayload besar 120 KB: PSNR {psnr_b:.2f} dB, "
              f"p-value chi-square = {p_besar:.4f}")
    log.tulis(f"Blok terindikasi (p > 0,05): asli {int((peta_asli > 0.05).sum())}/{peta_asli.size}, "
              f"stego 120 KB {int((peta_besar > 0.05).sum())}/{peta_besar.size}")
    log.tulis("Skor blok merupakan indikasi heuristik, bukan bukti pasti penyisipan.")

    # histogram difference
    hist_asli = np.bincount(arr_asli.reshape(-1), minlength=256)
    hist_stego = np.bincount(arr_stego.reshape(-1), minlength=256)
    log.tulis(f"\nHistogram: selisih rata-rata {np.mean(np.abs(hist_asli - hist_stego)):.1f} piksel/nilai, "
              f"maksimum {np.max(np.abs(hist_asli - hist_stego))} piksel.")
    log.tulis("Selisih terkonsentrasi pada pasangan nilai berurutan (2k, 2k+1).")

    # 5) pengaruh ukuran payload
    log.sub("5. Pengaruh ukuran payload terhadap PSNR dan deteksi")
    tabel_ukuran = []
    for kb in (1, 4, 10, 25, 50, 100, 150, 197):
        data = bytes(rnd.integers(0, 256, kb * 1024, dtype=np.uint8))
        a = sisipkan(arr_asli, data)
        _, ps = mse_psnr(arr_asli, a)
        peta = peta_chi_square(a)
        terdeteksi = int((peta > 0.05).sum())
        persen = 100 * terdeteksi / peta.size
        tabel_ukuran.append({"kb": kb, "psnr": round(ps, 2), "p_chi": round(p_kanal(a), 4),
                             "blok_terdeteksi": terdeteksi,
                             "deteksi_persen": round(persen, 1),
                             "indikasi_heuristik": bool(persen > 25)})
        log.tulis(f"  {kb:3d} KB: PSNR {ps:5.2f} dB, p global {p_kanal(a):.3f}, "
                  f"blok terindikasi {terdeteksi}/{peta.size} ({persen:.1f}%)")

    # 6) citra selisih
    selisih = np.abs(arr_asli.astype(int) - arr_stego.astype(int)).astype(np.uint8)
    Image.fromarray(np.clip(selisih * 255, 0, 255).astype(np.uint8)).save(
        GAMBAR / "selisih_diperbesar.png")

    # grafik
    grafik_histogram(abu_asli, abu_stego, BUKTI / "03_histogram.png")
    grafik_chi(arr_asli, arr_besar, BUKTI / "03_chi_square.png")
    grafik_ketahanan(tabel_tahan, BUKTI / "03_ketahanan.png")
    grafik_payload(tabel_ukuran, BUKTI / "03_payload.png")
    log.tulis("\n[GRAFIK] bukti/03_histogram.png, 03_chi_square.png, 03_ketahanan.png, 03_payload.png")

    simpan_json("hasil_03_steganografi.json", {
        "citra": {"lebar": img_asli.width, "tinggi": img_asli.height,
                  "kanal": 3, "kapasitas_byte": kapasitas},
        "payload_byte": len(pesan),
        "berubah_kanal": berubah,
        "persen_berubah": round(berubah / arr_asli.size * 100, 3),
        "mse": mse,
        "psnr": round(psnr, 2),
        "selisih_maks": int(np.max(np.abs(arr_asli.astype(int) - arr_stego.astype(int)))),
        "ekstraksi": {"magic_ok": baca["magic_ok"], "sha_ok": baca["sha_ok"],
                      "identik": baca["pesan"] == pesan},
        "ketahanan": tabel_tahan,
        "deteksi": {
            "p_asli": p_asli, "p_stego_kecil": p_kecil,
            "blok_asli": int((peta_asli > 0.05).sum()),
            "blok_kecil": int((peta_kecil > 0.05).sum()),
            "payload_besar_kb": 120, "psnr_besar": round(psnr_b, 2),
            "p_stego_besar": p_besar,
            "blok_terindikasi_asli": int((peta_asli > 0.05).sum()),
            "blok_terindikasi_stego": int((peta_besar > 0.05).sum()),
            "total_blok": int(peta_asli.size),
            "selisih_hist_rata2": round(float(np.mean(np.abs(hist_asli - hist_stego))), 2),
            "selisih_hist_maks": int(np.max(np.abs(hist_asli - hist_stego))),
        },
        "tabel_ukuran": tabel_ukuran,
    })
    log.tutup()
    if not (tabel_tahan[0]["berhasil"] and tabel_tahan[0]["ber"] == 0.0):
        raise RuntimeError("Paket PNG tidak lolos round-trip.")


if __name__ == "__main__":
    main()
