# UTS Kriptografi dan Steganografi

Source code proyek kelompok: empat eksperimen kriptografi dan steganografi
menggunakan data dummy. Algoritma dan skenario penelitian asli dipertahankan;
implementasi, validasi, dan pengujian diperbaiki.

## Eksperimen

| No. | Eksperimen | Modul | Notebook |
| --- | --- | --- | --- |
| 1 | Vigenere dan kriptanalisis | `src/vigenere.py` | [Colab 01](https://colab.research.google.com/github/zackykurniawan/uts-kriptografi-steganografi/blob/main/notebooks/01_vigenere.ipynb) |
| 2 | AES-GCM | `src/aes_gcm.py` | [Colab 02](https://colab.research.google.com/github/zackykurniawan/uts-kriptografi-steganografi/blob/main/notebooks/02_aes_gcm.ipynb) |
| 3 | Steganografi LSB | `src/steganografi.py` | [Colab 03](https://colab.research.google.com/github/zackykurniawan/uts-kriptografi-steganografi/blob/main/notebooks/03_steganografi.ipynb) |
| 4 | Manajemen kunci dan HMAC | `src/kunci_hmac.py` | [Colab 04](https://colab.research.google.com/github/zackykurniawan/uts-kriptografi-steganografi/blob/main/notebooks/04_kunci_hmac.ipynb) |

Tautan Colab memerlukan akses GitHub ke repository ini jika repository bersifat private.
Notebook juga dapat diunduh dari folder `notebooks/` dan dibuka di Colab secara langsung.
Pilih **Run all**. Setiap notebook mandiri, memasang dependensi yang diperlukan,
menyiapkan data dummy, menjalankan modul, dan menampilkan grafik serta JSON hasil.

## Penggunaan lokal

Gunakan Python 3.12 (versi yang dipakai untuk validasi) dan disarankan virtual environment.

```bash
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python run_all.py
```

Untuk satu eksperimen, jalankan penyiapan data terlebih dahulu, lalu salah satu modul:

```bash
python -m src.siapkan_data
python -m src.vigenere
python -m src.aes_gcm
python -m src.steganografi
python -m src.kunci_hmac
```

## Struktur

```text
.
├── src/                 # implementasi utama dan generator data dummy
├── notebooks/           # empat notebook Colab mandiri
├── tests/               # empat modul pengujian otomatis
├── tools/               # generator notebook dari source code
├── run_all.py           # menjalankan seluruh eksperimen
├── requirements.txt
├── .gitignore
└── README.md
```

Folder `data/`, `gambar/`, `output/`, dan `bukti/` dibuat saat eksekusi.
Hasil sementara, data, kunci, bukti grafik, dan laporan tidak disimpan di repository.
Jika mengubah kode dalam `src/`, jalankan `python tools/generate_notebooks.py`
untuk menyinkronkan notebook.

## Catatan teknis

- Vigenere adalah algoritma klasik untuk pembelajaran, bukan keamanan modern.
- AES-GCM menggunakan nonce 12 byte; demonstrasi nonce reuse memakai kunci dummy
  terpisah. Kunci demo bersifat sementara sehingga berkas .enc bukan arsip untuk
  didekripsi lintas sesi.
- BER dihitung terhadap bit paket yang diketahui, jika representasi piksel
  dapat dibandingkan. Resize tanpa pemetaan sah dilaporkan N/A, bukan BER 100%.
  Deteksi chi-square merupakan indikator statistik; hash LSB bukan autentikasi.
- Paket PKG2 menggunakan AES-CBC + HMAC-SHA256 (encrypt-then-MAC), termasuk
  autentikasi metadata dan pemeriksaan parameter KDF sebelum derivasi.
  Format lama PKG1 tidak diterima. Replay protection tidak disediakan.
- Rotasi menyimpan paket aktif yang baru dan mengarsipkan paket lama untuk
  demonstrasi. Frasa demo acak dibuat per sesi tanpa dicetak. Variabel lingkungan
  opsional `PROYEK_KRIPTO_PASSPHRASE` dan
  `PROYEK_KRIPTO_PASSPHRASE_BARU` hanya digunakan jika disediakan sendiri;
  jangan menyimpan rahasia di repository atau notebook.
- Waktu benchmark, salt, nonce, dan fingerprint bervariasi setiap eksekusi.
  Gunakan JSON dan grafik dari eksekusi terbaru jika memperbarui laporan.

Proyek ini adalah eksperimen pendidikan dengan data dummy, bukan sistem
kriptografi produksi.
