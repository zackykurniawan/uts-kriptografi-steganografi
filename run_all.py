"""Jalankan empat eksperimen; kegagalan proses atau validasi memberikan exit nonzero."""
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
MODULES = ("siapkan_data", "vigenere", "aes_gcm", "steganografi", "kunci_hmac")


def main():
    for module in MODULES:
        print(f"\n>>> {module}", flush=True)
        subprocess.run([sys.executable, "-m", f"src.{module}"], cwd=ROOT, check=True)
    print("\nSeluruh eksperimen selesai. Hasil aktual tersedia di output/ dan bukti/.", flush=True)


if __name__ == "__main__":
    main()
