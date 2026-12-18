"""Bangun ulang notebook Colab mandiri dari src/ (jangan edit salinan kode di notebook)."""
from pathlib import Path
import json

ROOT = Path(__file__).resolve().parents[1]
EXPERIMENTS = [
    ("01_vigenere", "Vigenere", "vigenere", "Enkripsi, dekripsi, indeks kebetulan, analisis frekuensi dan pemulihan kunci pada data dummy."),
    ("02_aes_gcm", "AES-GCM", "aes_gcm", "Bandingkan AES-128 dan AES-256, verifikasi integritas dan demonstrasi risiko pengulangan nonce dengan kunci terpisah."),
    ("03_steganografi", "Steganografi LSB", "steganografi", "Sisipkan pesan dummy, ukur kualitas citra, ketahanan PNG/JPEG/resize dan indikasi statistik."),
    ("04_kunci_hmac", "Manajemen Kunci dan HMAC", "kunci_hmac", "Uji PBKDF2, paket encrypt-then-MAC, manipulasi metadata, rotasi kunci dan benchmark KDF."),
]


def build(exp):
    name, title, module, goal = exp
    cells = []

    def add(kind, content):
        cell = {"cell_type": kind, "id": f"cell-{len(cells):02d}", "metadata": {},
                "source": content.splitlines(keepends=True)}
        if kind == "code":
            cell.update(execution_count=None, outputs=[])
        cells.append(cell)

    add("markdown", f"# {title}\n\n{goal}\n\nNotebook mandiri; jalankan semua sel dari awal. Data, grafik, dan log dibuat saat eksekusi. Semua data merupakan data dummy. Tidak perlu clone repository atau memasukkan token GitHub. Kode modul berasal dari src/ dan diperbarui melalui generator.")
    req = (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
    runtime = f"_notebook_runtime/{name}"
    add("code", f"""from pathlib import Path
import os
import sys
import subprocess
from importlib.metadata import version, PackageNotFoundError
from packaging.requirements import Requirement

requirements = {req!r}
missing = []
for item in requirements:
    requirement = Requirement(item)
    try:
        if not requirement.specifier.contains(version(requirement.name)):
            missing.append(item)
    except PackageNotFoundError:
        missing.append(item)
if missing:
    subprocess.check_call([sys.executable, "-m", "pip", "install", *missing])

runtime = (Path.cwd() / {runtime!r}).resolve()
(runtime / "src").mkdir(parents=True, exist_ok=True)
env = os.environ.copy()
env["KRIPTO_PROJECT_ROOT"] = str(runtime)
print("Folder hasil:", runtime)
""")
    for filename in ("__init__.py", "common.py", "siapkan_data.py", f"{module}.py"):
        add("markdown", f"### Modul src/{filename}\n\nSalinan dari source code kanonis.")
        code = (ROOT / "src" / filename).read_text(encoding="utf-8")
        add("code", f"%%writefile {runtime}/src/{filename}\n{code}")
    add("markdown", "## Penyiapan data dan eksperimen\n\nProses terpisah menjamin modul yang dijalankan adalah versi yang baru ditulis dan tidak memakai cache kernel.")
    add("code", f"""for module_name in ("siapkan_data", {module!r}):
    subprocess.run([sys.executable, "-m", f"src.{{module_name}}"],
                   cwd=runtime, env=env, check=True)
""")
    add("markdown", "## Hasil aktual\n\nRingkasan JSON dan grafik berasal dari eksekusi di atas; tidak ada angka hasil yang ditanam dalam notebook.")
    add("code", f"""import json
from IPython.display import display, Image, JSON

result = runtime / "output" / "hasil_{name}.json"
with result.open(encoding="utf-8") as handle:
    display(JSON(json.load(handle), expanded=True))
for graph in sorted((runtime / "bukti").glob("{name[:2]}_*.png")):
    print(graph.name)
    display(Image(filename=str(graph)))
print("Log dan artefak:", runtime / "output")
""")
    notebook = {"cells": cells, "metadata": {
        "kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
        "language_info": {"name": "python"},
        "colab": {"provenance": []}
    }, "nbformat": 4, "nbformat_minor": 5}
    path = ROOT / "notebooks" / f"{name}.ipynb"
    path.write_text(json.dumps(notebook, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(path.relative_to(ROOT))


if __name__ == "__main__":
    (ROOT / "notebooks").mkdir(exist_ok=True)
    for experiment in EXPERIMENTS:
        build(experiment)
