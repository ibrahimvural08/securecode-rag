"""Teslim için rag.zip oluşturur (.venv, qdrant_data, reports hariç).

Kullanım:  python tools/make_zip.py
"""
import os
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP_DIRS = {".venv", "qdrant_data", "reports", "__pycache__", ".git"}
SKIP_FILES = {"rag.zip"}


def main():
    dst = os.path.join(ROOT, "rag.zip")
    n = 0
    with zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as z:
        for root, dirs, files in os.walk(ROOT):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
            for f in files:
                if f in SKIP_FILES or f.endswith(".pyc"):
                    continue
                full = os.path.join(root, f)
                z.write(full, os.path.join("rag", os.path.relpath(full, ROOT)))
                n += 1
    snap = os.path.join(ROOT, "snapshot", "security_kb.jsonl.gz")
    print(f"[✓] {dst}  ({n} dosya, {os.path.getsize(dst) / 1e6:.1f} MB)")
    if not os.path.exists(snap):
        print("[!] Uyarı: snapshot/security_kb.jsonl.gz yok. Önce ingest.py ve export_snapshot.py çalıştır.")


if __name__ == "__main__":
    main()
