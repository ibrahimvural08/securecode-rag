"""Builds rag.zip for submission (without .venv, qdrant_data, reports and PDFs).

Usage:  python tools/make_zip.py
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
                if f in SKIP_FILES or f.endswith((".pyc", ".pdf")):
                    continue
                full = os.path.join(root, f)
                z.write(full, os.path.join("rag", os.path.relpath(full, ROOT)))
                n += 1
    snap = os.path.join(ROOT, "snapshot", "security_kb.jsonl.gz")
    print(f"[✓] {dst}  ({n} files, {os.path.getsize(dst) / 1e6:.1f} MB)")
    if not os.path.exists(snap):
        print("[!] Warning: snapshot/security_kb.jsonl.gz is missing. Run ingest.py and export_snapshot.py first.")


if __name__ == "__main__":
    main()
