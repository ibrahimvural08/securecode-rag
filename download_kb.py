"""Güvenlik bilgi tabanının ham kaynaklarını indirir (internet gerekir, bir kere).

  * MITRE CWE listesi (XML)            -> kb/raw/cwe/cwec_*.xml
  * OWASP Cheat Sheet Series (Markdown) -> kb/raw/owasp/*.md

İndirme engellenirse dosyaları tarayıcıdan indirip aynı klasörlere koyman yeterli;
ingest.py onları oradan okur.
"""
import io
import os
import sys
import zipfile

import requests

from securecode import config

CWE_URL = "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"
OWASP_URL = "https://github.com/OWASP/CheatSheetSeries/archive/refs/heads/master.zip"


def fetch(url):
    print(f"[*] İndiriliyor: {url}")
    r = requests.get(url, timeout=300, headers={"User-Agent": "securecode-rag"})
    r.raise_for_status()
    print(f"    {len(r.content) / 1e6:.1f} MB")
    return r.content


def get_cwe():
    out = os.path.join(config.RAW_DIR, "cwe")
    os.makedirs(out, exist_ok=True)
    if any(f.endswith(".xml") for f in os.listdir(out)):
        print("[=] CWE XML zaten var, atlanıyor.")
        return True
    try:
        with zipfile.ZipFile(io.BytesIO(fetch(CWE_URL))) as z:
            for n in z.namelist():
                if n.endswith(".xml"):
                    z.extract(n, out)
                    print(f"[+] {n}")
        return True
    except Exception as e:  # noqa: BLE001
        print(f"[!] CWE indirilemedi: {e}")
        print(f"    Elle indir: {CWE_URL}\n    Zip'i aç, .xml dosyasını şuraya koy: {out}")
        return False


def get_owasp():
    out = os.path.join(config.RAW_DIR, "owasp")
    os.makedirs(out, exist_ok=True)
    if any(f.endswith(".md") for f in os.listdir(out)):
        print("[=] OWASP cheat sheet'leri zaten var, atlanıyor.")
        return True
    try:
        count = 0
        with zipfile.ZipFile(io.BytesIO(fetch(OWASP_URL))) as z:
            for n in z.namelist():
                if "/cheatsheets/" in n and n.endswith(".md"):
                    with open(os.path.join(out, os.path.basename(n)), "wb") as f:
                        f.write(z.read(n))
                    count += 1
        print(f"[+] {count} OWASP cheat sheet kaydedildi.")
        return count > 0
    except Exception as e:  # noqa: BLE001
        print(f"[!] OWASP indirilemedi: {e}")
        print(f"    Elle indir: {OWASP_URL}\n"
              f"    Zip'teki 'cheatsheets' klasöründeki .md dosyalarını şuraya koy: {out}")
        return False


if __name__ == "__main__":
    ok = get_cwe() & get_owasp()
    print("\nTamam. Sıradaki adım: python ingest.py" if ok else
          "\nBazı kaynaklar eksik. Yukarıdaki talimatlara bak, sonra ingest.py çalıştır.")
    sys.exit(0 if ok else 1)
