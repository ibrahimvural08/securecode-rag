"""Downloads the raw sources of the security knowledge base (needs internet, one time only).

  * MITRE CWE list (XML)                -> kb/raw/cwe/cwec_*.xml
  * OWASP Cheat Sheet Series (Markdown) -> kb/raw/owasp/*.md

If the download is blocked, fetch the files with a browser and put them in the same folders;
ingest.py reads them from there.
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
    print(f"[*] Downloading: {url}")
    r = requests.get(url, timeout=300, headers={"User-Agent": "securecode-rag"})
    r.raise_for_status()
    print(f"    {len(r.content) / 1e6:.1f} MB")
    return r.content


def get_cwe():
    out = os.path.join(config.RAW_DIR, "cwe")
    os.makedirs(out, exist_ok=True)
    if any(f.endswith(".xml") for f in os.listdir(out)):
        print("[=] CWE XML already present, skipping.")
        return True
    try:
        with zipfile.ZipFile(io.BytesIO(fetch(CWE_URL))) as z:
            for n in z.namelist():
                if n.endswith(".xml"):
                    z.extract(n, out)
                    print(f"[+] {n}")
        return True
    except Exception as e:  # noqa: BLE001
        print(f"[!] CWE download failed: {e}")
        print(f"    Download manually: {CWE_URL}\n    Unzip it and put the .xml file here: {out}")
        return False


def get_owasp():
    out = os.path.join(config.RAW_DIR, "owasp")
    os.makedirs(out, exist_ok=True)
    if any(f.endswith(".md") for f in os.listdir(out)):
        print("[=] OWASP cheat sheets already present, skipping.")
        return True
    try:
        count = 0
        with zipfile.ZipFile(io.BytesIO(fetch(OWASP_URL))) as z:
            for n in z.namelist():
                if "/cheatsheets/" in n and n.endswith(".md"):
                    with open(os.path.join(out, os.path.basename(n)), "wb") as f:
                        f.write(z.read(n))
                    count += 1
        print(f"[+] {count} OWASP cheat sheets saved.")
        return count > 0
    except Exception as e:  # noqa: BLE001
        print(f"[!] OWASP download failed: {e}")
        print(f"    Download manually: {OWASP_URL}\n"
              f"    Put the .md files from the 'cheatsheets' folder of the zip here: {out}")
        return False


if __name__ == "__main__":
    ok = get_cwe() & get_owasp()
    print("\nDone. Next step: python ingest.py" if ok else
          "\nSome sources are missing. Follow the instructions above, then run ingest.py.")
    sys.exit(0 if ok else 1)
