"""Bilgi tabanını embed edip Qdrant'a yükler.

Kaynaklar (hangisi varsa):
  kb/curated/*.md   -> projeyle gelen, elle hazırlanmış zafiyet desen kartları
  kb/raw/cwe/*.xml  -> MITRE CWE (download_kb.py ile)
  kb/raw/owasp/*.md -> OWASP Cheat Sheets (download_kb.py ile)

Kullanım:  python ingest.py            (koleksiyonu sıfırdan kurar)
           python ingest.py --limit 50 (hızlı deneme için ilk 50 chunk)
"""
import argparse
import glob
import os
import sys
import time
import uuid

from securecode import clients, config, kb_parse

BATCH = 16


def collect():
    chunks = []
    if os.path.isdir(config.CURATED_DIR):
        c = kb_parse.parse_markdown_dir(config.CURATED_DIR, "curated")
        print(f"[+] Curated desen kartları: {len(c)} chunk")
        chunks += c
    for xml in glob.glob(os.path.join(config.RAW_DIR, "cwe", "*.xml")):
        c = kb_parse.parse_cwe(xml)
        print(f"[+] CWE ({os.path.basename(xml)}): {len(c)} zafiyet")
        chunks += c
    owasp = os.path.join(config.RAW_DIR, "owasp")
    if os.path.isdir(owasp):
        c = kb_parse.parse_markdown_dir(owasp, "owasp")
        print(f"[+] OWASP cheat sheets: {len(c)} chunk")
        chunks += c
    return chunks


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=0)
    args = ap.parse_args()

    chunks = collect()
    if not chunks:
        print("[!] Hiç kaynak bulunamadı. Önce: python download_kb.py")
        sys.exit(1)
    if not any(c["payload"]["source"] == "cwe" for c in chunks):
        print("[!] Uyarı: CWE verisi yok, sadece curated/OWASP ile devam ediliyor.")
    if args.limit:
        chunks = chunks[:args.limit]

    print(f"[*] Toplam {len(chunks)} chunk. Embedding modeli: {config.EMBED_MODEL}")
    dim = len(clients.embed(["test"])[0])
    clients.recreate_collection(dim)
    print(f"[*] '{config.COLLECTION}' koleksiyonu oluşturuldu (boyut={dim}).")

    t0 = time.time()
    for i in range(0, len(chunks), BATCH):
        batch = chunks[i:i + BATCH]
        vecs = clients.embed([c["text"] for c in batch])
        points = [{
            "id": str(uuid.uuid5(uuid.NAMESPACE_URL, c["key"])),
            "vector": v,
            "payload": {**c["payload"], "text": c["text"]},
        } for c, v in zip(batch, vecs)]
        clients.upsert(points)
        done = i + len(batch)
        rate = done / max(time.time() - t0, 1e-6)
        eta = (len(chunks) - done) / max(rate, 1e-6)
        print(f"\r    {done}/{len(chunks)}  (~{eta:.0f} sn kaldı)", end="", flush=True)
    print(f"\n[✓] Bitti: {len(chunks)} chunk, {time.time() - t0:.0f} sn.")
    print("Sıradaki adım: python analyze.py examples\\c_buffer_overflow.c")


if __name__ == "__main__":
    try:
        main()
    except clients.ServiceError as e:
        print(f"[!] {e}")
        sys.exit(1)
