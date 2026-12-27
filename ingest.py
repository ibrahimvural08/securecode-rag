"""Bilgi tabanını embed edip Qdrant'a yükler.

Kaynaklar (hangisi varsa):
  kb/curated/*.md   -> projeyle gelen, elle hazırlanmış zafiyet desen kartları
  kb/raw/cwe/*.xml  -> MITRE CWE (download_kb.py ile)
  kb/raw/owasp/*.md -> OWASP Cheat Sheets (download_kb.py ile)
  kb/examples/*.jsonl.gz -> zafiyetli/düzeltilmiş kod örnekleri (tools/build_dataset.py ile)

Kullanım:  python ingest.py            (yalnızca yeni/değişen kayıtları embed eder, artık
                                        kaynakta olmayanları siler; yarıda kesilirse kaldığı yerden sürer)
           python ingest.py --rebuild  (koleksiyonu sıfırdan kurar)
           python ingest.py --dry-run  (hiçbir şey yazmadan ne yapılacağını gösterir)
"""
import argparse
import glob
import os
import sys
import time
import uuid

from securecode import clients, config, kb_parse

BATCH = 32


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
    if os.path.isdir(config.EXAMPLES_DIR):
        c = kb_parse.parse_examples(config.EXAMPLES_DIR)
        print(f"[+] Zafiyetli kod örnekleri: {len(c)} kayıt")
        chunks += c
    return chunks


def existing():
    """Koleksiyondaki kayıtlar: id -> metin."""
    out, offset = {}, None
    while True:
        pts, offset = clients.scroll(limit=1000, offset=offset, with_vector=False)
        out.update({p["id"]: p["payload"].get("text") for p in pts})
        if offset is None:
            return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    chunks = collect()
    if not chunks:
        print("[!] Hiç kaynak bulunamadı. Önce: python download_kb.py")
        sys.exit(1)
    if not any(c["payload"]["source"] == "cwe" for c in chunks):
        print("[!] Uyarı: CWE verisi yok, sadece curated/OWASP ile devam ediliyor.")
    for c in chunks:
        c["id"] = str(uuid.uuid5(uuid.NAMESPACE_URL, c["key"]))
    total = len(chunks)

    print(f"[*] Toplam {len(chunks)} chunk. Embedding modeli: {config.EMBED_MODEL}")
    fresh = args.rebuild or not clients.collection_exists()
    old = {} if fresh else existing()
    stale = set(old) - {c["id"] for c in chunks}
    chunks = [c for c in chunks if old.get(c["id"]) != c["text"]]
    print(f"[*] Embed edilecek: {len(chunks)}, aynı kalan: {total - len(chunks)}, silinecek: {len(stale)}")
    if args.dry_run:
        return
    if fresh:
        dim = len(clients.embed(["test"])[0])
        clients.recreate_collection(dim)
        print(f"[*] '{config.COLLECTION}' koleksiyonu oluşturuldu (boyut={dim}).")
    else:
        clients.ensure_indexes()
    if stale:
        clients.delete_points(stale)

    t0 = time.time()
    for i in range(0, len(chunks), BATCH):
        batch = chunks[i:i + BATCH]
        vecs = clients.embed([c.get("embed_text", c["text"]) for c in batch])
        points = [{
            "id": c["id"],
            "vector": v,
            "payload": {**c["payload"], "text": c["text"]},
        } for c, v in zip(batch, vecs)]
        clients.upsert(points)
        done = i + len(batch)
        rate = done / max(time.time() - t0, 1e-6)
        eta = (len(chunks) - done) / max(rate, 1e-6)
        if done % 320 < BATCH or done == len(chunks):
            print(f"    {done}/{len(chunks)}  (~{eta:.0f} sn kaldı)", flush=True)
    print(f"[✓] Bitti: {len(chunks)} yeni kayıt, toplam {total}, {time.time() - t0:.0f} sn.")
    print("Sıradaki adım: python analyze.py examples\\c_buffer_overflow.c")


if __name__ == "__main__":
    try:
        main()
    except clients.ServiceError as e:
        print(f"[!] {e}")
        sys.exit(1)
