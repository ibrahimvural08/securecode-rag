"""snapshot/security_kb.jsonl.gz dosyasını Qdrant'a yükler (internet gerekmez).

Kullanım:  python restore_snapshot.py
"""
import gzip
import json
import os
import sys

from securecode import clients, config

BATCH = 128


def main():
    if not os.path.exists(config.EXPORT_FILE):
        print(f"[!] {config.EXPORT_FILE} bulunamadı.")
        sys.exit(1)
    meta, batch, n, created = None, [], 0, False
    with gzip.open(config.EXPORT_FILE, "rt", encoding="utf-8") as f:
        for line in f:
            rec = json.loads(line)
            if "_meta" in rec:
                meta = rec["_meta"]
                continue
            if not created:
                clients.recreate_collection(len(rec["vector"]))
                created = True
            batch.append(rec)
            if len(batch) >= BATCH:
                clients.upsert(batch)
                n += len(batch)
                batch = []
                print(f"\r    {n} kayıt yüklendi", end="", flush=True)
    if batch:
        clients.upsert(batch)
        n += len(batch)
    print(f"\n[✓] {n} kayıt '{config.COLLECTION}' koleksiyonuna yüklendi.")
    if meta and meta.get("embed_model") != config.EMBED_MODEL:
        print(f"[!] Uyarı: snapshot '{meta['embed_model']}' ile embed edilmiş, "
              f"şu an EMBED_MODEL='{config.EMBED_MODEL}'. Aynı modeli kullan.")


if __name__ == "__main__":
    try:
        main()
    except clients.ServiceError as e:
        print(f"[!] {e}")
        sys.exit(1)
