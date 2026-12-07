"""Qdrant koleksiyonunu (vektörler + metinler) tek dosyaya aktarır.

Çıktı: snapshot/security_kb.jsonl.gz
Bu dosya teslim paketine konur; hoca restore_snapshot.py ile yeniden embed
etmeden, internetsiz yükler. Qdrant sürümünden bağımsızdır.
"""
import gzip
import json
import os
import sys

from securecode import clients, config


def main():
    if not clients.collection_exists():
        print(f"[!] '{config.COLLECTION}' koleksiyonu yok. Önce ingest.py çalıştır.")
        sys.exit(1)
    os.makedirs(os.path.dirname(config.EXPORT_FILE), exist_ok=True)
    n, offset = 0, None
    with gzip.open(config.EXPORT_FILE, "wt", encoding="utf-8") as f:
        f.write(json.dumps({"_meta": {"collection": config.COLLECTION,
                                      "embed_model": config.EMBED_MODEL}}) + "\n")
        while True:
            pts, offset = clients.scroll(limit=256, offset=offset)
            for p in pts:
                vec = p["vector"]
                f.write(json.dumps({"id": p["id"], "vector": vec, "payload": p["payload"]},
                                   ensure_ascii=False) + "\n")
                n += 1
            print(f"\r    {n} kayıt", end="", flush=True)
            if offset is None:
                break
    size = os.path.getsize(config.EXPORT_FILE) / 1e6
    print(f"\n[✓] {n} kayıt -> {config.EXPORT_FILE} ({size:.1f} MB)")


if __name__ == "__main__":
    try:
        main()
    except clients.ServiceError as e:
        print(f"[!] {e}")
        sys.exit(1)
