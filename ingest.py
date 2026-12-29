"""Embeds the knowledge base and loads it into Qdrant.

Sources (whichever exist):
  kb/curated/*.md   -> hand-written vulnerability pattern cards shipped with the project
  kb/raw/cwe/*.xml  -> MITRE CWE (via download_kb.py)
  kb/raw/owasp/*.md -> OWASP Cheat Sheets (via download_kb.py)
  kb/examples/*.jsonl.gz -> vulnerable/fixed code examples (via tools/build_dataset.py)

Usage:  python ingest.py            (embeds only new/changed records and deletes those no longer
                                     in the sources; resumes where it stopped if interrupted)
        python ingest.py --rebuild  (rebuilds the collection from scratch)
        python ingest.py --dry-run  (shows what would be done without writing anything)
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
        print(f"[+] Curated pattern cards: {len(c)} chunks")
        chunks += c
    for xml in glob.glob(os.path.join(config.RAW_DIR, "cwe", "*.xml")):
        c = kb_parse.parse_cwe(xml)
        print(f"[+] CWE ({os.path.basename(xml)}): {len(c)} weaknesses")
        chunks += c
    owasp = os.path.join(config.RAW_DIR, "owasp")
    if os.path.isdir(owasp):
        c = kb_parse.parse_markdown_dir(owasp, "owasp")
        print(f"[+] OWASP cheat sheets: {len(c)} chunks")
        chunks += c
    if os.path.isdir(config.EXAMPLES_DIR):
        c = kb_parse.parse_examples(config.EXAMPLES_DIR)
        print(f"[+] Vulnerable code examples: {len(c)} records")
        chunks += c
    return chunks


def existing():
    """Records in the collection: id -> text."""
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
        print("[!] No sources found. Run first: python download_kb.py")
        sys.exit(1)
    if not any(c["payload"]["source"] == "cwe" for c in chunks):
        print("[!] Warning: no CWE data, continuing with curated/OWASP only.")
    for c in chunks:
        c["id"] = str(uuid.uuid5(uuid.NAMESPACE_URL, c["key"]))
    total = len(chunks)

    print(f"[*] {len(chunks)} chunks in total. Embedding model: {config.EMBED_MODEL}")
    fresh = args.rebuild or not clients.collection_exists()
    old = {} if fresh else existing()
    stale = set(old) - {c["id"] for c in chunks}
    chunks = [c for c in chunks if old.get(c["id"]) != c["text"]]
    print(f"[*] To embed: {len(chunks)}, unchanged: {total - len(chunks)}, to delete: {len(stale)}")
    if args.dry_run:
        return
    if fresh:
        dim = len(clients.embed(["test"])[0])
        clients.recreate_collection(dim)
        print(f"[*] Collection '{config.COLLECTION}' created (size={dim}).")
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
            print(f"    {done}/{len(chunks)}  (~{eta:.0f} s left)", flush=True)
    print(f"[✓] Done: {len(chunks)} new records, {total} in total, {time.time() - t0:.0f} s.")
    print("Next step: python analyze.py examples\\c_buffer_overflow.c")


if __name__ == "__main__":
    try:
        main()
    except clients.ServiceError as e:
        print(f"[!] {e}")
        sys.exit(1)
