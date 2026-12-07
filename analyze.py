"""Kod dosyasını (veya klasörü) RAG ile güvenlik açığı için analiz eder.

Kullanım:
  python analyze.py examples\\c_buffer_overflow.c
  python analyze.py hedef_klasor\\               (içindeki tüm kaynak dosyalar)
  python analyze.py dosya.php --model llama3.1:8b
  type dosya.c | python analyze.py -            (stdin)

Raporlar reports/ klasörüne .md ve .json olarak da kaydedilir.
"""
import argparse
import json
import os
import sys

from securecode import analyzer, clients, config, sinks

MAX_FILE_BYTES = 200_000


def iter_files(paths):
    for p in paths:
        if os.path.isdir(p):
            for root, _, files in os.walk(p):
                for f in sorted(files):
                    if os.path.splitext(f)[1].lower() in sinks.EXT_LANG:
                        yield os.path.join(root, f)
        else:
            yield p


def main():
    ap = argparse.ArgumentParser(description="SecureCode-RAG zafiyet analizi")
    ap.add_argument("paths", nargs="+", help="dosya, klasör veya '-' (stdin)")
    ap.add_argument("--model", default=None, help=f"Ollama modeli (varsayılan {config.CHAT_MODEL})")
    ap.add_argument("--out", default=os.path.join(config.BASE_DIR, "reports"))
    ap.add_argument("--json", action="store_true", help="ekrana JSON bas")
    ap.add_argument("--mode", default=None, choices=["function", "file"],
                    help="function: her fonksiyon ayrı incelenir (varsayılan), file: dosya tek parça")
    ap.add_argument("--no-verify", action="store_true",
                    help="riskli satırları tek tek doğrulama adımını atla (daha hızlı)")
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    targets = [("-", sys.stdin.read())] if args.paths == ["-"] else None
    if targets is None:
        targets = []
        for f in iter_files(args.paths):
            if os.path.getsize(f) > MAX_FILE_BYTES:
                print(f"[!] {f} çok büyük, atlandı.")
                continue
            with open(f, encoding="utf-8", errors="replace") as fh:
                targets.append((f, fh.read()))

    for name, code in targets:
        rep = analyzer.analyze(code, filename=os.path.basename(name) if name != "-" else "stdin",
                               model=args.model, verify=not args.no_verify, mode=args.mode)
        md = analyzer.to_markdown(rep)
        base = os.path.splitext(os.path.basename(name if name != "-" else "stdin"))[0]
        with open(os.path.join(args.out, base + ".md"), "w", encoding="utf-8") as fh:
            fh.write(md)
        with open(os.path.join(args.out, base + ".json"), "w", encoding="utf-8") as fh:
            json.dump(rep, fh, ensure_ascii=False, indent=2)
        print("\n" + (json.dumps(rep, ensure_ascii=False, indent=2) if args.json else md))
        print(f"\n[✓] Rapor kaydedildi: {os.path.join(args.out, base + '.md')}\n")


if __name__ == "__main__":
    try:
        main()
    except clients.ServiceError as e:
        print(f"[!] {e}")
        sys.exit(1)
