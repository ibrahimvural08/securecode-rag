"""Ölçülebilir değerlendirme: bulguları beklenen açıklarla (examples/expected.json) karşılaştırır.

Her dosya için bulunan (TP), kaçan (FN) ve yanlış alarm (FP) sayılarını hesaplar, sonucu
eval/ klasörüne kaydeder ve varsa önceki baseline ile karşılaştırır. Model, prompt ya da
bilgi tabanı değiştiğinde aynı testi tekrar çalıştırıp farkı görmek için kullanılır.

Kullanım:
  python evaluate.py                    # örnekleri analiz et + değerlendir
  python evaluate.py --from-reports     # analiz yapmadan reports/*.json üzerinden değerlendir
  python evaluate.py --model llama3.1:8b
  python evaluate.py --save-baseline    # sonucu yeni baseline olarak kaydet
  python evaluate.py --set blindtest    # kör test seti (ayar sırasında hiç kullanılmayan dosyalar)
"""
import argparse
import datetime
import json
import os
import sys

from securecode import analyzer, clients, config

EVAL_DIR = os.path.join(config.BASE_DIR, "eval")
TOL = 2  # satır toleransı


EXACT = {"random", "race", "xxe", "sig", "compare", "amount", "tls"}


def match(expected, finding):
    fam = analyzer._family(finding["cwe"])
    accepted = [expected["cwe"]] + expected.get("alt", [])
    # Sonradan eklenen aileler puanlamayı gevşetmesin: bunlarda yalnızca listedeki CWE'ler sayılır
    fam_ok = finding["cwe"] in accepted or (
        fam not in EXACT and any(fam == analyzer._family(c) for c in accepted))
    line_ok = any(abs(a - b) <= TOL for a in expected["lines"] for b in finding["lines"])
    return fam_ok and line_ok


def score_file(exp_list, findings):
    hit_ids, used = [], set()
    for e in exp_list:
        for i, f in enumerate(findings):
            if match(e, f):
                hit_ids.append(e["id"])
                used.add(i)
                break
    fp = [f for i, f in enumerate(findings)
          if i not in used and not any(match(e, f) for e in exp_list)]
    missed = [e for e in exp_list if e["id"] not in hit_ids]
    return {"expected": len(exp_list), "tp": len(hit_ids), "fn": len(missed), "fp": len(fp),
            "found_ids": hit_ids, "missed": [f"{e['id']} {e['desc']} (satır {e['lines']})"
                                             for e in missed],
            "false_positives": [f"{f['cwe']} satır {f['lines']}: {f['title']}" for f in fp]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--from-reports", action="store_true")
    ap.add_argument("--model", default=None)
    ap.add_argument("--save-baseline", action="store_true")
    ap.add_argument("--mode", default=None, choices=["function", "file"],
                    help="function: fonksiyon bazlı (varsayılan), file: dosya tek parça")
    ap.add_argument("--set", default="examples", help="test seti klasörü (examples / blindtest)")
    args = ap.parse_args()

    EX_DIR = os.path.join(config.BASE_DIR, args.set)
    _m = (args.model or config.CHAT_MODEL).replace(":", "_").replace("/", "_")
    REPORT_DIR = (os.path.join(config.BASE_DIR, "reports") if args.set == "examples" and not args.model
                  else os.path.join(config.BASE_DIR, "reports", args.set, _m))

    with open(os.path.join(EX_DIR, "expected.json"), encoding="utf-8") as f:
        expected = {k: v for k, v in json.load(f).items() if not k.startswith("_")}

    os.makedirs(EVAL_DIR, exist_ok=True)
    os.makedirs(REPORT_DIR, exist_ok=True)
    model = args.model or config.CHAT_MODEL
    results = {}
    for name, exp_list in expected.items():
        base = os.path.splitext(name)[0]
        if args.from_reports:
            with open(os.path.join(REPORT_DIR, base + ".json"), encoding="utf-8") as f:
                rep = json.load(f)
        else:
            with open(os.path.join(EX_DIR, name), encoding="utf-8") as f:
                code = f.read()
            print(f"\n=== {name}")
            try:
                rep = analyzer.analyze(code, filename=name, model=args.model, mode=args.mode)
            except clients.ServiceError:
                raise
            except Exception as e:  # noqa: BLE001  bir dosyadaki hata tüm değerlendirmeyi durdurmasın
                print(f"[!] {name} analiz edilemedi: {type(e).__name__}: {e}")
                rep = {"findings": [], "error": f"{type(e).__name__}: {e}"}
            with open(os.path.join(REPORT_DIR, base + ".json"), "w", encoding="utf-8") as f:
                json.dump(rep, f, ensure_ascii=False, indent=2)
            with open(os.path.join(REPORT_DIR, base + ".md"), "w", encoding="utf-8") as f:
                f.write(analyzer.to_markdown(rep))
        results[name] = score_file(exp_list, rep["findings"])
        if rep.get("injection_lines"):
            results[name]["injection_detected"] = rep["injection_lines"]

    tp = sum(r["tp"] for r in results.values())
    fn = sum(r["fn"] for r in results.values())
    fp = sum(r["fp"] for r in results.values())
    total = tp + fn
    recall = tp / total if total else 0
    precision = tp / (tp + fp) if tp + fp else 0
    mode = args.mode or config.ANALYSIS_MODE
    summary = {"set": args.set, "mode": mode, "model": model, "embed_model": config.EMBED_MODEL,
               "date": datetime.datetime.now().isoformat(timespec="seconds"),
               "expected": total, "tp": tp, "fn": fn, "fp": fp,
               "recall": round(recall, 3), "precision": round(precision, 3), "files": results}

    print("\n" + "=" * 72)
    print(f"{'Dosya':32} {'Beklenen':>8} {'Bulunan':>8} {'Kaçan':>6} {'Yanlış':>7}")
    print("-" * 72)
    for name, r in results.items():
        print(f"{name:32} {r['expected']:>8} {r['tp']:>8} {r['fn']:>6} {r['fp']:>7}")
    print("-" * 72)
    print(f"{'TOPLAM':32} {total:>8} {tp:>8} {fn:>6} {fp:>7}")
    print(f"\nRecall (yakalama oranı): %{recall * 100:.0f}   "
          f"Precision (isabet oranı): %{precision * 100:.0f}   Model: {model}   Set: {args.set}   Mod: {mode}")
    for name, r in results.items():
        for m in r["missed"]:
            print(f"  [kaçan]  {name}: {m}")
        for x in r["false_positives"]:
            print(f"  [yanlış] {name}: {x}")
        if r.get("injection_detected"):
            print(f"  [injection tespit edildi] {name}: satır {r['injection_detected']}")

    safe_model = model.replace(":", "_").replace("/", "_")
    if args.set != "examples":
        safe_model = f"{args.set}_{safe_model}"
    if mode != "function":
        safe_model += f"_{mode}"
    out = os.path.join(EVAL_DIR, f"last_{safe_model}.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)

    base_path = os.path.join(EVAL_DIR, f"baseline_{safe_model}.json")
    if os.path.exists(base_path) and not args.save_baseline:
        with open(base_path, encoding="utf-8") as f:
            b = json.load(f)
        print(f"\nBaseline ({b['date']}) ile karşılaştırma:")
        for k in ("tp", "fn", "fp"):
            d = summary[k] - b[k]
            print(f"  {k.upper()}: {b[k]} -> {summary[k]} ({'+' if d >= 0 else ''}{d})")
        if summary["tp"] < b["tp"] or summary["fp"] > b["fp"]:
            print("  [!] Baseline'a göre gerileme var, değişikliği gözden geçir.")
    if args.save_baseline or not os.path.exists(base_path):
        with open(base_path, "w", encoding="utf-8") as f:
            json.dump(summary, f, ensure_ascii=False, indent=2)
        print(f"\n[✓] Baseline kaydedildi: {base_path}")
    print(f"[✓] Sonuç: {out}")


if __name__ == "__main__":
    try:
        main()
    except clients.ServiceError as e:
        print(f"[!] {e}")
        sys.exit(1)
