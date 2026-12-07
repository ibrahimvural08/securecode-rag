"""RAG tabanlı zafiyet analizi çekirdeği (CLI ve Open WebUI ortak kullanır).

Akış (her kod parçası için):
  1. Dil tespiti + satır numaralandırma
  2. Sink ön taraması (sinks.py) -> riskli satırlar + aday CWE'ler
  3. Retrieval: kodun kendisi + her sink açıklaması ile Qdrant'ta arama,
     aday CWE'lerin ana kayıtlarını doğrudan çekme
  4. LLM: kod + bağlam -> JSON bulgular
  5. Bulguları birleştir, model kaçırdıysa sink uyarılarını ekle
"""
import json
import re

from . import clients, config, fixes, sinks

WINDOW = 140      # satır; daha uzun dosyalar pencerelere bölünür
OVERLAP = 20
CTX_DOC_CHARS = 1300
MAX_CTX_DOCS = 8

SYSTEM_PROMPT = """You are an expert application-security auditor doing a manual source code review.
The code may contain a ZERO-DAY vulnerability: it will NOT match any known CVE, so you must reason
from first principles, not from memory of specific products.

Method:
1. Identify every SOURCE of untrusted data (user input, request params, argv, files, network,
   environment, deserialized data, function parameters of public APIs).
2. Follow that data to every SINK (memory copy, buffer index, SQL, shell, file path, HTML output,
   deserializer, eval, redirect, URL fetch, crypto, authorization decision).
3. Check whether validation, bounds checks, encoding, or authorization happen BEFORE the sink.
   Also look for logic flaws: off-by-one, integer overflow/underflow, sign errors, race conditions
   (TOCTOU), missing authentication/authorization, use-after-free, double free, NULL deref,
   uninitialized memory, hard-coded secrets, weak crypto/randomness.
4. Use the REFERENCE KNOWLEDGE (CWE / OWASP excerpts) to classify each issue with the most
   specific CWE id and to propose a correct fix.

Rules:
- Report only issues that are actually present in the given code; cite exact line numbers.
- Lines marked with "<< SINK" were flagged by a pattern scanner. They are hints, NOT proof:
  confirm or reject them by reasoning about the data flow.
- Prefer one precise finding over many vague ones. If the code is safe, return an empty list.
- "trigger" must describe conceptually what kind of input reaches the flaw (no weaponized exploit).
- "fix" must use real, existing APIs of the language/library. Never invent functions or parameters.
  Show the corrected line(s) of code when possible.
- Each finding covers ONE vulnerability; report different vulnerabilities as separate findings.
- "lines" must list only the line(s) where the dangerous operation happens (usually 1-2 lines).
- "evidence" must be copied EXACTLY from the CODE (the vulnerable line). Only mention variables
  and functions that actually appear in the CODE; the REFERENCE KNOWLEDGE is background material,
  never part of the code under review.
- Inside JSON string values NEVER use the double-quote character ("). Write code with single
  quotes (') or backticks instead, otherwise the JSON breaks.
- Answer with JSON only, using exactly this schema:
{"language": "<language>",
 "findings": [{"title": "<short name>", "cwe": "CWE-<id>", "severity": "critical|high|medium|low",
               "lines": [<int>, ...], "evidence": "<exact code from the vulnerable line>",
               "source": "<where untrusted data comes from>",
               "explanation": "<why it is vulnerable, data flow>",
               "trigger": "<conceptual input that triggers it>",
               "fix": "<concrete code-level fix>"}],
 "summary": "<one or two sentences>"}"""


# CWE -> önem derecesi (modelin tahmini yerine tutarlı değerler)
SEVERITY = {
    "critical": ["CWE-78", "CWE-77", "CWE-94", "CWE-95", "CWE-502", "CWE-98", "CWE-917",
                 "CWE-1336", "CWE-434", "CWE-306", "CWE-287", "CWE-120", "CWE-121",
                 "CWE-122", "CWE-787", "CWE-416", "CWE-415", "CWE-134"],
    "high": ["CWE-89", "CWE-90", "CWE-943", "CWE-22", "CWE-23", "CWE-36", "CWE-611",
             "CWE-918", "CWE-862", "CWE-863", "CWE-639", "CWE-285", "CWE-565", "CWE-798",
             "CWE-347", "CWE-125", "CWE-190", "CWE-191", "CWE-131", "CWE-680", "CWE-129",
             "CWE-193", "CWE-367", "CWE-362", "CWE-1321", "CWE-79", "CWE-88"],
    "medium": ["CWE-327", "CWE-916", "CWE-328", "CWE-330", "CWE-338", "CWE-352", "CWE-601",
               "CWE-209", "CWE-200", "CWE-532", "CWE-295", "CWE-400", "CWE-770", "CWE-1333",
               "CWE-476", "CWE-252", "CWE-457", "CWE-908", "CWE-377", "CWE-384", "CWE-697"],
    "low": ["CWE-489", "CWE-614", "CWE-117", "CWE-1004"],
}
CWE_SEVERITY = {c: sev for sev, cs in SEVERITY.items() for c in cs}

MAX_VERIFY = 8
VERIFY_SYSTEM = """You are an application-security auditor. You will be shown source code and ONE
line that a pattern scanner flagged. Decide whether that line is really exploitable: does
untrusted data (request parameters, user input, files, network, argv, function arguments)
reach it without proper validation, escaping, parameterization or bounds checking?
"fix" must use real, existing APIs; never invent functions or parameters.
Only mention variables and functions that appear in the CODE. If the code already validates,
parameterizes, escapes or bounds-checks the data before this line, answer "vulnerable": false.
Inside JSON string values NEVER use the double-quote character; use single quotes or backticks.
Answer with JSON only:
{"vulnerable": true|false, "title": "<short name>", "cwe": "CWE-<id>",
 "source": "<untrusted data source>", "explanation": "<data flow, why exploitable or why safe>",
 "trigger": "<conceptual input that triggers it>", "fix": "<corrected code>"}"""


def _number(lines, start):
    width = len(str(start + len(lines)))
    return "\n".join(f"{str(start + i).rjust(width)} | {l}" for i, l in enumerate(lines))


def _windows(code):
    lines = code.splitlines()
    if len(lines) <= WINDOW:
        return [(1, lines)]
    out, i = [], 0
    while i < len(lines):
        out.append((i + 1, lines[i:i + WINDOW]))
        if i + WINDOW >= len(lines):
            break
        i += WINDOW - OVERLAP
    return out


def retrieve(code, lang, hits, top_k=None):
    """Kod + sink ipuçlarıyla bilgi tabanından bağlam toplar."""
    top_k = top_k or config.TOP_K
    queries = [f"Security vulnerability in {lang} code:\n{code[:1800]}"]
    seen_desc = set()
    for h in hits:
        if h["desc"] not in seen_desc:
            seen_desc.add(h["desc"])
            queries.append(f"{lang} {h['desc']}: {h['code']} ({', '.join(h['cwes'])})")
    queries = queries[:6]

    docs = {}
    vecs = clients.embed(queries, is_query=True)
    for qi, v in enumerate(vecs):
        for p in clients.search(v, limit=top_k if qi == 0 else 3):
            pid = p["id"]
            score = p.get("score", 0) + (0.05 if qi > 0 else 0)
            if pid not in docs or docs[pid]["score"] < score:
                docs[pid] = {"score": score, "payload": p["payload"]}

    # Sink'lerin işaret ettiği CWE'lerin ana kayıtlarını garanti et
    hinted = []
    for h in hits:
        for c in h["cwes"]:
            if c not in hinted:
                hinted.append(c)
    for p in clients.get_by_cwe(hinted[:5]):
        if p["id"] not in docs:
            docs[p["id"]] = {"score": 0.5, "payload": p["payload"]}

    ranked = sorted(docs.values(), key=lambda d: -d["score"])[:MAX_CTX_DOCS]
    return [d["payload"] for d in ranked]


def _build_user_prompt(numbered, lang, hits, ctx_docs, filename):
    ref = "\n\n".join(
        f"[{i + 1}] ({d.get('source', '?').upper()}) {d.get('title', '')}\n"
        f"{d.get('text', '')[:CTX_DOC_CHARS]}" for i, d in enumerate(ctx_docs))
    ref = "(Background material only. It is NOT part of the code under review.)\n\n" + ref
    hint_lines = {h["line"] for h in hits}
    marked = "\n".join(
        (l + "   << SINK") if int(l.split("|", 1)[0].strip() or 0) in hint_lines else l
        for l in numbered.splitlines())
    hint_txt = "\n".join(f"- line {h['line']}: {h['desc']} ({', '.join(h['cwes'])})"
                         for h in hits[:25]) or "- (none)"
    return (f"REFERENCE KNOWLEDGE:\n{ref}\n\n"
            f"SCANNER HINTS:\n{hint_txt}\n\n"
            f"FILE: {filename or 'input'}  LANGUAGE: {lang}\n"
            f"CODE (line | source):\n{marked}\n\n"
            "Audit this code and answer with the JSON schema.")


def _parse_json(txt):
    try:
        return json.loads(txt)
    except json.JSONDecodeError:
        m = re.search(r"\{.*\}", txt, re.S)
        if m:
            try:
                return json.loads(m.group(0))
            except json.JSONDecodeError:
                return None
    return None


def _norm_cwe(c):
    m = re.search(r"(\d+)", str(c or ""))
    return f"CWE-{m.group(1)}" if m else "CWE-unknown"


def _clean_findings(data, valid_lines):
    out = []
    for f in (data or {}).get("findings", []) or []:
        if not isinstance(f, dict):
            continue
        lines = []
        for x in f.get("lines") or []:
            try:
                x = int(x)
            except (TypeError, ValueError):
                continue
            if x in valid_lines:
                lines.append(x)
        sev = str(f.get("severity", "medium")).lower()
        out.append({
            "title": str(f.get("title", "Unnamed issue"))[:120],
            "cwe": _norm_cwe(f.get("cwe")),
            "severity": sev if sev in ("critical", "high", "medium", "low") else "medium",
            "lines": sorted(set(lines)),
            "source": str(f.get("source", "")),
            "explanation": str(f.get("explanation", "")),
            "trigger": str(f.get("trigger", "")),
            "fix": str(f.get("fix", "")),
            "evidence": str(f.get("evidence", "")),
        })
    return out


# Birbirine yakın CWE'ler aynı aileden sayılır (model 863 der, tarayıcı 639 der gibi)
FAMILIES = {
    "sqli": ["CWE-89", "CWE-564", "CWE-943", "CWE-90"],
    "cmd": ["CWE-78", "CWE-77", "CWE-88"],
    "code": ["CWE-94", "CWE-95", "CWE-1336", "CWE-917"],
    "path": ["CWE-22", "CWE-23", "CWE-36", "CWE-73", "CWE-98", "CWE-829"],
    "xss": ["CWE-79", "CWE-80", "CWE-81", "CWE-83", "CWE-116"],
    "deser": ["CWE-502"],
    "mem": ["CWE-119", "CWE-120", "CWE-121", "CWE-122", "CWE-787", "CWE-125", "CWE-131",
            "CWE-129", "CWE-193", "CWE-680", "CWE-805", "CWE-806"],
    "int": ["CWE-190", "CWE-191", "CWE-194", "CWE-195", "CWE-681"],
    "authz": ["CWE-284", "CWE-285", "CWE-639", "CWE-862", "CWE-863", "CWE-565", "CWE-784",
              "CWE-287", "CWE-306", "CWE-602", "CWE-807"],
    "crypto": ["CWE-327", "CWE-328", "CWE-916", "CWE-759", "CWE-760"],
    "secret": ["CWE-798", "CWE-259", "CWE-321", "CWE-256"],
    "info": ["CWE-200", "CWE-209", "CWE-532", "CWE-536", "CWE-537", "CWE-489"],
    "free": ["CWE-416", "CWE-415", "CWE-825"],
    "fmt": ["CWE-134"],
}
FAMILY_SEVERITY = {"sqli": "high", "cmd": "critical", "code": "critical", "path": "high",
                   "xss": "high", "deser": "critical", "mem": "critical", "int": "high",
                   "authz": "high", "crypto": "medium", "secret": "high", "info": "medium",
                   "free": "critical", "fmt": "critical"}
CWE_FAMILY = {c: fam for fam, cs in FAMILIES.items() for c in cs}


def _family(cwe):
    return CWE_FAMILY.get(cwe, cwe)


def _same_family(cwe, cwes):
    return any(_family(cwe) == _family(c) for c in cwes)


def _is_covered(hit, findings):
    """Aynı aileden bir bulgu bu satırı (±2) zaten içeriyorsa kapsanmış say."""
    for f in findings:
        if _same_family(f["cwe"], hit["cwes"]) and \
                any(abs(l - hit["line"]) <= 2 for l in f["lines"]):
            return True
    return False


def _scanner_supports(f, hits):
    return any(_is_covered(h, [f]) for h in hits)


def _norm_ws(t):
    return re.sub(r"\s+", "", t or "")


def _evidence_ok(f, lines):
    """Modelin alıntıladığı kod gerçekten dosyada var mı? (uydurma bulgu filtresi)"""
    ev = _norm_ws(f.get("evidence"))
    if len(ev) < 4:
        return None  # alıntı yok -> bilinmiyor
    return ev[:60] in _norm_ws("\n".join(lines))


def _ask_verify(numbered, lang, line, code_line, suspicion, cwes, ctx_docs, model):
    docs = [d for d in ctx_docs if d.get("cwe_id") in cwes or
            any(c in (d.get("cwe_ids") or []) for c in cwes)][:2] or ctx_docs[:2]
    ref = "\n\n".join(f"{d.get('title', '')}\n{d.get('text', '')[:900]}" for d in docs)
    prompt = (f"REFERENCE KNOWLEDGE (background only, NOT part of the code):\n{ref}\n\n"
              f"LANGUAGE: {lang}\nCODE:\n{numbered}\n\n"
              f"FLAGGED LINE {line}: {code_line}\n"
              f"Suspicion: {suspicion} ({', '.join(cwes)})\n"
              "Is this line vulnerable? Answer with the JSON schema.")
    data = _parse_json(clients.chat([{"role": "system", "content": VERIFY_SYSTEM},
                                     {"role": "user", "content": prompt}],
                                    model=model, json_mode=True))
    return data if isinstance(data, dict) else {}


TRACE_HINT = ("Trace it step by step: which variable reaches this line, on which line is that "
              "variable assigned, and does its value come from the user (request, form, cookie, "
              "argv, stdin, file, network)? If yes and nothing sanitizes it, it is vulnerable.")


def _tidy(text):
    """JSON kesilmesiyle yarım kalmış metni temizler ('os.popen(' gibi)."""
    t = str(text or "").strip()
    if not t:
        return ""
    broken = (t.count("(") > t.count(")") or t.count("`") % 2 == 1 or
              t.endswith(("(", "=", ",", "[", "{", ":")))
    if broken:
        cut = max(t.rfind(". "), t.rfind("; "))
        t = t[:cut + 1].strip() if cut > 15 else ""
        t = t.rstrip("(=,[{:` ")
    return t


def _merge_text(old, new):
    """Doğrulama cevabı daha doluysa onu kullan."""
    return new if len(str(new or "")) > len(str(old or "")) + 10 else old


def analyze(code, filename="", model=None, progress=print, verify=True):
    lang = sinks.detect_language(filename, code)
    findings, all_hits, summaries, refs = [], [], [], []
    dismissed_hits, dismissed_findings = [], []
    wins = _windows(code)
    for wi, (start, lines) in enumerate(wins):
        chunk = "\n".join(lines)
        numbered = _number(lines, start)
        hits = sinks.scan(chunk, lang, line_offset=start - 1)
        all_hits += hits
        progress(f"[*] Parça {wi + 1}/{len(wins)} (satır {start}-{start + len(lines) - 1}): "
                 f"{len(hits)} riskli satır, bilgi tabanı aranıyor...")
        ctx = retrieve(chunk, lang, hits)
        refs += [d.get("title", "") for d in ctx]
        prompt = _build_user_prompt(numbered, lang, hits, ctx, filename)
        progress(f"[*] Model analiz ediyor ({model or config.CHAT_MODEL}); CPU'da biraz sürebilir...")
        data = None
        for _ in range(2):
            data = _parse_json(clients.chat([{"role": "system", "content": SYSTEM_PROMPT},
                                             {"role": "user", "content": prompt}],
                                            model=model, json_mode=True))
            if data is not None:
                break
        valid = set(range(start, start + len(lines)))
        win = _clean_findings(data, valid)
        if data and data.get("summary"):
            summaries.append(str(data["summary"]))

        # 1) Modelin bulguları: tarayıcı desteklemiyorsa ya da alıntı uydurmaysa tekrar sor
        kept = []
        for f in win:
            if not f["lines"]:
                dismissed_findings.append(f)
                continue
            supported = _scanner_supports(f, hits)
            ev = _evidence_ok(f, lines)
            if not verify or (supported and ev is not False):
                kept.append(f)
                continue
            ln = f["lines"][0]
            progress(f"[*] Bulgu doğrulanıyor: satır {ln} {f['cwe']}...")
            v = _ask_verify(numbered, lang, ln, lines[ln - start].strip(),
                            f"{f['title']}: {f['explanation'][:300]}", [f["cwe"]], ctx, model)
            if v.get("vulnerable") is True:
                for k in ("explanation", "trigger", "fix", "source"):
                    f[k] = _merge_text(f[k], v.get(k))
                kept.append(f)
            else:
                dismissed_findings.append(f)

        # 2) Modelin değinmediği riskli satırları tek tek sor
        if verify:
            by_line = {}
            for h in hits:
                if not _is_covered(h, kept):
                    by_line.setdefault(h["line"], []).append(h)
            for ln, hs in list(by_line.items())[:MAX_VERIFY]:
                cwes = list(dict.fromkeys(c for h in hs for c in h["cwes"]))
                progress(f"[*] Satır {ln} doğrulanıyor ({', '.join(cwes)})...")
                v = _ask_verify(numbered, lang, ln, hs[0]["code"],
                                "; ".join(h["desc"] for h in hs), cwes, ctx, model)
                if v.get("vulnerable") is not True:
                    # Küçük modeller tek soruda fazla iyimser olabiliyor: veri akışını
                    # adım adım izlemesini isteyerek bir kez daha sor
                    v = _ask_verify(numbered, lang, ln, hs[0]["code"],
                                    "; ".join(h["desc"] for h in hs) + ". " + TRACE_HINT,
                                    cwes, ctx, model)
                if v.get("vulnerable") is True:
                    cwe = _norm_cwe(v.get("cwe"))
                    if not _same_family(cwe, cwes):
                        cwe = cwes[0]
                    kept += _clean_findings({"findings": [{**v, "cwe": cwe, "lines": [ln]}]},
                                            valid)
                elif any(h["desc"] in sinks.STRONG for h in hs):
                    h = next(h for h in hs if h["desc"] in sinks.STRONG)
                    f = _clean_findings({"findings": [{
                        "title": h["desc"].capitalize(), "cwe": h["cwes"][0], "lines": [ln],
                        "source": "",
                        "explanation": f"High-confidence dangerous pattern: {h['desc']} in `{h['code']}`. "
                                       "The model could not confirm the data flow; review it manually.",
                        "trigger": "", "fix": ""}]}, valid)
                    for x in f:
                        x["confidence"] = "pattern"
                    kept += f
                else:
                    dismissed_hits += hs
        findings += kept

    # Tekrarları birleştir (aynı aile + aynı ilk satır)
    merged = []
    for f in findings:
        dup = next((m for m in merged if _family(m["cwe"]) == _family(f["cwe"]) and
                    any(abs(a - b) <= 2 for a in m["lines"] for b in f["lines"])), None)
        if dup:
            dup["lines"] = sorted(set(dup["lines"] + f["lines"]))
            for k in ("explanation", "trigger", "fix", "source"):
                dup[k] = _merge_text(dup[k], f[k])
        else:
            merged.append(f)
    findings = merged
    for f in findings:
        fam = _family(f["cwe"])
        f["severity"] = CWE_SEVERITY.get(f["cwe"]) or FAMILY_SEVERITY.get(fam, f["severity"])
        f["reference_fix"] = fixes.reference_fix(fam, lang)
        for k in ("source", "explanation", "trigger", "fix"):
            if not (k == "explanation" and f.get("confidence") == "pattern"):
                f[k] = _tidy(f[k])
        if f["reference_fix"]:
            f["fix"] = ""  # modelin düzeltmesi yerine doğrulanmış referans gösterilir

    dismissed_keys = {(h["line"], h["desc"]) for h in dismissed_hits}
    warnings, dismissed, seen = [], [], set()
    for h in all_hits:
        k = (h["line"], h["desc"])
        if _is_covered(h, findings) or k in seen:
            continue
        seen.add(k)
        (dismissed if k in dismissed_keys else warnings).append(h)

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: (sev_rank[f["severity"]], f["lines"][:1] or [0]))
    return {
        "file": filename or "input",
        "language": lang,
        "model": model or config.CHAT_MODEL,
        "findings": findings,
        "scanner_warnings": warnings,
        "dismissed_warnings": dismissed,
        "dismissed_findings": dismissed_findings,
        "summary": " ".join(dict.fromkeys(summaries)),
        "references": list(dict.fromkeys(r for r in refs if r))[:10],
    }


SEV_ICON = {"critical": "🟥", "high": "🟧", "medium": "🟨", "low": "🟩"}


def to_markdown(rep):
    md = [f"# Güvenlik Analizi: `{rep['file']}`",
          f"**Dil:** {rep['language']}  |  **Model:** {rep['model']}  |  "
          f"**Bulgu:** {len(rep['findings'])}", ""]
    if rep["summary"]:
        md += [f"> {rep['summary']}", ""]
    if not rep["findings"]:
        md += ["Model doğrulanmış bir açık raporlamadı.", ""]
    for i, f in enumerate(rep["findings"], 1):
        lines = ", ".join(map(str, f["lines"])) or "?"
        md += [f"## {i}. {SEV_ICON[f['severity']]} {f['title']} ({f['cwe']}, {f['severity']})",
               f"- **Satır:** {lines}"]
        if f.get("confidence") == "pattern":
            md.append("- **Güven:** desen tabanlı tespit (model veri akışını doğrulayamadı)")
        if f["source"]:
            md.append(f"- **Güvenilmeyen veri kaynağı:** {f['source']}")
        md.append(f"- **Neden açık:** {f['explanation']}")
        if f["trigger"]:
            md.append(f"- **Nasıl tetiklenir:** {f['trigger']}")
        if f["fix"]:
            md.append(f"- **Düzeltme:** {f['fix']}")
        if f.get("reference_fix"):
            md += ["- **Güvenli kod örneği:**", "```", f["reference_fix"], "```"]
        md.append("")
    if rep["scanner_warnings"]:
        md += ["## Ek tarayıcı uyarıları (düşük güven, elle kontrol edin)"]
        for h in rep["scanner_warnings"][:15]:
            md.append(f"- Satır {h['line']}: {h['desc']} ({', '.join(h['cwes'])}) — `{h['code']}`")
        md.append("")
    if rep.get("dismissed_warnings"):
        md += ["## Modelin güvenli bulduğu tarayıcı uyarıları"]
        for h in rep["dismissed_warnings"][:15]:
            md.append(f"- Satır {h['line']}: {h['desc']} ({', '.join(h['cwes'])}) — `{h['code']}`")
        md.append("")
    if rep.get("dismissed_findings"):
        md += ["## Doğrulamada elenen model bulguları"]
        for f in rep["dismissed_findings"][:10]:
            ls = ", ".join(map(str, f["lines"])) or "?"
            md.append(f"- Satır {ls}: {f['title']} ({f['cwe']})")
        md.append("")
    if rep["references"]:
        md += ["## Kullanılan bilgi tabanı kaynakları"] + [f"- {r}" for r in rep["references"]]
    return "\n".join(md)
