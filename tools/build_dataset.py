"""Builds the dataset of vulnerable/fixed code examples.

Converts sources in different formats to one schema, filters them, assigns CWE labels, removes
duplicates and balances the result. Output: kb/examples/*.jsonl.gz + kb/DATASET.md (quality report).

The raw sources are not in the repo (CVEfixes alone is 1.2 GB). Expected folder layout:
  RAW/cvefixes/*.parquet          huggingface.co/datasets/hitoshura25/cvefixes
  RAW/codeql/repo/                github.com/github/codeql
  RAW/dpo/dpo.json                huggingface.co/datasets/CyberNative/Code_Vulnerability_Security_DPO
  RAW/git/gosec, RAW/git/psalm    github.com/securego/gosec, github.com/vimeo/psalm
  RAW/gosecmeta/issue.go          gosec/issue/issue.go (rule -> CWE mapping)
  RAW/fsb/messages.xml            github.com/find-sec-bugs/find-sec-bugs
  RAW/scp/*.jsonl                 huggingface.co/datasets/ismailtasdelen/SecureCodePairs

Usage:  python tools/build_dataset.py RAW            (needs pyarrow, only for this tool)

Schema: key, source, origin, lang, cwe_id, cve, title, why, vulnerable, fixed
The test sets (examples/, blindtest/) and DPO v2 are deliberately NOT used, so that the exam
questions do not leak into the study notes.
"""
import ast
import collections
import difflib
import glob
import gzip
import hashlib
import html
import json
import os
import re
import sys
import xml.etree.ElementTree as ET

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from securecode import sinks  # noqa: E402

LANGS = {"c", "cpp", "python", "php", "java", "javascript", "csharp", "go", "ruby", "rust", "shell"}
LANG_ALIAS = {"c++": "cpp", "c#": "csharp", "kotlin": "java", "typescript": "javascript",
              "node.js": "javascript", "bash": "shell", "jsp": "java"}
# MITRE entries that are categories (not weaknesses) or carry no information
VAGUE = {"CWE-264", "CWE-399", "CWE-189", "CWE-254", "CWE-310", "CWE-19", "CWE-17", "CWE-16",
         "CWE-255", "CWE-275", "CWE-388", "CWE-361", "CWE-320", "CWE-1", "CWE-18", "CWE-21"}
MAX_CODE = 2200       # character limit for one piece of code
MAX_LINES = 60
# Upper limit per source for the same language + CWE, so similar examples do not drown out variety
CAP_CWE_LANG = {"cvefixes": 100, "gosec": 30, "dpo": 25}
CAP_REPO = 25         # maximum examples from one project

DROPS = collections.Counter()


def norm_lang(x):
    x = (x or "").strip().lower()
    x = LANG_ALIAS.get(x, x)
    return x if x in LANGS else None


def cwe(x):
    m = re.search(r"(\d+)", str(x or ""))
    return f"CWE-{int(m.group(1))}" if m else None


def squash(t):
    """Code without comments and whitespace: used to detect duplicates and meaningless changes."""
    t = re.sub(r"/\*.*?\*/", "", t or "", flags=re.S)
    t = re.sub(r"(?m)(^|\s)(//|#(?!include|define|if|else|endif)).*$", "", t)
    return re.sub(r"\s+", "", t)


def dedent(t):
    lines = [l.rstrip() for l in (t or "").expandtabs(4).strip("\n").splitlines()]
    pad = min((len(l) - len(l.lstrip()) for l in lines if l.strip()), default=0)
    out = "\n".join(l[pad:] for l in lines)
    return re.sub(r"\n{3,}", "\n\n", out).strip("\n")


def rec(source, lang, cwe_id, title, why, vulnerable, fixed="", origin="", cve=None):
    return {"source": source, "lang": lang, "cwe_id": cwe_id, "cve": cve,
            "title": re.sub(r"\s+", " ", title or "").strip()[:160],
            "why": re.sub(r"\s+", " ", why or "").strip()[:700],
            "vulnerable": dedent(vulnerable), "fixed": dedent(fixed), "origin": origin}


# ------------------------------------------------------------------ CVEfixes
SKIP_PATH = re.compile(r"(?i)(^|/)(tests?|specs?|__tests__|testing|testdata|fixtures?|vendor|node_modules|"
                       r"third_?party|dist|build|docs?|examples?|demo|locales?|migrations?)/|"
                       r"\.min\.|[._-](test|spec)\.|(^|/)test_|_test\.|changelog|version|setup\.py$")
TRIVIAL = re.compile(r"^\s*(//.*|#(?!\s*(if|define)).*|/?\*.*|import\b.*|from\s+\S+\s+import\b.*|using\s+[\w.]+;|"
                     r"use\s+[\w\\:{}, ]+;|(?!return|delete|throw|break|goto|continue)[A-Za-z_]\w*[\w\s*&]*\s\**\w+;|require_once\b.*|.*version.{0,5}[=:].*|[{}()\[\];,\s]*)$", re.I)

# A plain constant assignment does not fix a vulnerability either (except secret/setting lines)
LITERAL = re.compile(r"^\s*(?!.*(?i:pass|secret|key|token|debug|verif|secure|allow))"
                     r"([A-Za-z_][\w\s*]*\s)?\*?\$?\w+\s*:?=\s*([\"'][^\"']*[\"']|-?\d+|NULL|null|None|nil|true|false|\[\]|\{\})\s*[;,]?\s*$")

# Vague or very general CWEs: if the description names exactly one vulnerability type, use that one
GENERIC = VAGUE | {"CWE-707", "CWE-74", "CWE-20", "CWE-664", "CWE-693", "CWE-703", "CWE-697", "CWE-94"}
NAMED = [(re.compile(rx, re.I), f"CWE-{c}") for rx, c in [
    (r"cross[- ]?site scripting|\bXSS\b", 79), (r"sql injection|\bSQLi\b", 89),
    (r"(path|directory) traversal|zip[- ]?slip", 22), (r"(os |shell )?command injection", 78),
    (r"cross[- ]?site request forgery|\bCSRF\b", 352), (r"server[- ]side request forgery|\bSSRF\b", 918),
    (r"xml external entit|\bXXE\b", 611), (r"open redirect", 601), (r"prototype pollution", 1321),
    (r"use[- ]after[- ]free", 416), (r"double[- ]free", 415), (r"null pointer dereference", 476),
    (r"out[- ]of[- ]bounds read|buffer over-?read", 125), (r"out[- ]of[- ]bounds write", 787),
    (r"integer overflow", 190), (r"format string", 134), (r"divi(de|sion)[- ]by[- ]zero", 369),
    (r"(heap|stack)-based buffer overflow", 787), (r"\bReDoS\b|regular expression denial", 1333),
    (r"deserializ", 502), (r"race condition", 362), (r"ldap injection", 90), (r"infinite loop", 835),
    (r"template injection|\bSSTI\b", 1336), (r"memory leak", 401), (r"timing attack|constant[- ]time", 208),
    (r"session fixation", 384), (r"insecure direct object reference|\bIDOR\b", 639)]]


def refine(cid, desc):
    """Resolves a vague CWE from the description; leaves it alone if several types are mentioned."""
    known = cwe(cid) if (cid or "").startswith("CWE-") else None
    if known and known not in GENERIC:
        return known
    found = {c for rx, c in NAMED if rx.search(desc)}
    return found.pop() if len(found) == 1 else (known if known not in VAGUE else None)


def parse_diff(diff):
    """Returns [(path, function_header, [(mark, line), ...])]."""
    out, path, cur = [], None, None
    for l in diff.splitlines():
        if l.startswith("diff --git"):
            path, cur = None, None
        elif l.startswith("+++ "):
            path = l[4:].strip()
            path = path[2:] if path.startswith("b/") else path
        elif l.startswith("--- ") and cur is None:
            continue
        elif l.startswith("@@"):
            m = re.match(r"@@ .*? @@ ?(.*)", l)
            cur = (path, m.group(1) if m else "", [])
            out.append(cur)
        elif cur is not None and l[:1] in ("+", "-", " ", ""):
            cur[2].append((l[:1] or " ", l[1:]))
    return out


def window(rows, pad=9):
    """Takes the surroundings of the changed lines; drops unrelated body if the function is long."""
    ch = [i for i, (s, _) in enumerate(rows) if s != " "]
    a, b = max(0, ch[0] - pad), min(len(rows), ch[-1] + pad + 1)
    return rows[a:b]


def cve_text(raw):
    try:
        v = ast.literal_eval(raw)
        return next((d["value"] for d in v if d.get("lang") == "en"), "")
    except (ValueError, SyntaxError, TypeError, KeyError):
        return ""


def load_cvefixes(raw):
    names = cwe_names()
    import pyarrow.parquet as pq
    cols = ["cve_id", "cwe_id", "repo_url", "hash", "cve_description", "diff_with_context"]
    for f in sorted(glob.glob(os.path.join(raw, "cvefixes", "*.parquet"))):
        for r in pq.read_table(f, columns=cols).to_pylist():
            desc = cve_text(r["cve_description"])
            cid = refine(r["cwe_id"], desc)
            if cid != r["cwe_id"] and cid:
                DROPS["(info) cve: CWE resolved from description"] += 1
            if not cid:
                DROPS["cve: vague CWE"] += 1
                continue
            hunks, diff = [], r["diff_with_context"] or ""
            if len(diff) > 150_000:
                DROPS["cve: scattered commit"] += 1
                continue
            for path, head, rows in parse_diff(diff):
                lang = sinks.EXT_LANG.get(os.path.splitext(path or "")[1].lower())
                if lang not in LANGS or SKIP_PATH.search(path):
                    continue
                real = [t for s, t in rows if s != " " and not TRIVIAL.match(t) and not LITERAL.match(t)]
                if real:
                    hunks.append((path, head, rows, lang, len(real)))
            if not hunks:
                DROPS["cve: no code change"] += 1
                continue
            # In scattered commits it is unclear which part fixed the vulnerability
            if len(hunks) > 4 or len({h[0] for h in hunks}) > 2:
                DROPS["cve: scattered commit"] += 1
                continue
            if len(desc) < 40 or desc.startswith("**"):
                DROPS["cve: no description"] += 1
                continue

            def relevance(h):  # files/functions named in the description come first
                words = set(re.findall(r"\w{4,}", h[1] + " " + os.path.basename(h[0])))
                return (-sum(w in desc for w in words), h[4])
            for path, head, rows, lang, n in sorted(hunks, key=relevance)[:2]:
                if n > 25:
                    DROPS["cve: change too large"] += 1
                    continue
                w = window(rows)
                bad = "\n".join(t for s, t in w if s != "+")
                good = "\n".join(t for s, t in w if s != "-")
                fn = re.findall(r"([\w:~]+)\s*\(", head)
                yield {**rec("cvefixes", lang, cid, f"{names.get(cid, '')} in {os.path.basename(path)}"
                             + (f" {fn[0]}()" if fn else ""), desc, bad, good,
                             f"{r['repo_url']}/commit/{r['hash']}", r["cve_id"]),
                       "_repo": r["repo_url"], "_rank": n}


# ------------------------------------------------------------------ CodeQL
GOODN = re.compile(r"(?i)(good|fixed|safe|correct|secure|sanit|valid)")
BADN = re.compile(r"(?i)(bad|wrong|unsafe|insecure|incorrect|vuln|unsanit|invalid)")
CODEQL_LANG = {"cpp": "cpp", "csharp": "csharp", "go": "go", "java": "java", "javascript": "javascript",
               "python": "python", "ruby": "ruby", "rust": "rust"}


def flat(el):
    return re.sub(r"\s+", " ", "".join(el.itertext())).strip() if el is not None else ""


def qhelp_parts(path, depth=0):
    """(overview, recommendation, [sample code]) ; follows <include> files."""
    ov, recm, samples = "", "", []
    try:
        root = ET.fromstring(re.sub(r"<!DOCTYPE.*?>", "", open(path, encoding="utf-8").read(), flags=re.S))
    except (ET.ParseError, OSError, UnicodeDecodeError):
        return ov, recm, samples
    for el in root.iter():
        if el.tag == "overview":
            ov += flat(el)
        elif el.tag == "recommendation":
            recm += flat(el)
        elif el.tag == "include" and depth < 3:
            a, b, c = qhelp_parts(os.path.join(os.path.dirname(path), el.get("src", "")), depth + 1)
            ov, recm, samples = ov + a, recm + b, samples + c
        elif el.tag == "sample":
            src = el.get("src")
            if src:
                try:
                    p = os.path.join(os.path.dirname(path), src)
                    samples.append((os.path.basename(src), open(p, encoding="utf-8").read()))
                except (OSError, UnicodeDecodeError):
                    pass
            elif el.text:
                samples.append(("", el.text))
    return ov, recm, samples


def split_marked(code):
    """Splits a single file that has BAD and GOOD sections."""
    parts = re.split(r"(?mi)^(?=[ \t]*(?://|#|/\*+|\*)\s*(?:BAD|GOOD|WRONG|CORRECT)\b)", code)
    if len(parts) < 2:
        return None
    bad = [p for p in parts[1:] if re.match(r"(?i)\s*\W+\s*(BAD|WRONG)", p)]
    good = [p for p in parts[1:] if re.match(r"(?i)\s*\W+\s*(GOOD|CORRECT)", p)]
    return ("\n".join(bad), "\n".join(good)) if bad else None


def load_codeql(raw):
    base = os.path.join(raw, "codeql", "repo")
    for q in sorted(glob.glob(os.path.join(base, "**", "*.qhelp"), recursive=True)):
        rel = os.path.relpath(q, base).replace("\\", "/")
        lang = CODEQL_LANG.get(rel.split("/")[0])
        ql = q[:-6] + ".ql"
        if not lang or not os.path.exists(ql):
            continue
        meta = open(ql, encoding="utf-8").read()[:3000]
        cwes = [cwe(c) for c in re.findall(r"external/cwe/cwe-(\d+)", meta)]
        if not cwes:
            DROPS["codeql: no CWE"] += 1
            continue
        name = re.search(r"@name (.+)", meta)
        ov, recm, samples = qhelp_parts(q)
        pairs, bad, good = [], [], []
        for fn, code in samples:
            sp = split_marked(code)
            if sp:
                pairs.append(sp)
            elif GOODN.search(fn) and not BADN.search(fn):
                good.append(code)
            elif BADN.search(fn) or not bad:
                bad.append(code)
            elif len(good) < len(bad):
                good.append(code)
            else:
                bad.append(code)
        for i, b in enumerate(bad):
            pairs.append((b, good[i] if i < len(good) else (good[-1] if good else "")))
        why = ov[:430] + (" Fix: " + recm[:260] if recm else "")
        for b, g in pairs[:4]:
            yield rec("codeql", lang, cwes[0], name.group(1) if name else "", why, b, g,
                      f"github/codeql {rel}")


# ------------------------------------------------------------------ MITRE CWE examples
def xcode(el):
    """Converts code in the CWE XML to plain text, keeping the indentation."""
    out = [""]

    def add(t, ind):
        t = re.sub(r"\s+", " ", t or "")
        if out[-1] == "":
            t = t.lstrip()
            if t:
                out[-1] = "    " * ind
        out[-1] += t

    def walk(e, ind):
        add(e.text, ind)
        for c in e:
            tag = c.tag.split("}")[-1]
            if tag == "br":
                out.append("")
            elif tag in ("div", "p"):
                deeper = ind + (1 if "margin-left" in (c.get("style") or "") else 0)
                out.append("")
                walk(c, deeper)
                out.append("")
            else:
                walk(c, ind)
            add(c.tail, ind)
    walk(el, 0)
    return re.sub(r"\n{2,}", "\n", "\n".join(l.rstrip() for l in out)).strip("\n")


def load_cwe(_raw):
    for path in glob.glob(os.path.join(ROOT, "kb", "raw", "cwe", "*.xml")):
        for w in ET.parse(path).getroot().iter():
            if w.tag.split("}")[-1] != "Weakness" or w.get("Status") in ("Deprecated", "Obsolete"):
                continue
            for ex in w.iter():
                if ex.tag.split("}")[-1] != "Demonstrative_Example":
                    continue
                bad, good, body = {}, {}, []
                for c in ex:
                    tag = c.tag.split("}")[-1]
                    if tag == "Example_Code":
                        lang = norm_lang(c.get("Language"))
                        if lang and c.get("Nature") in ("Bad", "Good"):
                            (bad if c.get("Nature") == "Bad" else good).setdefault(lang, []).append(xcode(c))
                    elif tag in ("Intro_Text", "Body_Text"):
                        body.append(flat(c))
                for lang, codes in bad.items():
                    for i, code in enumerate(codes):
                        if lang == "python" and not parses(code):  # the XML lost the indentation
                            DROPS["mitre: broken indentation"] += 1
                            continue
                        g = good.get(lang, [])
                        yield rec("mitre", lang, f"CWE-{w.get('ID')}", w.get("Name"), " ".join(body), code,
                                  g[i] if i < len(g) else "", f"MITRE CWE-{w.get('ID')}")


def parses(code):
    try:
        ast.parse(code)
        return True
    except (SyntaxError, ValueError):
        return False


# ------------------------------------------------------------------ gosec (Go)
def load_gosec(raw):
    src = open(os.path.join(raw, "gosecmeta", "issue.go"), encoding="utf-8").read()
    rule_cwe = dict(re.findall(r'"(G\d+)":\s*"(\d+)"', src))
    for f in sorted(glob.glob(os.path.join(raw, "git", "gosec", "testutils", "g*_samples.go"))):
        rule = os.path.basename(f).split("_")[0].upper()
        text = open(f, encoding="utf-8").read()
        m = re.search(r"//\s*SampleCode\w+\s*[-:]?\s*(.+)", text)
        title = m.group(1).strip() if m and not re.fullmatch(r"G\d+", m.group(1).strip()) else ""
        if rule not in rule_cwe:
            DROPS["gosec: no CWE"] += 1
            continue
        blocks = [(c, int(n)) for c, n in re.findall(r"\{\[\]string\{\s*`([^`]*)`\s*,?\s*\},\s*(\d+),", text)]
        safe = [c for c, n in blocks if n == 0]
        for code, n in blocks:
            if n == 0:
                continue
            best = max(safe, key=lambda s: difflib.SequenceMatcher(None, code, s).ratio(), default="")
            # In gosec "0 findings" does not mean safe: vulnerabilities the tool misses are tested this way too.
            # Only a nearby example clearly marked as safe counts as a fix.
            if best and (difflib.SequenceMatcher(None, code, best).ratio() < 0.6
                         or not re.search(r"(?i)//.*\b(safe|secure|fixed|valid|no issue)\b", best)
                         or re.search(r"(?i)//.*\b(not|un|in)[ -]?(safe|secure)|false negative|limitation", best)):
                best = ""
            yield rec("gosec", "go", f"CWE-{rule_cwe[rule]}", title, title, code, best, f"securego/gosec {rule}")


# ------------------------------------------------------------------ Psalm (PHP), find-sec-bugs (Java)
PSALM_CWE = {"Eval": 95, "Callable": 470, "Extract": 621, "File": 22, "Header": 113, "Html": 79,
             "HtmlAttribute": 79, "Include": 98, "Ldap": 90, "Nosql": 943, "Redirect": 601, "SSRF": 918,
             "Shell": 78, "Sql": 89, "StackTrace": 209, "HardcodedSecret": 798, "TextWithQuotes": 79,
             "TimingComparison": 208, "Unserialize": 502, "Xpath": 643, "Cookie": 565, "Sleep": 400,
             "UserSecret": 200, "SystemSecret": 200, "UrlScheme": 79, "UrlPath": 22, "LlmPrompt": 1427}


def load_psalm(raw):
    for f in sorted(glob.glob(os.path.join(raw, "git", "psalm", "docs", "running_psalm", "issues", "Tainted*.md"))):
        kind = os.path.basename(f)[7:-3]
        if kind not in PSALM_CWE:
            continue
        md = open(f, encoding="utf-8").read()
        blocks = re.findall(r"```php\n(.*?)```", md, re.S)
        why = re.sub(r"(?s)```.*?```|^#.*$|\[([^\]]*)\]\([^)]*\)", r"\1", md, flags=re.M)
        if blocks:
            yield rec("psalm", "php", f"CWE-{PSALM_CWE[kind]}", f"Tainted {kind}",
                      why.split("reported by")[-1].split(".", 1)[-1], blocks[0],
                      blocks[1] if len(blocks) > 1 else "", f"vimeo/psalm Tainted{kind}")


def load_fsb(raw):
    text = open(os.path.join(raw, "fsb", "messages.xml"), encoding="utf-8").read()
    for typ, body in re.findall(r'(?s)<BugPattern type="(\w+)">(.*?)</BugPattern>', text):
        m = re.search(r"cwe\.mitre\.org/data/definitions/(\d+)", body)
        title = re.search(r"<ShortDescription>(.*?)</ShortDescription>", body)
        if not m or typ.startswith("SCALA") or "Scala" in (title.group(1) if title else ""):
            continue
        det = body.split("<Details>")[-1]
        why = html.unescape(re.sub(r"<[^>]+>", " ", re.split(r"<b>|<pre>", det.replace("<![CDATA[", ""))[0]))
        cut = re.split(r"(?i)<b>\s*(?:Solution|Safe|Correct|Secure)[^<]*</b>", det)
        pre = [[html.unescape(re.sub(r"<[^>]+>", "", p)) for p in re.findall(r"(?s)<pre>(.*?)</pre>", part)]
               for part in cut]
        good = [p for part in pre[1:] for p in part]
        for i, b in enumerate(pre[0][:3]):
            yield rec("findsecbugs", "java", f"CWE-{m.group(1)}", title.group(1) if title else typ, why, b,
                      good[min(i, len(good) - 1)] if good else "", f"find-sec-bugs {typ}")


def load_scp(raw):
    for f in glob.glob(os.path.join(raw, "scp", "*.jsonl")):
        for l in open(f, encoding="utf-8"):
            r = json.loads(l)
            lang = norm_lang(r.get("language"))
            if not lang:
                continue
            clean = [re.sub(r"\\+$", "", (r.get(k) or "").replace("\\n", "\n"), flags=re.M)
                     for k in ("vulnerable_code", "secure_code")]
            yield rec("securecodepairs", lang, cwe(r.get("cwe")), r.get("title"),
                      f"{r.get('description')} {r.get('root_cause')} Fix: {r.get('fix')}", *clean,
                      f"SecureCodePairs {r['id']}")


# ------------------------------------------------------------------ DPO v1 (synthetic: strict filter)
# In a sample read by hand, some of the "chosen" (fixed) codes were broken or still vulnerable.
# Therefore: (1) evidence of the vulnerability is required in the vulnerable code, (2) a fix is taken only
# if it contains a safe construct, lacks the vulnerable pattern and is not corrupted; otherwise the record stays without a fix.
CONCAT = r"[\"'`]\s*(\+|\.|%|&|<<)\s*[\w$(@]|#\{|\$\{|\{\w+\}|[\"'][^\"'\n]*\$\w|\.format\s*\(|[Ss]printf"
SQL = r"(?i)\b(select\s.+\sfrom|insert\s+into|update\s.+\sset|delete\s+from)\b"
MEM = {"c", "cpp"}
# (description pattern, CWE, languages, evidence all required in the vulnerable code, safe construct required in the fix)
DPO_RULES = [
    (r"sql injection", 89, None, [SQL, CONCAT],
     r"(?i)prepare|bind|SqlParameter|Parameters\.Add|\?|@\w+|\$\d|%s|setString|sanitize_sql"),
    (r"cross-?site scripting|xss", 79, None,
     [r"innerHTML|document\.write|\becho\b|Response\.Write|html_safe|\braw\b|\.html\(|render_template_string|"
      r"res\.(send|write)|getWriter|Fprintf",
      r"(?i)\$_(GET|POST|REQUEST)|req\.|request|params|location|\.value|input|URL\.Query|FormValue"],
     r"(?i)htmlspecialchars|htmlentities|textContent|escape|encode|sanitize|innerText|html/template|createTextNode"),
    (r"command injection", 78, None,
     [r"\b(system|exec\w*|popen|shell_exec|passthru|ProcessBuilder|Process\.Start|spawn|Command|subprocess\.\w+)\b",
      r"(?i)input|request|req\.|\$_|argv|args|params|gets|scan|command|cmd"],
     r"(?i)escapeshell|shellescape|execFile|shell\s*=\s*False|whitelist|allowed|shlex"),
    (r"path traversal|directory traversal", 22, None,
     [r"(?i)\b(open|fopen|readFile\w*|file_get_contents|include|File\.\w+|new File|FileReader|send_?file|ReadFile)\b",
      r"(?i)\$_|req\.|request|params|argv|input|filename|file_?path"],
     r"(?i)basename|realpath|resolve|canonical|startsWith|start_with|secure_filename|filepath\.(Clean|Base)"),
    (r"deserializ|unserialize|pickle", 502, None,
     [r"pickle\.loads?|\bunserialize\s*\(|readObject|Marshal\.load|YAML\.load\b|yaml\.load\b|BinaryFormatter|"
      r"TypeNameHandling|node-serialize"],
     r"(?i)json|safe_load|SafeLoader|allowed_classes|ObjectInputFilter|resolveClass"),
    (r"xml external entit|xxe", 611, None, [r"(?i)xml|DocumentBuilder|SAX"],
     r"(?i)disallow-doctype|external-general|DtdProcessing|XmlResolver|resolve_entities|defusedxml|disable_entity"),
    (r"\beval\b", 95, {"python", "php", "javascript", "ruby"}, [r"\beval\s*\("],
     r"(?i)literal_eval|JSON\.parse|json|parseInt|intval|whitelist|allowed"),
    (r"format string", 134, MEM, [r"\bf?printf\s*\(\s*(stderr\s*,\s*)?[A-Za-z_]\w*\s*[,)]"], r"\"%s"),
    (r"buffer overflow|strcpy|strcat|sprintf|\bgets\b", 120, MEM,
     [r"\b(strcpy|strcat|sprintf|gets|memcpy|scanf)\s*\(|cin\s*>>"],
     r"strncpy|snprintf|fgets|strlcpy|std::string|sizeof|setw"),
    (r"use[- ]after[- ]free|dangling pointer", 416, MEM, [r"(?s)(delete|free\s*\().+?;.+(->|\*|<<|printf)"],
     r"nullptr|NULL|unique_ptr|shared_ptr"),
    (r"double free", 415, MEM, [r"(?s)(delete|free\s*\().*(delete|free\s*\()"], r"nullptr|NULL|unique_ptr"),
    (r"prototype pollution", 1321, {"javascript"}, [r"\[\w+\]\s*=(?!=)|\bmerge\w*\(|\bextend\("],
     r"__proto__|hasOwn|Object\.create\(null"),
    (r"file upload", 434, None, [r"(?i)move_uploaded_file|upload"], r"(?i)extension|mime|finfo|allowed"),
    (r"open redirect|unvalidated redirect", 601, None,
     [r"(?i)redirect|header\s*\(|location", r"(?i)\$_|req\.|request|params|query"],
     r"(?i)allowed|whitelist|parse_url|url_from|IsLocalUrl|startsWith"),
    (r"hard-?coded (credential|password|secret|key)", 798, None,
     [r"(?i)(password|passwd|secret|api_?key|token)\w*[\"']?\s*(:|=|=>|:=)\s*[\"'][^\"'\s]{4,}"],
     r"(?i)getenv|environ|process\.env|ENV\[|Environment"),
    (r"weak (hash|crypto|encrypt)|\bmd5\b|\bsha-?1\b", 327, None, [r"(?i)\bmd5|sha-?1\b|\bDES\b|\bECB\b|\brc4"],
     r"(?i)bcrypt|sha-?256|sha-?512|password_hash|argon|scrypt|pbkdf2|GCM"),
]
DPO_RULES = [(re.compile(a, re.I), c, ls, [re.compile(e) for e in ev], re.compile(ok))
             for a, c, ls, ev, ok in DPO_RULES]
# Generation error: prose mixed into the end of a code line ("connection.Open();Bs", "...; developer.")
GARBLE = re.compile(r"(?m)[;{})]\s*(?!//|#|/\*|\*|--)[A-Za-z][A-Za-z' ]*\.?[ \t]*$")
GARBLE_OK = re.compile(r"[;{})]\s*(end|do|else|then|return|try|finally|break|in|of|and|or|not|is|as|async|from|"
                       r"throws \w+|const|noexcept|override|catch|error|string|bool|int)\s*$")


def garbled(code):
    return any((GARBLE.search(l) and not GARBLE_OK.search(l)) or re.search(r"[;{})]\s*[^\x00-\x7f]", l)
               for l in code.splitlines())


def fence(t):
    m = re.search(r"```[\w+#]*\n(.*?)```", t or "", re.S)
    return m.group(1) if m else ""


def balanced(c):
    return c.count("{") == c.count("}") and c.count("(") == c.count(")")


def load_dpo(raw):
    for i, l in enumerate(open(os.path.join(raw, "dpo", "dpo.json"), encoding="utf-8")):
        r = json.loads(l)
        lang = norm_lang(r["lang"])
        if not lang:
            DROPS["dpo: language out of scope"] += 1
            continue
        bad, good = fence(r["rejected"]), fence(r["chosen"])
        hit = next((x for x in DPO_RULES if x[0].search(r["vulnerability"]) and (not x[2] or lang in x[2])), None)
        if not hit:
            DROPS["dpo: CWE could not be derived"] += 1
            continue
        _, c, _, ev, ok = hit
        if not all(e.search(bad) for e in ev) or (c == 89 and not any(
                SQL_LINE.search(x) and re.search(CONCAT, x) for x in bad.splitlines())):
            DROPS["dpo: no evidence in the code"] += 1
            continue
        if not balanced(bad) or garbled(bad) or (lang == "python" and not parses(bad)):
            DROPS["dpo: broken code"] += 1
            continue
        proven = (ok.search(good) and not ok.search(bad) and balanced(good) and not garbled(good)
                  and (lang != "python" or parses(good))
                  and (len(ev) == 1 and not ev[0].search(good) or len(ev) > 1))
        if c == 89 and proven:  # a query that is still concatenated in the fix does not count as evidence
            proven = not any(SQL_LINE.search(x) and re.search(CONCAT, x) for x in good.splitlines())
        if not proven:
            DROPS["dpo: fix could not be proven (only the vulnerable code was kept)"] += 1
        yield rec("dpo", lang, f"CWE-{c}", r["vulnerability"], r["vulnerability"], bad, good if proven else "",
                  f"CyberNative DPO #{i}")


SQL_LINE = re.compile(SQL)

# ------------------------------------------------------------------ shared filter
# Priority order: for duplicates and quotas, the source listed first wins
LOADERS = [("codeql", load_codeql), ("mitre", load_cwe), ("findsecbugs", load_fsb), ("psalm", load_psalm),
           ("gosec", load_gosec), ("securecodepairs", load_scp), ("cvefixes", load_cvefixes), ("dpo", load_dpo)]


def test_fingerprints():
    fp = set()
    for d in ("examples", "blindtest"):
        for f in glob.glob(os.path.join(ROOT, d, "*")):
            if not f.endswith(".json"):
                fp.update(shingles(open(f, encoding="utf-8").read()))
    return fp


def shingles(code, k=5):
    t = re.findall(r"\w+|[^\w\s]", code)
    return {hash(tuple(t[i:i + k * 3])) for i in range(max(1, len(t) - k * 3))}


def valid(r, names):
    v = r["vulnerable"]
    if not r["cwe_id"] or r["cwe_id"] in VAGUE or r["cwe_id"] not in names:
        return "invalid CWE"
    if len(squash(v)) < 25:
        return "code too short"
    if len(v) > MAX_CODE or v.count("\n") + 1 > MAX_LINES:
        return "code too long"
    if r["fixed"] and squash(r["fixed"]) == squash(v):
        return "fix changes only comments/whitespace"
    if any(sinks.INJECTION_RX.search(r[k]) for k in ("why", "vulnerable", "fixed")):
        return "contains instructions to an AI"
    if max(map(len, v.splitlines())) > 400:
        return "minified code"
    return None


def cwe_names():
    out = {}
    for path in glob.glob(os.path.join(ROOT, "kb", "raw", "cwe", "*.xml")):
        for w in ET.parse(path).getroot().iter():
            if w.tag.split("}")[-1] == "Weakness":
                out[f"CWE-{w.get('ID')}"] = w.get("Name")
    return out


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    raw, names, tests = sys.argv[1], cwe_names(), test_fingerprints()
    seen, per, repo, final = set(), collections.Counter(), collections.Counter(), collections.defaultdict(list)
    raw_n = collections.Counter()
    for src, loader in LOADERS:
        items = []
        for r in loader(raw):
            raw_n[src] += 1
            if len(r["fixed"]) > MAX_CODE:
                r["fixed"] = r["fixed"][:MAX_CODE].rsplit("\n", 1)[0] + "\n..."
            why = valid(r, names)
            if why:
                DROPS[f"{src}: {why}"] += 1
                continue
            items.append(r)
        # Small, focused fixes first: if the quota fills up, the large ones are dropped
        items.sort(key=lambda r: (r.get("_rank", 0), len(r["vulnerable"])))
        for r in items:
            h = hashlib.sha1((r["lang"] + squash(r["vulnerable"])).encode()).hexdigest()
            sh = shingles(r["vulnerable"])
            if h in seen:
                DROPS[f"{src}: duplicate"] += 1
                continue
            if len(sh & tests) > 0.3 * len(sh):
                DROPS[f"{src}: overlaps with the test sets"] += 1
                continue
            k = (r["lang"], r["cwe_id"])
            if per[(src, *k)] >= CAP_CWE_LANG.get(src, 10**9):
                DROPS[f"{src}: language+CWE quota full"] += 1
                continue
            if r.get("_repo") and repo[r["_repo"]] >= CAP_REPO:
                DROPS[f"{src}: project quota full"] += 1
                continue
            seen.add(h)
            per[(src, *k)] += 1
            repo[r.pop("_repo", None)] += 1
            r.pop("_rank", None)
            r["key"] = f"ex:{src}:{h[:16]}"
            r["cwe_name"] = names[r["cwe_id"]]
            r["title"] = r["title"] or r["cwe_name"]
            r["why"] = r["why"] or f"{r['cwe_id']}: {r['cwe_name']}"
            final[src].append(r)

    out = os.path.join(ROOT, "kb", "examples")
    os.makedirs(out, exist_ok=True)
    for src, rows in final.items():
        # mtime=0: no git diff unless the content changes
        with open(os.path.join(out, f"{src}.jsonl.gz"), "wb") as fh, \
                gzip.GzipFile(fileobj=fh, mode="wb", mtime=0, filename="") as gz:
            for r in rows:
                gz.write((json.dumps(r, ensure_ascii=False) + "\n").encode("utf-8"))
    report(final, raw_n)


SRC_INFO = {
    "cvefixes": ("CVEfixes (fix commits of real CVEs)", "Apache-2.0 / CC BY 4.0; code under its own project's license"),
    "codeql": ("GitHub CodeQL query documentation", "MIT"),
    "mitre": ("MITRE CWE example code", "CWE Terms of Use"),
    "findsecbugs": ("Find Security Bugs (Java)", "LGPL-3.0"),
    "psalm": ("Psalm taint documentation (PHP)", "MIT"),
    "gosec": ("gosec samples (Go)", "Apache-2.0"),
    "securecodepairs": ("SecureCodePairs", "MIT"),
    "dpo": ("CyberNative DPO v1 (synthetic, filtered)", "Apache-2.0"),
}


def report(final, raw_n):
    rows = [r for v in final.values() for r in v]
    paired = sum(bool(r["fixed"]) for r in rows)
    langs = collections.Counter(r["lang"] for r in rows)
    fams = collections.Counter(r["cwe_id"] for r in rows)
    nm = {r["cwe_id"]: r["cwe_name"] for r in rows}
    md = ["# Dataset report", "",
          "This file is generated by `tools/build_dataset.py`; do not edit it by hand.", "",
          f"- **Code examples:** {len(rows)}",
          f"- **Vulnerable + fixed pairs:** {paired} ({100 * paired // max(1, len(rows))}%)",
          f"- **Distinct CWEs:** {len(fams)}",
          f"- **Distinct real CVEs:** {len({r['cve'] for r in rows if r['cve']})}",
          f"- **Languages:** {len(langs)}", "",
          "## Sources", "", "| Source | Candidates | Kept | License |", "|---|---:|---:|---|"]
    for s, v in final.items():
        md.append(f"| {SRC_INFO[s][0]} | {raw_n[s]} | {len(v)} | {SRC_INFO[s][1]} |")
    md += ["", "Candidates: records that passed the source's own pre-filter and entered the shared filter.", "",
           "## Languages", "", "| Language | Examples |", "|---|---:|"]
    md += [f"| {k} | {n} |" for k, n in langs.most_common()]
    md += ["", "## 30 most frequent CWEs", "", "| CWE | Name | Examples |", "|---|---|---:|"]
    md += [f"| {k} | {nm[k]} | {n} |" for k, n in fams.most_common(30)]
    md += ["", "## Dropped records", "", "| Reason | Count |", "|---|---:|"]
    md += [f"| {k} | {n} |" for k, n in DROPS.most_common()]
    with open(os.path.join(ROOT, "kb", "DATASET.md"), "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(md) + "\n")
    print("\n".join(md))


if __name__ == "__main__":
    main()
