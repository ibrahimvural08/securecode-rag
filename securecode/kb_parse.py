"""Turns the raw sources into RAG chunks.

Each chunk: {"key", "text", "payload"}. "text" is what gets embedded and shown to the model.
"""
import difflib
import glob
import gzip
import json
import os
import re
import xml.etree.ElementTree as ET

MAX_CWE_CHARS = 3800
MAX_MD_CHARS = 2400


def _tag(el):
    return el.tag.split("}", 1)[-1]


def _text(el):
    """Converts CWE fields that contain XHTML to plain text, keeping line breaks."""
    if el is None:
        return ""
    parts = []

    def walk(e):
        t = _tag(e)
        if e.text:
            parts.append(e.text)
        for c in e:
            walk(c)
            if _tag(c) in ("br", "div", "p", "li", "tr"):
                parts.append("\n")
            if c.tail:
                parts.append(c.tail)
        if t in ("p", "div") and parts and not parts[-1].endswith("\n"):
            parts.append("\n")

    walk(el)
    txt = "".join(parts)
    txt = re.sub(r"[ \t]+", " ", txt)
    txt = re.sub(r"\n\s*\n+", "\n", txt)
    return txt.strip()


def _find(el, name):
    for c in el:
        if _tag(c) == name:
            return c
    return None


def _findall(el, path):
    """Namespace-independent lookup for paths like 'A/B'."""
    cur = [el]
    for step in path.split("/"):
        cur = [c for p in cur for c in p if _tag(c) == step]
    return cur


def parse_cwe(xml_path):
    tree = ET.parse(xml_path)
    root = tree.getroot()
    chunks = []
    for w in root.iter():
        if _tag(w) != "Weakness":
            continue
        if w.get("Status") in ("Deprecated", "Obsolete"):
            continue
        cid = f"CWE-{w.get('ID')}"
        name = w.get("Name", "")
        desc = _text(_find(w, "Description"))
        ext = _text(_find(w, "Extended_Description"))
        langs = sorted({l.get("Name") or l.get("Class") for l in
                        _findall(w, "Applicable_Platforms/Language")} - {None})
        mitig = [_text(_find(m, "Description")) for m in
                 _findall(w, "Potential_Mitigations/Mitigation")]
        conseq = sorted({_text(i) for i in _findall(w, "Common_Consequences/Consequence/Impact")})

        bad, good = [], []
        for ex in _findall(w, "Demonstrative_Examples/Demonstrative_Example"):
            for code in _findall(ex, "Example_Code"):
                snippet = _text(code)
                if not snippet:
                    continue
                lang = code.get("Language", "")
                item = f"[{lang}]\n{snippet[:700]}"
                (bad if code.get("Nature") == "Bad" else good).append(item)

        parts = [f"{cid}: {name}",
                 f"Abstraction: {w.get('Abstraction', '')}",
                 f"Languages: {', '.join(langs) or 'Language-Independent'}",
                 f"Description: {desc}"]
        if ext:
            parts.append(f"Details: {ext[:900]}")
        if conseq:
            parts.append(f"Impact: {', '.join(conseq)}")
        if bad:
            parts.append("Vulnerable example:\n" + "\n---\n".join(bad[:2]))
        if good:
            parts.append("Fixed example:\n" + good[0])
        if mitig:
            parts.append("Mitigations:\n- " + "\n- ".join(m[:300] for m in mitig[:4] if m))
        text = "\n".join(parts)[:MAX_CWE_CHARS]
        chunks.append({
            "key": f"cwe:{cid}",
            "text": text,
            "payload": {"source": "cwe", "cwe_id": cid, "title": f"{cid} {name}",
                        "languages": langs},
        })
    return chunks


def _split_md(md, max_chars):
    """Splits Markdown by headings and, if needed, by paragraphs."""
    sections, title, buf = [], "", []
    for line in md.splitlines():
        if re.match(r"^#{1,3} ", line):
            if buf:
                sections.append((title, "\n".join(buf).strip()))
            title, buf = line.lstrip("# ").strip(), []
        else:
            buf.append(line)
    if buf:
        sections.append((title, "\n".join(buf).strip()))

    out = []
    for title, body in sections:
        if len(body) < 80:
            continue
        cur = ""
        for para in re.split(r"\n\s*\n", body):
            if len(cur) + len(para) > max_chars and cur:
                out.append((title, cur.strip()))
                cur = ""
            cur += para[:max_chars] + "\n\n"
        if cur.strip():
            out.append((title, cur.strip()))
    return out


CWE_RE = re.compile(r"CWE-\d+")


# OWASP documents that do not help a source code review (process, infrastructure, sector).
# They took up space in the search results and pushed the relevant records down.
OFF_TOPIC = re.compile(
    r"^(AI-Powered_Advertising|AML_Sanctions|Abuse_Case|Attack_Surface|Authorization_Regression|"
    r"Authorization_Testing|Automotive|Bot_Management|C-Based_Toolchain|CI_CD|Choosing_and_Using|"
    r"Dependency_Graph|Docker|Drone|GitHub_Actions|Infrastructure_as_Code|Kubernetes|Legacy_Application|"
    r"Logging_Vocabulary|Microservices_based|Network_Segmentation|NodeJS_Docker|Post_Quantum|REST_Assessment|"
    r"Secure_AI_Model_Ops|Secure_Cloud|Secure_Product_Design|Security_Terminology|Software_Supply_Chain|"
    r"Subdomain_Takeover|Threat_Modeling|User_Privacy|Verifying_Third_Party|Virtual_Patching|"
    r"Vulnerability_Disclosure|Vulnerable_Dependency|Workload_Identity|Zero_Trust)")


def parse_markdown_dir(folder, source):
    chunks = []
    for path in sorted(glob.glob(os.path.join(folder, "*.md"))):
        if OFF_TOPIC.match(os.path.basename(path)):
            continue
        doc = os.path.splitext(os.path.basename(path))[0].replace("_", " ")
        with open(path, encoding="utf-8", errors="ignore") as f:
            md = f.read()
        for i, (title, body) in enumerate(_split_md(md, MAX_MD_CHARS)):
            cwes = sorted(set(CWE_RE.findall(title + "\n" + body)))
            full_title = f"{doc} / {title}" if title else doc
            chunks.append({
                "key": f"{source}:{doc}:{i}",
                "text": f"{full_title}\n{body}",
                "payload": {"source": source, "title": full_title,
                            "cwe_id": cwes[0] if cwes else None, "cwe_ids": cwes},
            })
    return chunks


# ---------------------------------------------------------------- Code examples
SOURCE_LABEL = {"cvefixes": "real CVE fix", "codeql": "CodeQL example", "mitre": "MITRE CWE example",
                "findsecbugs": "Find Security Bugs example", "psalm": "Psalm example", "gosec": "gosec example",
                "securecodepairs": "secure code pair", "dpo": "example"}
LABEL_RX = re.compile(r"(?im)[ \t]*(//|#|/\*)\s*(BAD|GOOD|vulnerab\w*|unsafe|insecure|secure|safe)\b[^\n]*")


def _focus(bad, good, limit):
    """The changed region of the vulnerable code + only the changed lines of the fix."""
    a, b = bad.splitlines(), good.splitlines()
    ops = [o for o in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes() if o[0] != "equal"]
    if len(bad) <= limit or not ops:
        shown = bad if len(bad) <= limit else bad[:limit].rsplit("\n", 1)[0] + "\n..."
    else:
        def weight(o):  # the region with the most changed code, not counting comment lines
            return sum(len(l.strip()) for l in a[o[1]:o[2]] + b[o[3]:o[4]]
                       if not re.match(r"\s*(//|#(?!include|define|if)|/?\*)", l))
        top = max(ops, key=weight)
        lo, hi = max(0, top[1] - 5), min(len(a), top[2] + 5)
        shown = "\n".join(a[lo:hi])[:limit]
    same = sum(o[2] - o[1] for o in ops) < 0.6 * max(1, len(a))
    if good and ops and same:  # small fix: show it as a diff
        fix = "\n".join([f"- {l}" for o in ops for l in a[o[1]:o[2]] if l.strip()] +
                        [f"+ {l}" for o in ops for l in b[o[3]:o[4]] if l.strip()])
    else:
        fix = good
    return shown, fix


def parse_examples(folder):
    """kb/examples/*.jsonl.gz -> list of chunks (produced by tools/build_dataset.py)."""
    chunks = []
    for path in sorted(glob.glob(os.path.join(folder, "*.jsonl.gz"))):
        with gzip.open(path, "rt", encoding="utf-8") as f:
            for line in f:
                r = json.loads(line)
                shown, fix = _focus(r["vulnerable"], r["fixed"], 520)
                head = f"{r['cwe_id']} {r['cwe_name']} [{r['lang']}, {SOURCE_LABEL.get(r['source'], 'example')}" \
                       + (f", {r['cve']}]" if r["cve"] else "]")
                # The model sees the first ~1300 characters of a record; the fix has to fit within that limit
                text = f"{head}\nWhy: {r['why'][:260]}\nVULNERABLE:\n{shown}"
                if fix:
                    text += f"\nFIX:\n{fix[:max(200, 1280 - len(text))]}"
                code = LABEL_RX.sub("", r["vulnerable"])[:1500]
                chunks.append({
                    "key": r["key"], "text": text,
                    # The query is code too, so the vector is built from the code, not from the description
                    "embed_text": f"Security vulnerability in {r['lang']} code: {r['cwe_name']}\n{code}",
                    "payload": {"source": "example", "origin": r["origin"], "lang": r["lang"],
                                "title": f"{r['cwe_id']} {r['title']}", "cwe_id": r["cwe_id"], "cve": r["cve"],
                                "has_fix": bool(r["fixed"])},
                })
    return chunks
