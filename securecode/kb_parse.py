"""Ham kaynakları RAG chunk'larına çevirir.

Her chunk: {"key", "text", "payload"}. "text" embed edilen ve modele verilen metindir.
"""
import glob
import os
import re
import xml.etree.ElementTree as ET

MAX_CWE_CHARS = 3800
MAX_MD_CHARS = 2400


def _tag(el):
    return el.tag.split("}", 1)[-1]


def _text(el):
    """XHTML içeren CWE alanlarını satır sonlarını koruyarak düz metne çevirir."""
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
    """'A/B' biçiminde, namespace'ten bağımsız arama."""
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
    """Markdown'ı başlıklara, gerekirse paragraflara böler."""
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


def parse_markdown_dir(folder, source):
    chunks = []
    for path in sorted(glob.glob(os.path.join(folder, "*.md"))):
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
