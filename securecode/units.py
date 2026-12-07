"""Kaynak kodu fonksiyonlara (analiz birimlerine) böler.

Küçük modeller tüm dosyaya birden bakınca dikkat dağıtıyor. Her fonksiyonu ayrı ayrı,
dosyanın genel taslağıyla (global tanımlar + diğer fonksiyonların imzaları) birlikte
incelemek isabeti artırır. Bölme sezgiseldir: tanınmayan yapıda tüm dosya tek birim olur.
"""
import re

CONTROL = re.compile(r"^\s*(\}\s*)?(if|else|for|while|switch|catch|try|do|return|elif|with|"
                     r"synchronized|using|lock|foreach|case)\b")
PY_DEF = re.compile(r"^(\s*)(async\s+)?def\s+(\w+)|^(\s*)class\s+(\w+)")
NAME_RX = re.compile(r"(\w+)\s*\(")
STR_RX = re.compile(r'"(\\.|[^"\\])*"|\'(\\.|[^\'\\])*\'|`(\\.|[^`\\])*`')

MIN_LINES = 3
MAX_UNITS = 14


def _clean(line, in_block):
    """Satırdan string ve yorumları atar (parantez/süslü sayımı için)."""
    out, i = "", 0
    while i < len(line):
        if in_block:
            j = line.find("*/", i)
            if j < 0:
                return out, True
            i, in_block = j + 2, False
            continue
        if line.startswith("/*", i):
            in_block, i = True, i + 2
            continue
        if line.startswith("//", i) or (line[i] == "#" and not line.lstrip().startswith("#include")):
            break
        out += line[i]
        i += 1
    return STR_RX.sub('""', out), in_block


def _looks_like_header(text):
    t = text.strip()
    if "(" not in t or CONTROL.match(t):
        return False
    if re.match(r"^\s*(new|throw|await|yield)\b", t) or t.startswith(("=", ".", "+")):
        return False
    if re.search(r"\b(function|func|def|fn)\b", t) or "=>" in t:
        return True
    # C/Java/C#/PHP tarzı: dönüş tipi + ad + parametreler; atama/çağrı değil
    head = t.split("(", 1)[0].strip()
    if not head or "=" in head or head.endswith((".", "->")):
        return False
    return bool(re.search(r"[\w\*\]>&]\s+[\*&]?\w+$", head)) or bool(re.match(r"^\w+$", head) and t.rstrip().endswith("{"))


def _brace_units(lines):
    units, in_block, i, n = [], False, 0, len(lines)
    cleaned = []
    for l in lines:
        c, in_block = _clean(l, in_block)
        cleaned.append(c)
    while i < n:
        c = cleaned[i]
        header = c
        # imza bir sonraki satırlarda süren parantezle bitebilir
        j = i
        while "{" not in header and header.count("(") > header.count(")") and j + 1 < n and j - i < 6:
            j += 1
            header += " " + cleaned[j]
        opens_here = "{" in cleaned[j]
        opens_next = j + 1 < n and cleaned[j + 1].strip().startswith("{")
        if _looks_like_header(header) and (opens_here or opens_next) and not header.strip().endswith(";"):
            k = j if opens_here else j + 1
            depth, end = 0, None
            for m in range(k, n):
                depth += cleaned[m].count("{") - cleaned[m].count("}")
                if depth <= 0 and "{" in "".join(cleaned[k:m + 1]):
                    end = m
                    break
            if end is None:
                end = n - 1
            name_m = NAME_RX.findall(header.split("{")[0])
            name = [x for x in name_m if x not in ("function", "async", "if", "for", "while")]
            units.append({"name": name[-1] if name else "anonymous", "start": i + 1, "end": end + 1})
            i = end + 1
            continue
        i += 1
    return units


def _python_units(lines):
    units, i, n = [], 0, len(lines)
    while i < n:
        m = PY_DEF.match(lines[i])
        if m and m.group(3):  # def
            indent = len(m.group(1))
            start = i
            while start > 0 and lines[start - 1].strip().startswith("@"):
                start -= 1
            end = i
            for k in range(i + 1, n):
                s = lines[k]
                if not s.strip() or s.strip().startswith("#"):
                    continue
                if len(s) - len(s.lstrip()) <= indent:
                    break
                end = k
            units.append({"name": m.group(3), "start": start + 1, "end": end + 1})
            i = end + 1
            continue
        i += 1
    return units


def split_units(code, lang):
    lines = code.splitlines()
    if lang == "python":
        units = _python_units(lines)
    elif lang in ("c", "cpp", "java", "javascript", "csharp", "go", "php", "rust"):
        units = _brace_units(lines)
    else:
        units = []
    units = [u for u in units if u["end"] - u["start"] + 1 >= MIN_LINES]

    # Fonksiyonların dışında kalan anlamlı kod (PHP betiği, modül seviyesi kod) da bir birimdir
    covered = set()
    for u in units:
        covered.update(range(u["start"], u["end"] + 1))
    rest = [i for i, l in enumerate(lines, 1)
            if i not in covered and l.strip() and not re.match(r"^\s*(//|#|\*|/\*|import |from |using |package |#include|<\?php|\?>|[{}()\[\];,]+$)", l)]
    if len(rest) >= 3 and lang in ("python", "php", "javascript", "shell", "ruby", "unknown"):
        units.append({"name": "<top-level>", "start": rest[0], "end": rest[-1], "only": set(rest)})
    units.sort(key=lambda u: u["start"])
    return units[:MAX_UNITS]


def outline(code, units, max_chars=1500):
    """Fonksiyon gövdeleri dışındaki satırlar + fonksiyon imzaları."""
    lines = code.splitlines()
    inside = set()
    for u in units:
        if u["name"] != "<top-level>":
            inside.update(range(u["start"] + 1, u["end"] + 1))
    out = []
    for i, l in enumerate(lines, 1):
        if i in inside or not l.strip():
            continue
        out.append(f"{i} | {l}")
    txt = "\n".join(out)
    return txt[:max_chars] + ("\n..." if len(txt) > max_chars else "")
