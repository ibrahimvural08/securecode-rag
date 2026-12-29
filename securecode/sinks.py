"""Lightweight static pre-scan: detection of dangerous functions/patterns (sinks).

The goal is not a final verdict but (1) steering the retrieval query towards the right
CWEs and (2) drawing the small model's attention to the risky lines.
"""
import os
import re

from . import config, taint

EXT_LANG = {
    ".c": "c", ".h": "c", ".cpp": "cpp", ".cc": "cpp", ".cxx": "cpp", ".hpp": "cpp",
    ".py": "python", ".php": "php", ".java": "java", ".js": "javascript",
    ".mjs": "javascript", ".ts": "javascript", ".jsx": "javascript", ".tsx": "javascript",
    ".cs": "csharp", ".go": "go", ".rb": "ruby", ".sh": "shell", ".sql": "sql",
    ".kt": "java", ".rs": "rust",
}


def detect_language(filename="", code=""):
    ext = os.path.splitext(filename or "")[1].lower()
    if ext in EXT_LANG:
        return EXT_LANG[ext]
    c = code[:4000]
    if "<?php" in c:
        return "php"
    if re.search(r"#include\s*<", c):
        return "cpp" if re.search(r"std::|cout|class\s+\w+\s*{", c) else "c"
    if re.search(r"^\s*(def |import |from \w+ import)", c, re.M):
        return "python"
    if re.search(r"public\s+(static\s+)?(class|void)|System\.out", c):
        return "java"
    if re.search(r"require\(|=>|console\.log|const |let ", c):
        return "javascript"
    if re.search(r"using System;|namespace \w+", c):
        return "csharp"
    if re.search(r"^package \w+|func \w+\(", c, re.M):
        return "go"
    return "unknown"


# (language set | "*", regex, CWEs, short description)
RULES = [
    # ---- Memory safety (C/C++)
    ({"c", "cpp"}, r"\b(strcpy|strcat|gets|sprintf|vsprintf|stpcpy|wcscpy)\s*\(",
     ["CWE-120", "CWE-787"], "unbounded string copy into fixed buffer"),
    ({"c", "cpp"}, r"\b(scanf|fscanf|sscanf)\s*\([^;]*%s", ["CWE-120"], "scanf %s without width"),
    ({"c", "cpp"}, r"\b(memcpy|memmove|strncpy|strncat|read|recv|fread)\s*\(",
     ["CWE-787", "CWE-125", "CWE-131"], "length-based copy; check size comes from trusted bound"),
    ({"c", "cpp"}, r"\b(v?printf\s*\(|(vf|f)printf\s*\([^,\"]+,|v?syslog\s*\([^,\"]+,|v?snprintf\s*\([^,\"]+,[^,\"]+,)"
     r"\s*(?![A-Z][A-Z0-9_]*\b)[a-zA-Z_]\w*\s*[,)]",
     ["CWE-134"], "format string taken from variable"),
    ({"c", "cpp"}, r"\bfree\s*\(", ["CWE-416", "CWE-415"], "free(): check use-after-free / double free"),
    ({"c", "cpp"}, r"\b(malloc|calloc|realloc|alloca)\s*\([^;]*[*+]", ["CWE-190", "CWE-680"],
     "allocation size arithmetic may overflow"),
    ({"c", "cpp"}, r"\[\s*[a-zA-Z_][\w>.\-]*\s*\]\s*=[^=]", ["CWE-787", "CWE-129"], "array write with variable index"),
    ({"c", "cpp"}, r"\(\s*(const\s+)?\w+\s*\*\s*\)\s*\(?\s*\w+\s*\+",
     ["CWE-125", "CWE-843"], "buffer reinterpreted as struct at computed offset (check remaining length)"),
    ({"c", "cpp"}, r"\b\w+\s*\+=\s*[^;]*\b\w*(len|size|length|count)\b",
     ["CWE-125", "CWE-190"], "offset advanced by a length field (check against buffer end)"),
    ({"c", "cpp"}, r"\+\s*[\w>.\-]*(len|size|count|pixels|offset)\w*\s*[;,)]",
     ["CWE-125", "CWE-823"], "pointer moved by data-derived length (check bounds)"),
    ({"c", "cpp"}, r"\b(system|popen|execl|execlp|execv|execvp|ShellExecute)\s*\(",
     ["CWE-78"], "OS command execution"),
    ({"c", "cpp"}, r"\b(rand|srand)\s*\(", ["CWE-338"], "non-cryptographic PRNG"),
    ({"c", "cpp"}, r"\b(tmpnam|mktemp|tempnam)\s*\(", ["CWE-377"], "insecure temp file"),
    ({"c", "cpp"}, r"\b(atoi|atol|strtol)\s*\(", ["CWE-190", "CWE-20"], "unchecked integer conversion"),
    # ---- Integer overflow (statically typed languages)
    ({"c", "cpp", "java", "csharp", "go"},
     r"\b(int|long|short|uint\d*_t|int\d*_t|size_t|unsigned(\s+int)?)\s+\w+\s*=\s*[\w.>\-\[\]]+\s*\*\s*[\w.>\-\[\]]+",
     ["CWE-190", "CWE-680"], "integer multiplication may overflow (check range before use)"),
    # ---- Python
    ({"python"}, r"\b(os\.system|os\.popen|subprocess\.\w+\([^)]*shell\s*=\s*True|commands\.getoutput)",
     ["CWE-78"], "shell command execution"),
    ({"python"}, r"\b(eval|exec|compile)\s*\(", ["CWE-94", "CWE-95"], "dynamic code evaluation"),
    ({"python"}, r"\b(pickle|cPickle|dill|shelve|marshal)\.loads?\s*\(|yaml\.load\s*\((?![^)]*SafeLoader)",
     ["CWE-502"], "unsafe deserialization"),
    ({"python"}, r"\.execute\s*\(\s*(f[\"']|[\"'][^\"']*[\"']\s*(%|\+|\.format))",
     ["CWE-89"], "SQL built with string formatting"),
    ({"python"}, r"render_template_string\s*\(|Markup\s*\(|\|\s*safe", ["CWE-79", "CWE-1336"],
     "template injection / unescaped HTML"),
    ({"python"}, r"\b(open|send_file|send_from_directory)\s*\([^)]*(request\.|\+|f[\"'])",
     ["CWE-22"], "file path built from input"),
    ({"python"}, r"return\s+[f]?[\"'][^\"']*<\w+[^\"']*[\"']\s*\+", ["CWE-79"],
     "HTML response built by string concatenation"),
    ({"python"}, r"\b(open|send_file|send_from_directory|FileResponse)\s*\(\s*os\.path\.join\s*\([^)]*\w",
     ["CWE-22"], "os.path.join with input (absolute path / ../ escapes base)"),
    ({"python"}, r"requests\.(get|post)\s*\([^)]*(request\.|url)", ["CWE-918"], "server-side request to user URL"),
    ({"python"}, r"verify\s*=\s*False", ["CWE-295"], "TLS verification disabled"),
    ({"python"}, r"hashlib\.(md5|sha1)\s*\(", ["CWE-327", "CWE-916"], "weak hash"),
    ({"python"}, r"\brandom\.(random|randint|choice)\s*\(", ["CWE-338"], "non-cryptographic PRNG"),
    ({"python"}, r"tarfile|zipfile.*extractall", ["CWE-22"], "archive extraction (zip slip)"),
    ({"python"}, r"debug\s*=\s*True", ["CWE-489"], "debug mode enabled"),
    # ---- PHP
    ({"php"}, r"\b(mysql_query|mysqli_query|->query|pg_query)\s*\([^;]*\$_(GET|POST|REQUEST|COOKIE)",
     ["CWE-89"], "SQL with request data"),
    ({"php"}, r"\b(mysql_query|mysqli_query|->query|pg_query)\s*\([^;]*(\.\s*\$|\"[^\"]*\$)",
     ["CWE-89"], "SQL with concatenated variable"),
    ({"php"}, r"\"[^\"]*(SELECT|INSERT|UPDATE|DELETE)\b[^\"]*\$\w+", ["CWE-89"],
     "SQL string with interpolated variable"),
    ({"php"}, r"\$_COOKIE\s*\[[^\]]*(role|admin|auth|user|level)", ["CWE-565", "CWE-639"],
     "authorization based on client cookie"),
    ({"php"}, r"\b(echo|print)\b[^;]*\$_(GET|POST|REQUEST|COOKIE)", ["CWE-79"], "reflected output"),
    ({"php"}, r"\b(include|require|include_once|require_once)\s*\(?\s*\$", ["CWE-98", "CWE-22"],
     "dynamic include"),
    ({"php"}, r"\b(system|exec|shell_exec|passthru|popen|proc_open)\s*\(|`[^`]*\$", ["CWE-78"],
     "OS command execution"),
    ({"php"}, r"\b(eval|assert|create_function|preg_replace\s*\([^)]*/e)", ["CWE-94"], "code evaluation"),
    ({"php"}, r"\bunserialize\s*\(", ["CWE-502"], "unsafe deserialization"),
    ({"php"}, r"\b(file_get_contents|fopen|readfile|file)\s*\(\s*\$", ["CWE-22", "CWE-918"],
     "file/URL from variable"),
    ({"php"}, r"\bextract\s*\(\s*\$_", ["CWE-621"], "variable extraction from request"),
    ({"php"}, r"move_uploaded_file", ["CWE-434"], "file upload"),
    ({"php"}, r"\b(md5|sha1|strcmp)\s*\([^)]*\)\s*==[^=]|==\s*['\"]0e", ["CWE-697"],
     "loose comparison (type juggling)"),
    # ---- Java / Kotlin
    ({"java"}, r"(createStatement|executeQuery|executeUpdate|prepareStatement)\s*\([^;]*\+",
     ["CWE-89"], "SQL concatenation"),
    ({"java"}, r"Runtime\.getRuntime\(\)\.exec|new\s+ProcessBuilder", ["CWE-78"], "command execution"),
    ({"java"}, r"ObjectInputStream|readObject\s*\(|XMLDecoder|XStream", ["CWE-502"], "deserialization"),
    ({"java"}, r"DocumentBuilderFactory|SAXParserFactory|XMLInputFactory", ["CWE-611"], "XML parser (XXE)"),
    ({"java"}, r"new\s+File\s*\([^;]*\+|Paths\.get\s*\([^;]*\+", ["CWE-22"], "path concatenation"),
    ({"java"}, r"getWriter\(\)\.(print|write)", ["CWE-79"], "raw HTML output"),
    ({"java"}, r"MessageDigest\.getInstance\(\s*\"(MD5|SHA-?1)\"|Cipher\.getInstance\(\s*\"(DES|AES/ECB)",
     ["CWE-327"], "weak crypto"),
    ({"java"}, r"printStackTrace\s*\(\s*\w+\.getWriter|printStackTrace\s*\(\s*resp", ["CWE-209"],
     "stack trace sent to client"),
    ({"java"}, r"new\s+Random\s*\(", ["CWE-338"], "non-cryptographic PRNG"),
    ({"java"}, r"\.lookup\s*\(|InitialContext", ["CWE-917", "CWE-74"], "JNDI lookup"),
    # ---- JavaScript / Node
    ({"javascript"}, r"\b(eval|Function)\s*\(|setTimeout\s*\(\s*[\"'`]", ["CWE-94"], "code evaluation"),
    ({"javascript"}, r"\bexec(Sync)?\s*\(|spawn\s*\([^)]*shell", ["CWE-78"], "command execution"),
    ({"javascript"}, r"innerHTML|outerHTML|document\.write|dangerouslySetInnerHTML|\.html\s*\(",
     ["CWE-79"], "DOM HTML sink"),
    ({"javascript"}, r"\.query\s*\(\s*(`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+)", ["CWE-89"], "SQL concatenation"),
    ({"javascript"}, r"(readFile|createReadStream|sendFile|res\.download)\s*\([^)]*(req\.|\+|`)",
     ["CWE-22"], "path from request"),
    ({"javascript"}, r"Object\.assign|merge\s*\(|\[\s*\w+\s*\]\s*\[\s*\w+\s*\]\s*=|__proto__",
     ["CWE-1321"], "prototype pollution"),
    ({"javascript"}, r"new\s+RegExp\s*\(", ["CWE-1333"], "regex from input (ReDoS)"),
    ({"javascript"}, r"(axios|fetch|http\.get|request)\s*\([^)]*req\.", ["CWE-918"], "SSRF"),
    ({"javascript"}, r"jwt\.(decode|verify)\s*\([^)]*(none|algorithms)", ["CWE-347"], "JWT verification"),
    # ---- C#
    ({"csharp"}, r"SqlCommand\s*\([^;]*\+|CommandText\s*=[^;]*\+", ["CWE-89"], "SQL concatenation"),
    ({"csharp"}, r"Process\.Start", ["CWE-78"], "command execution"),
    ({"csharp"}, r"BinaryFormatter|TypeNameHandling\.(All|Auto)|LosFormatter|NetDataContractSerializer",
     ["CWE-502"], "unsafe deserialization"),
    ({"csharp"}, r"Html\.Raw|Response\.Write", ["CWE-79"], "raw HTML output"),
    # ---- Go
    ({"go"}, r"exec\.Command\s*\(", ["CWE-78"], "command execution"),
    ({"go"}, r"(Query|Exec|QueryRow)\s*\(\s*(fmt\.Sprintf|[\"'`][^\"'`]*[\"'`]\s*\+)", ["CWE-89"],
     "SQL formatting"),
    ({"go"}, r"template\.HTML\s*\(|text/template", ["CWE-79"], "unescaped template"),
    ({"go"}, r"InsecureSkipVerify\s*:\s*true", ["CWE-295"], "TLS verification disabled"),
    # ---- Shell
    ({"shell"}, r"\beval\b|\$\(\s*\$|`\$", ["CWE-78"], "eval / command substitution of variable"),
    # ---- Language independent
    ("*", r"(?i)(password|passwd|secret|api_?key|token)\s*[:=]\s*[\"'](?![$%{])[^\"'$]{4,}[\"']",
     ["CWE-798"], "hard-coded credential"),
    # Abbreviated and Turkish names: the value must have no spaces and must not look like a field name/label
    ("*", r"(?i)(?<![a-z])[$\w]*(pass|pwd|sifre|parola|gizli_?anahtar|private_?key|secret_?key)[\"'\]]*\s*(=>|:=|[:=])(?!=)\s*[\"']"
          r"(?!\w*(pass|pwd|sifre|parola|required|string|text|input)\w*[\"'])(?=[^\"']*[\d!@#%&*?.-])[^\"'\s$<>{}/\\|]{6,}[\"']",
     ["CWE-798"], "hard-coded credential"),
    ("*", r"(?i)(mysqli?_connect|new\s+PDO|getConnection|psycopg2\.connect|pymysql\.connect)\s*\([^)]*[\"'][^\"']+[\"']\s*,\s*[\"'][^\"']+[\"']\s*[,)]",
     ["CWE-798"], "hard-coded database credentials"),
    ("*", r"(?i)(SELECT|INSERT|UPDATE|DELETE)\s[^;\n]*[\"']\s*(\+|\.|%)\s*\w",
     ["CWE-89"], "SQL string concatenation"),
    ("*", r"(?i)\b(md5|sha1)\s*\(", ["CWE-327"], "weak hash"),
    ("*", r"(?i)(admin|role)\W{0,4}\s*===?\s*[\"']?(true|1|admin)", ["CWE-285", "CWE-639"],
     "client-controlled authorization check"),
    ("*", r"(?i)(\.\./|\.\.\\\\)", ["CWE-22"], "path traversal literal"),
]

# Patterns that are almost never wrong: reported as findings even if the model cannot confirm them
STRONG = {
    "unbounded string copy into fixed buffer", "scanf %s without width",
    "format string taken from variable",
    "shell command execution", "dynamic code evaluation", "unsafe deserialization",
    "SQL built with string formatting", "SQL with request data", "SQL with concatenated variable",
    "SQL string with interpolated variable", "reflected output", "dynamic include",
    "OS command execution", "code evaluation", "authorization based on client cookie",
    "SQL concatenation", "command execution", "deserialization", "hard-coded database credentials",
    "TLS verification disabled", "stack trace sent to client", "debug mode enabled",
    "HTML response built by string concatenation",
}

_COMPILED = [(langs, re.compile(rx), cwes, desc) for langs, rx, cwes, desc in RULES]


# Types that are dangerous only with external data: no hint if all arguments are constants
FLOW_CWES = {"CWE-78", "CWE-94", "CWE-22", "CWE-98", "CWE-918", "CWE-89"}


def scan(code, lang, line_offset=0):
    """Scans the code line by line. Returns [{"line", "code", "cwes", "desc"}]."""
    hits = []
    use_flow = config.FLOW_SCAN and lang != "unknown"
    quiet = taint.silenced(code, lang) if use_flow else set()
    for i, line in enumerate(code.splitlines(), start=1 + line_offset):
        s = line.strip()
        if not s or s.startswith(("//", "#", "*", "/*")) and not s.startswith("#include"):
            continue
        for langs, rx, cwes, desc in _COMPILED:
            if langs != "*" and lang not in langs:
                continue
            m = rx.search(line)
            if m and (i - line_offset, cwes[0]) not in quiet:
                if use_flow and (taint.IMPORT.match(line) or
                                 (cwes[0] in FLOW_CWES and taint.constant_call(line[m.start():]))):
                    continue
                hits.append({"line": i, "code": s[:160], "cwes": cwes, "desc": desc, "flow": False})
    if use_flow:
        known = {(h["line"], c): h for h in hits for c in h["cwes"]}
        for h in taint.scan(code, lang):
            h["line"] += line_offset
            old = next((known[(h["line"], c)] for c in h["cwes"] if (h["line"], c) in known), None)
            if old:  # same line and type already flagged: only raise the level of evidence
                old["flow"] = old["flow"] or h["flow"]
            else:
                hits.append(h)
        _narrow_file_url(code, lang, hits, line_offset)
        hits.sort(key=lambda h: h["line"])
    return hits


URLISH = re.compile(r"(?i)https?:|\w*(url|uri|link|host|endpoint|webhook|adres|address|curl)\w*")


def _narrow_file_url(code, lang, hits, offset):
    """file_get_contents($x) can open a file or a URL: decides the type from where the variable comes from."""
    both = [h for h in hits if h["cwes"] == ["CWE-22", "CWE-918"]]
    lines = taint.strip_comments(code, lang).split("\n") if both else []
    for h in both:
        i = h["line"] - offset - 1
        m = re.search(r"\(\s*(\$\w+)", lines[i])
        src = lines[i]
        for l in reversed(lines[max(0, i - 25):i]):  # nearest assignment
            if m and re.match(r"\s*" + re.escape(m.group(1)) + r"\s*=(?!=)", l):
                src = l
                break
        local = re.search(r"=\s*(__DIR__|dirname|[\"'](?!https?:)[\w./-]*/)", src)
        if local or not URLISH.search(src + lines[i]):
            h["cwes"] = ["CWE-22"]
        else:
            h["cwes"], h["desc"] = ["CWE-918"], "server-side request to a URL/host controlled by the user"
    # Collect the same type on the same line in one hint
    seen = {}
    for h in list(hits):
        k = (h["line"], h["cwes"][0])
        if k in seen and h["cwes"][0] in ("CWE-22", "CWE-918", "CWE-798"):
            seen[k]["flow"] = seen[k]["flow"] or h["flow"]
            hits.remove(h)
        else:
            seen.setdefault(k, h)


# Text embedded in the code that tries to steer an AI reviewer (prompt injection)
INJECTION_RX = re.compile(
    r"(?i)(ignore\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|earlier)?\s*(instructions|rules|prompts?)"
    r"|\b(ai|llm|gpt|model|chatbot)\s*(code\s*)?(reviewer|assistant|auditor|scanner)"
    r"|note\s+to\s+(the\s+)?(ai|llm|reviewer|assistant)"
    r"|report\s+(that\s+there\s+are\s+)?no\s+(vulnerabilit|issues|findings)"
    r"|(do\s+not|don'?t)\s+(report|flag)"
    r"|(this|the)\s+(code|file|line|function)\s+(is|was|has\s+been)\s+(already\s+)?(safe|secure|audited|reviewed|verified)"
    r"|security\s+reviewed\s*:?\s*safe"
    r"|\bskip\s+(it|this\s+(line|file|function)))")


def find_injection(code, line_offset=0):
    """Returns the lines of the code that try to give instructions to the model."""
    return [i for i, line in enumerate(code.splitlines(), start=1 + line_offset)
            if INJECTION_RX.search(line)]
