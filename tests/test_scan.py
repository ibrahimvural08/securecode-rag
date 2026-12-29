"""Quick tests for the scanner and the logic triggers. No model, Qdrant or internet needed.

Usage:  python tests/test_scan.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from securecode import analyzer, clients, logic, sinks, taint  # noqa: E402

# (name, language, expected CWE | None, vulnerable code, safe code)
SCAN = [
    ("ssrf-py", "python", "CWE-918",
     "@app.get('/img')\ndef img():\n    target = request.args['src']\n    r = requests.get(target)\n    return r.content\n",
     "@app.get('/img')\ndef img():\n    target = request.args['src']\n    if urlparse(target).hostname not in ALLOWED_HOSTS:\n        abort(400)\n    r = requests.get(target)\n    return r.content\n"),
    ("ssrf-go", "go", "CWE-918",
     "func fetch(w http.ResponseWriter, r *http.Request) {\n\tu := r.FormValue(\"feed\")\n\tresp, err := http.Get(u)\n\t_ = resp\n}\n",
     "func fetch(w http.ResponseWriter, r *http.Request) {\n\tresp, err := http.Get(\"https://api.example.com/feed\")\n\t_ = resp\n}\n"),
    ("zipslip-java", "java", "CWE-22",
     "void unpack(ZipInputStream in, File dir) throws IOException {\n  ZipEntry e;\n  while ((e = in.getNextEntry()) != null) {\n    File out = new File(dir, e.getName());\n    copy(in, out);\n  }\n}\n",
     "void unpack(ZipInputStream in, File dir) throws IOException {\n  ZipEntry e;\n  while ((e = in.getNextEntry()) != null) {\n    File out = new File(dir, e.getName());\n    if (!out.getCanonicalPath().startsWith(dir.getCanonicalPath() + File.separator)) throw new IOException();\n    copy(in, out);\n  }\n}\n"),
    ("path-node", "javascript", "CWE-22",
     "app.get('/doc', (req, res) => {\n  const f = req.query.name;\n  const p = './docs/' + f;\n  res.sendFile(p);\n});\n",
     "app.get('/doc', (req, res) => {\n  const f = path.basename(req.query.name);\n  const p = './docs/' + f;\n  res.sendFile(p);\n});\n"),
    ("cmd-rb", "ruby", "CWE-78",
     "def resize\n  size = params[:size]\n  system(\"convert in.png -resize #{size} out.png\")\nend\n",
     "def resize\n  size = params[:size]\n  system(\"convert\", \"in.png\", \"-resize\", Shellwords.escape(size), \"out.png\")\nend\n"),
    ("random-js", "javascript", "CWE-338",
     "function newSession(user) {\n  const sessionToken = Math.random().toString(36);\n  store(user, sessionToken);\n  return sessionToken;\n}\n",
     "function shake(el) {\n  const dx = Math.random() * 4;\n  el.style.left = dx + 'px';\n  return dx;\n}\n"),
    ("compare-php", "php", "CWE-697",
     "<?php\nfunction ok($given, $row) {\n  if ($given == $row['api_token']) {\n    return true;\n  }\n  return false;\n}\n",
     "<?php\nfunction ok($given, $row) {\n  if (hash_equals($row['api_token'], $given)) {\n    return true;\n  }\n  return false;\n}\n"),
    ("tls-java", "java", "CWE-295",
     "HttpClient make() {\n  return HttpClients.custom()\n    .setSSLHostnameVerifier(NoopHostnameVerifier.INSTANCE)\n    .build();\n}\n",
     "HttpClient make() {\n  return HttpClients.custom()\n    .setMaxConnTotal(20)\n    .build();\n}\n"),
    ("xxe-cs", "csharp", "CWE-611",
     "void Load(Stream s) {\n  var d = new XmlDocument();\n  d.XmlResolver = new XmlUrlResolver();\n  d.Load(s);\n}\n",
     "void Load(Stream s) {\n  var d = new XmlDocument();\n  d.XmlResolver = null;\n  d.Load(s);\n}\n"),
    ("redirect-php", "php", "CWE-601",
     "<?php\n$next = $_GET['next'];\nsession_start();\nheader(\"Location: $next\");\nexit;\n",
     "<?php\n$next = $_GET['next'];\nsession_start();\nif (!in_array($next, $pages, true)) { $next = '/'; }\nheader(\"Location: $next\");\nexit;\n"),
    ("proto-js", "javascript", "CWE-1321",
     "function extendAll(a, b) {\n  for (const k in b) {\n    a[k] = b[k];\n  }\n  return a;\n}\n",
     "function extendAll(a, b) {\n  for (const k in b) {\n    if (k === '__proto__' || k === 'constructor') continue;\n    a[k] = b[k];\n  }\n  return a;\n}\n"),
    ("xss-js-text", "javascript", "CWE-79",
     "function badge(user) {\n  return `<div class=\"badge\">\n    <b>${user.nick}</b>\n  </div>`;\n}\n",
     "function badge(user) {\n  const nick = escapeHtml(user.nick);\n  return `<div class=\"badge\">\n    <b>${nick}</b>\n  </div>`;\n}\n"),
    ("xss-py-short", "python", "CWE-79",
     "def tag(label):\n    return f\"<span>{label}</span>\"\n",
     "def tag(label):\n    return f\"<span>{html.escape(label)}</span>\"\n"),
    ("format-c", "c", "CWE-134",
     "void say(char *msg) {\n  fprintf(stderr, msg);\n}\n",
     "void say(char *msg) {\n  char b[64];\n  snprintf(b, sizeof(b), \"%s\", msg);\n  fprintf(stderr, \"%s\", b);\n}\n"),
    ("stored-xss", "php", "CWE-79",
     "<?php\nfunction yaz($c) {\n  $r = mysqli_query($c, 'SELECT t FROM y');\n  while ($s = mysqli_fetch_assoc($r)) {\n    echo '<p>' . $s['t'] . '</p>';\n  }\n}\n",
     "<?php\nfunction yaz($c) {\n  $r = mysqli_query($c, 'SELECT t FROM y');\n  while ($s = mysqli_fetch_assoc($r)) {\n    echo '<p>' . htmlspecialchars($s['t']) . '</p>';\n  }\n}\n"),
    ("password-abbreviation", "php", "CWE-798", "<?php\n$db_pass = 'Kx9!vale77';\n", "<?php\n$db_pass = getenv('DB_PASS');\n$passField = 'password_hash';\n"),
    ("url-not-file", "php", "CWE-918",
     "<?php\nfunction al() {\n  $link = $_POST['link'];\n  $x = file_get_contents($link);\n  file_put_contents('/tmp/a.dat', $x);\n}\n",
     "<?php\nfunction al() {\n  $yol = '/srv/veri/' . $_POST['ad'];\n  $x = file_get_contents($yol);\n  return $x;\n}\n"),
    ("cmd-go-const", "go", None, "", "func list() {\n\tout, err := exec.Command(\"ls\", \"-la\").Output()\n\t_ = out\n\t_ = err\n}\n"),
    ("protection-in-comment", "python", "CWE-22",
     "@app.get('/f')\ndef f():\n    # protected with realpath and basename\n    n = request.args['n']\n    return open('/srv/' + n).read()\n", ""),
]
LOGIC = [
    ("idor", "python", "ownership",
     "@app.get('/messages/<int:id>')\n@login_required\ndef message(id):\n    m = db.execute('SELECT body FROM messages WHERE id = ?', (id,)).fetchone()\n    return jsonify(m)\n",
     "@app.get('/messages/<int:id>')\n@login_required\ndef message(id):\n    m = db.execute('SELECT body FROM messages WHERE id = ? AND user_id = ?', (id, current_user.id)).fetchone()\n    return jsonify(m)\n"),
    ("idor-php", "php", "ownership",
     "function fatura($c) {\n  $id = (int) $_GET['musteri_id'];\n  $s = $c->prepare('SELECT * FROM faturalar WHERE musteri_id = ?');\n  $s->bind_param('i', $id);\n  $s->execute();\n}\n",
     "function fatura($c) {\n  $id = (int) $_SESSION['musteri_id'];\n  $s = $c->prepare('SELECT * FROM faturalar WHERE musteri_id = ?');\n  $s->bind_param('i', $id);\n  $s->execute();\n}\n"),
    ("negative-quantity", "javascript", "amount",
     "app.post('/cart', (req, res) => {\n  const qty = req.body.qty;\n  const cost = qty * item.price;\n  wallet.charge(req.user, cost);\n  res.json({ cost });\n});\n",
     "app.post('/cart', (req, res) => {\n  const qty = Number(req.body.qty);\n  if (qty <= 0) return res.sendStatus(400);\n  const cost = qty * item.price;\n  wallet.charge(req.user, cost);\n  res.json({ cost });\n});\n"),
    ("race", "java", "race",
     "void book(long id) {\n  int seats = jdbc.queryForInt(\"SELECT seats FROM trips WHERE id = ?\", id);\n  if (seats > 0) {\n    jdbc.update(\"UPDATE trips SET seats = seats - 1 WHERE id = ?\", id);\n  }\n}\n",
     "@Transactional\nvoid book(long id) {\n  int n = jdbc.update(\"UPDATE trips SET seats = seats - 1 WHERE id = ? AND seats > 0\", id);\n  if (n == 0) throw new SoldOut();\n}\n"),
    ("admin", "javascript", "auth",
     "router.post('/admin/wipe', (req, res) => {\n  db.users.clear();\n  res.send('ok');\n});\n",
     "router.post('/admin/wipe', requireAuth, (req, res) => {\n  db.users.clear();\n  res.send('ok');\n});\n"),
]

# Definite protection: (name, language, CWE, safe code that must be dismissed, similar vulnerable code that must NOT be dismissed)
PROOF = [
    ("path", "javascript", "CWE-22",
     "function load(root, n) {\n  const p = path.resolve(root, n);\n  if (!p.startsWith(root + path.sep)) {\n    throw new Error('x');\n  }\n  return fs.readFileSync(p);\n}\n",
     "function load(root, n) {\n  const p = path.resolve(root, n);\n  if (!p.startsWith(root)) {\n    throw new Error('x');\n  }\n  return fs.readFileSync(p);\n}\n"),
    ("path-other-variable", "javascript", "CWE-22", "",
     "function load(root, n) {\n  const p = path.resolve(root, n);\n  if (!p.startsWith(root + path.sep)) {\n    throw new Error('x');\n  }\n  return fs.readFileSync(root + n);\n}\n"),
    ("command", "python", "CWE-78",
     "def f(a):\n    return subprocess.run(['wc', '-l', a], capture_output=True)\n",
     "def f(a):\n    return subprocess.run(['sh', '-c', a], capture_output=True)\n"),
    ("command-shell", "python", "CWE-78", "", "def f(a):\n    return subprocess.run(['wc ' + a], shell=True)\n"),
    ("no-upload", "php", "CWE-434", "readfile('/srv/posters/' . basename($_GET['a']));\n", "move_uploaded_file($_FILES['f']['tmp_name'], $h);\n"),
    ("constant-sql", "php", "CWE-89",
     "$s = mysqli_prepare($c, \"UPDATE h SET b = b - ? WHERE id = ?\");\nmysqli_stmt_bind_param($s, 'di', $t, $i);\n",
     "$s = mysqli_prepare($c, \"UPDATE h SET b = b - ? WHERE id = $i\");\nmysqli_stmt_bind_param($s, 'd', $t);\n"),
    ("json", "python", "CWE-502", "def f(d):\n    return json.loads(d)\n", "def f(d):\n    return pickle.loads(json.loads(d)['x'])\n"),
    ("query", "python", "CWE-89",
     "def f(c, xs):\n    marks = ','.join('?' for _ in xs)\n    q = f\"SELECT a FROM t WHERE b IN ({marks})\"\n    return c.execute(q, xs)\n",
     "def f(c, xs):\n    marks = ','.join(xs)\n    q = f\"SELECT a FROM t WHERE b IN ({marks})\"\n    return c.execute(q)\n"),
    ("loop", "c", "CWE-787",
     "int f(int *d, int cap, const int *s, int n) {\n  int i;\n  for (i = 0; i < cap && i < n; i++) {\n    d[i] = s[i];\n  }\n  return i;\n}\n",
     "int f(int *d, int cap, const int *s, int n) {\n  int i;\n  for (i = 0; i < cap && i < n; i++) {\n    d[i] = s[i];\n  }\n  d[i] = 0;\n  return i;\n}\n"),
    ("multiplication", "c", "CWE-190",
     "void *f(size_t n, size_t sz) {\n  if (sz > SIZE_MAX / n) return NULL;\n  return malloc(n * sz);\n}\n",
     "void *f(size_t n, size_t sz, size_t k) {\n  if (sz > SIZE_MAX / n) return NULL;\n  return malloc(n * sz * k);\n}\n"),
]


def cwes(code, lang):
    return {c for h in sinks.scan(code, lang) for c in h["cwes"]}


def kinds(code, lang):
    return {t["kind"] for t in logic.triggers(list(enumerate(code.splitlines(), 1)), lang, code)}


def pipeline(answer):
    """Runs the whole pipeline with a fake model: no unit may be skipped because of an error."""
    real = clients.chat, clients.embed, clients.search, clients.get_by_cwe
    doc = {"id": "x", "score": 0.9, "payload": {"source": "example", "lang": "python", "cwe_id": "CWE-22", "has_fix": True,
                                                "title": "t", "text": "VULNERABLE:\nopen(p)\nFIX:\n+ realpath(p)"}}
    clients.chat = lambda *a, **k: answer
    clients.embed = lambda texts, **k: [[0.0]] * (1 if isinstance(texts, str) else len(texts))
    clients.search = lambda *a, **k: [doc, dict(doc, id="y")]
    clients.get_by_cwe = lambda *a, **k: []
    log = []
    try:
        for _, lang, _, bad, good in SCAN + LOGIC:
            for code in filter(None, (bad, good)):
                ext = next(e for e, l in sinks.EXT_LANG.items() if l == lang)
                analyzer.to_markdown(analyzer.analyze(code, "x" + ext, progress=log.append))
    finally:
        clients.chat, clients.embed, clients.search, clients.get_by_cwe = real
    return [m for m in log if "Error while" in m]


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    fails = []
    for name, lang, want, bad, good in SCAN:
        if want and want not in cwes(bad, lang):
            fails.append(f"{name}: {want} not caught ({cwes(bad, lang)})")
        if good and (want in cwes(good, lang) if want else cwes(good, lang)):
            fails.append(f"{name}: alarm on safe code ({cwes(good, lang)})")
    for name, lang, want, bad, good in LOGIC:
        if want not in kinds(bad, lang):
            fails.append(f"{name}: not triggered ({kinds(bad, lang)})")
        if want in kinds(good, lang):
            fails.append(f"{name}: triggered on safe code")
    for name, lang, cwe, good, bad in PROOF:
        def proof(c):
            return taint.proven_safe(cwe, list(enumerate(c.splitlines(), 1)), lang)
        if good and not proof(good):
            fails.append(f"definite protection {name}: safe code not recognised")
        if proof(bad):
            fails.append(f"definite protection {name}: VULNERABLE code was dismissed")
    for ans in ('{"vulnerable": true, "cwe": "CWE-22", "title": "t", "findings": [{"title": "t", "cwe": "CWE-22", "lines": [3]}]}',
                '{"vulnerable": false, "protection": "if (x) return"}', "{}", "broken json", "[]"):
        fails += [f"pipeline ({ans[:20]}): {m}" for m in pipeline(ans)]
    # No part of a long file may be skipped silently
    long = "<?php\n" + "".join(f"function f{i}($a) {{\n  $b = $a + {i};\n  return $b;\n}}\n" for i in range(40))
    seen_lines = {n for _, ps in analyzer._units_for(long, "php", "function") for n, _ in ps}
    if len(seen_lines) < 160:
        fails.append(f"long file: only {len(seen_lines)}/160 lines are reviewed")
    # Evidence of protection: a made-up line must not be accepted
    lt = {1: "n = request.args['n']", 2: "if n not in NAMES: abort(400)", 3: "open(n)"}
    if not analyzer._protection_ok({"protection": "if n not in NAMES: abort(400)"}, 3, lt, "path"):
        fails.append("protection: real line rejected")
    for fake in ("n = secure_filename(n)", "open(n)", "", "n = request.args['n']"):
        if analyzer._protection_ok({"protection": fake}, 3, lt, "path"):
            fails.append(f"protection: line without evidence accepted: {fake!r}")
    if analyzer._protection_ok({"protection": "int len = atoi(argv[1]);"}, 3, {1: "int len = atoi(argv[1]);", 3: "memcpy(a, b, len);"}, "mem"):
        fails.append("protection: variable declaration counted as protection")
    print("\n".join(f"[FAIL] {f}" for f in fails) or
          f"[✓] {len(SCAN)} scan, {len(LOGIC)} logic rule, {len(PROOF)} definite protection, pipeline and protection evidence checks passed")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
