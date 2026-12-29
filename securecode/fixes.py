"""Verified secure code patterns by vulnerability family + language.

Small models may invent APIs that do not exist when they suggest a fix. The report therefore
adds a fixed, correct "reference fix" from here next to the model's suggestion.
"""

FIXES = {
    "sqli": {
        "python": 'cur.execute("SELECT name FROM users WHERE id = ?", (uid,))',
        "php": '$st = $conn->prepare("SELECT id FROM users WHERE username = ?");\n'
               '$st->bind_param("s", $user); $st->execute();',
        "java": 'PreparedStatement ps = db.prepareStatement("UPDATE accounts SET balance = balance - ? WHERE user_id = ?");\n'
                'ps.setInt(1, total); ps.setString(2, userId); ps.executeUpdate();',
        "javascript": 'db.query("SELECT * FROM users WHERE id = ?", [req.query.id])',
        "csharp": 'var cmd = new SqlCommand("SELECT * FROM users WHERE id = @id", conn);\n'
                  'cmd.Parameters.AddWithValue("@id", id);',
        "go": 'db.Query("SELECT name FROM users WHERE id = $1", id)',
        "*": "Use parameterized queries / prepared statements; never build SQL with string concatenation.",
    },
    "cmd": {
        "python": 'subprocess.run(["ping", "-c", "1", host], capture_output=True, text=True, check=True)\n'
                  '# + validate host first, e.g. ipaddress.ip_address(host)',
        "php": '$out = shell_exec("ping -c 1 " . escapeshellarg($host));  // prefer avoiding the shell',
        "java": 'new ProcessBuilder("ping", "-c", "1", host).start();  // argument array, no shell',
        "javascript": 'execFile("ping", ["-c", "1", host], cb)  // not exec(); validate host',
        "c": 'execlp("ping", "ping", "-c", "1", host, (char *)NULL);  /* no system()/popen(); validate host */',
        "cpp": 'execlp("ping", "ping", "-c", "1", host, (char *)NULL);  // no system()/popen(); validate host',
        "*": "Do not pass input through a shell; call the program with an argument array and allow-list the input.",
    },
    "path": {
        "python": 'base = os.path.realpath(REPORT_DIR)\n'
                  'p = os.path.realpath(os.path.join(base, name))\n'
                  'if not p.startswith(base + os.sep): abort(403)',
        "php": '$base = realpath(__DIR__ . "/pages");\n'
               '$p = realpath($base . "/" . basename($page) . ".php");\n'
               'if ($p === false || strpos($p, $base) !== 0) { http_response_code(403); exit; }\n'
               '// better: allow-list -> in_array($page, ["home", "about"], true)',
        "java": 'Path base = Paths.get(BASE).toRealPath();\n'
                'Path p = base.resolve(name).normalize();\n'
                'if (!p.startsWith(base)) throw new SecurityException("path traversal");',
        "javascript": 'const p = path.resolve(BASE, name);\n'
                      'if (!p.startsWith(path.resolve(BASE) + path.sep)) return res.sendStatus(403);',
        "*": "Canonicalize the path (realpath) and verify it is still inside the allowed base directory; prefer an allow-list.",
    },
    "xss": {
        "python": 'from markupsafe import escape\nreturn "<p>" + escape(value) + "</p>"  # or render_template with autoescape',
        "php": 'echo htmlspecialchars($value, ENT_QUOTES, "UTF-8");',
        "java": 'resp.getWriter().print(org.owasp.encoder.Encode.forHtml(order.note));',
        "javascript": 'element.textContent = value;  // instead of innerHTML',
        "*": "Encode output for its HTML context (htmlspecialchars, Encode.forHtml, autoescaping templates).",
    },
    "deser": {
        "python": "json.loads(data)  # instead of pickle.loads; yaml.safe_load instead of yaml.load",
        "php": "$obj = json_decode($data, true);  // instead of unserialize()",
        "java": 'ObjectInputFilter filter = ObjectInputFilter.Config.createFilter("com.example.Order;!*");\n'
                'in.setObjectInputFilter(filter);  // better: accept JSON and map to a DTO',
        "*": "Do not deserialize untrusted data with native serializers; use JSON + schema validation or a strict class allow-list.",
    },
    "mem": {
        "c": 'if (len >= sizeof(dst)) return -1;   /* untrusted length checked against destination */\n'
             'memcpy(dst, src, len);\ndst[len] = \'\\0\';',
        "cpp": 'std::string name(t->data, std::min<size_t>(t->len, MAX_NAME - 1));',
        "*": "Check the length against the destination size before copying; use bounded functions.",
    },
    "fmt": {
        "c": 'printf("%s", name);',
        "cpp": 'printf("%s", name);  // or std::cout << name',
        "*": "Always use a constant format string.",
    },
    "authz": {
        "php": 'session_start();\nif (($_SESSION["role"] ?? "") !== "admin") { http_response_code(403); exit; }\n'
               '// role comes from the server-side session, never from a cookie',
        "python": 'if session.get("role") != "admin": abort(403)  # server-side session, checked per request',
        "java": 'if (!request.isUserInRole("admin")) { resp.sendError(403); return; }',
        "*": "Enforce authorization on the server using the authenticated session, not client-controlled values.",
    },
    "crypto": {
        "php": '$hash = password_hash($_POST["password"], PASSWORD_DEFAULT);\n'
               'if (password_verify($_POST["password"], $row["password"])) { ... }',
        "python": "from argon2 import PasswordHasher  # or bcrypt.hashpw(pw, bcrypt.gensalt())",
        "java": "BCrypt.hashpw(password, BCrypt.gensalt());  // or Argon2 / PBKDF2",
        "*": "Use bcrypt / scrypt / Argon2 for passwords; AES-GCM with random nonces for encryption.",
    },
    "secret": {
        "php": '$conn = mysqli_connect(getenv("DB_HOST"), getenv("DB_USER"), getenv("DB_PASS"), getenv("DB_NAME"));',
        "python": 'password = os.environ["DB_PASSWORD"]',
        "*": "Load secrets from environment variables or a secret manager; never hard-code them.",
    },
    "info": {
        "python": "app.run(debug=False)  # and return generic error pages",
        "java": 'catch (Exception e) { log.error("order failed", e); resp.sendError(500); }',
        "*": "Log details server-side and return a generic error message; disable debug mode.",
    },
    "int": {
        "java": "int total = Math.multiplyExact(qty, order.unitPrice);  // throws on overflow; also check qty > 0",
        "c": "if (b != 0 && a > SIZE_MAX / b) return -1;  /* check before a * b */",
        "*": "Validate ranges (e.g. quantity > 0) and check for overflow before arithmetic.",
    },
    "code": {
        "python": "ast.literal_eval(s)  # for literals only; never eval/exec user input",
        "*": "Never evaluate user input as code; use explicit dispatch tables or safe parsers.",
    },
}

FIXES.update({
    "random": {
        "python": "token = secrets.token_urlsafe(32)",
        "php": "$token = bin2hex(random_bytes(32));",
        "java": "byte[] b = new byte[32]; new SecureRandom().nextBytes(b);",
        "javascript": 'const token = crypto.randomBytes(32).toString("hex");',
        "csharp": "var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));",
        "go": "b := make([]byte, 32)\nif _, err := crand.Read(b); err != nil { return err }  // crypto/rand",
        "ruby": "token = SecureRandom.hex(32)",
        "*": "Generate secrets with the platform's cryptographically secure random generator.",
    },
    "compare": {
        "php": "if (!hash_equals($expected, $given)) { http_response_code(403); exit; }",
        "python": "if not hmac.compare_digest(expected, given): abort(403)",
        "javascript": "crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b))  // equal lengths required",
        "*": "Compare secrets with a type-strict, constant-time function.",
    },
    "sig": {
        "javascript": 'const claims = jwt.verify(token, publicKey, { algorithms: ["RS256"] });  // never jwt.decode for auth',
        "python": 'claims = jwt.decode(token, key, algorithms=["HS256"])  # signature is verified',
        "*": "Verify the token signature with a fixed algorithm before trusting any claim.",
    },
    "race": {
        "python": 'cur = db.execute("UPDATE accounts SET balance = balance - ? WHERE id = ? AND balance >= ?", (amount, uid, amount))\n'
                  "if cur.rowcount != 1: abort(409)  # check and update in one atomic statement",
        "*": "Make check and update atomic: one conditional UPDATE, SELECT ... FOR UPDATE in a transaction, or a lock.",
    },
    "amount": {
        "python": "if amount <= 0: abort(400)",
        "*": "Reject zero, negative and out-of-range amounts before any calculation.",
    },
    "xxe": {
        "java": 'f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);',
        "python": "import defusedxml.ElementTree as ET  # or lxml.etree.XMLParser(resolve_entities=False, no_network=True)",
        "csharp": "var s = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null };",
        "*": "Disable DTDs and external entities in the XML parser.",
    },
    "CWE-918": {
        "*": "Allow-list the destination hosts; resolve the name, reject private/loopback/link-local addresses, and do not follow redirects.",
    },
    "CWE-1321": {
        "javascript": 'if (key === "__proto__" || key === "constructor" || key === "prototype") continue;',
    },
    "CWE-601": {"*": "Redirect only to relative paths or to an allow-list of hosts."},
    "tls": {"*": "Keep certificate and host name verification enabled; add private CAs to the trust store instead."},
})


def reference_fix(family, lang):
    table = FIXES.get(family)
    if not table:
        return ""
    return table.get(lang) or table.get("*", "")
