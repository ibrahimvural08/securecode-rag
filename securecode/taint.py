"""Lightweight data-flow scan: untrusted source -> variables -> dangerous operation.

sinks.py looks at single lines; this module follows, inside each function, which variables receive
data from the user and checks whether there is a protection in between (validation, escaping,
allow-list). It is not a full compiler analysis; it produces hints with evidence for the model.

If "flow" is True in a hint, an unprotected path was found from an external source (request, argv,
archive entry...) to a dangerous operation. If False, it is only a pattern/parameter-level suspicion.
"""
import re

from . import units

WEB = {"python", "php", "java", "javascript", "csharp", "go", "ruby", "rust"}

# ---------------------------------------------------------------- Sources
SOURCES = {
    "python": r"\brequest\.(args|form|json|values|data|files|cookies|headers|GET|POST|get_json|query_params|"
              r"path_params|query_string|body|params|stream)|\binput\s*\(|\bsys\.(argv|stdin)|self\.get_(query_)?argument",
    "php": r"\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|php://input|\$request->(input|get|query|post|all|file|header)|getallheaders",
    "java": r"\.get(Parameter|ParameterValues|Header|QueryString|InputStream|Reader|Cookies|PathInfo|Part)\s*\(|"
            r"@(RequestParam|PathVariable|RequestBody|RequestHeader|QueryParam|PathParam|FormParam)|\.nextLine\s*\(|\bargs\s*\[",
    "javascript": r"\breq(uest)?\.(query|params|body|headers|cookies|url|originalUrl|files?|param|get)\b|ctx\.(query|params|request)|"
                  r"location\.(hash|search|href)|document\.(URL|cookie|referrer)|process\.argv|URLSearchParams|event\.data\b",
    "csharp": r"\bRequest(\.|\[)|\[From(Query|Body|Route|Form|Header)|Console\.ReadLine|\bargs\s*\[|QueryString",
    "go": r"\.(URL\.(Query|Path)|FormValue|PostFormValue|PathValue|FormFile|PostForm|Cookie)\b|\br\.(Body|Form|Header|URL)\b|mux\.Vars|"
          r"\bc\.(Query|Param|DefaultQuery|GetHeader|BindJSON|ShouldBind\w*|FormValue)\b|os\.(Args|Stdin)",
    "ruby": r"\bparams\b|\brequest\.(params|body|headers|env|GET|POST|query)|\bcookies\[|\bgets\b|\bARGV\b",
    "rust": r"web::(Query|Path|Json|Form)|env::args|\breq\.\w+|read_line\s*\(",
    "c": r"\bargv\s*\[|\bgetenv\s*\(|\bfgets\s*\(|\brecv\w*\s*\(|\bscanf\s*\(",
    "shell": r"\$[1-9@*]|\$\{[1-9@*]|\bread\s+(-\w+\s+)*\w|\$QUERY_STRING",
}
SOURCES["cpp"] = SOURCES["c"] + r"|\bcin\s*>>|getline\s*\(\s*(std::)?cin"
# The name of an archive entry is also controlled by the attacker (zip slip)
ARCHIVE = (r"\.(infolist|namelist|getmembers|getnames)\s*\(|\.getNextEntry\s*\(|\.getNextTarEntry|\.entries\s*\(\)|"
           r"\bentry(Name|\.(getName|FullName|fileName|path|name)\b)|\b(hdr|header|zf|file|f)\.Name\b(?=.*\bJoin)|"
           r"\btar\.(NewReader)|statIndex\s*\(|getNameIndex\s*\(")
_SRC = {l: re.compile(rx) for l, rx in SOURCES.items()}
_ARC = re.compile(ARCHIVE)

# Assignments that convert the value to a number end text injection
CAST = re.compile(r"^\(?\s*(int|float|bool|intval|floatval|parseInt|parseFloat|Number|\(int\)|\(float\)|uuid\.UUID|"
                  r"(Integer|Long|Double)\.(parse\w+|valueOf)|strconv\.(Atoi|Parse\w+)|(int|long|Guid)\.Parse|Convert\.ToInt\w+)\s*\(?")

# ---------------------------------------------------------------- Protections (family -> pattern)
GUARDS = {
    "path": r"realpath|basename|secure_filename|commonpath|is_relative_to|safe_join|send_from_directory|normalize\s*\(|"
            r"getCanonical|toRealPath|path\.(resolve|relative|normalize)|filepath\.(Clean|Base|Rel|IsLocal)|SecureJoin|"
            r"GetFullPath|GetFileName\b|expand_path|cleanpath|canonicalize|starts?_?with\s*\(\s*(base|root|BASE|ROOT)|"
            r"filter\s*=\s*['\"]data|contains\s*\(\s*\"\.\.|includes\s*\(\s*['\"]\.\.|['\"]\.\.['\"]\s+in\b",
    "ssrf": r"is_private|is_global|ipaddress\.|isPrivate|IsPrivate|getByName|gethostby|getaddrinfo|LookupIP|"
            r"\.(hostname|netloc|host|Host|getHost\(\))\b.{0,40}(\bin\b|includes|has|contains|equals|===?|!==?)|parse_url|FILTER_FLAG_NO_PRIV|is_?[sS]afe\w*",
    "redirect": r"url_has_allowed_host|is_safe_url|IsLocalUrl|url_from|\.(netloc|host|hostname|Host)\b|parse_url|"
                r"starts?_?[wW]ith\??\s*\(\s*['\"]/|is_?[sS]afe\w*",
    "cmd": r"escapeshell(arg|cmd)|shlex\.(quote|split)|shellescape|Shellwords|execFile|quote\s*\(",
    "xss": r"htmlspecialchars|htmlentities|escape\w*\s*\(|encodeFor|Encode\w*\s*\(|sanitize|DOMPurify|bleach|textContent|strip_tags|"
           r"HTMLEscapeString|html/template",
    "sqli": r"escape_string|quote_identifier|sanitize_sql|\.quote\s*\(|escape\s*\(",
    "xxe": r"disallow-doctype-decl|external-(general|parameter)-entities|SECURE_PROCESSING|ExpandEntityReferences\s*\(\s*false|"
           r"ACCESS_EXTERNAL|SUPPORT_DTD|resolve_entities\s*=\s*False|defusedxml|XmlResolver\s*=\s*null|DtdProcessing\.(Prohibit|Ignore)|"
           r"libxml_disable_entity_loader|noent\s*:\s*false",
    "deser": r"allowed_classes|ObjectInputFilter|setObjectInputFilter|resolveClass|SafeLoader|safe_load|permitted_classes|"
             r"hmac|compare_digest|verify\w*\(|SerializationBinder",
    "proto": r"__proto__|hasOwn|Object\.create\s*\(\s*null|new\s+Map\b|structuredClone",
    "code": r"literal_eval",
    "header": r"\\r|\\n|urlencode|encodeURI|quote\s*\(|escape",
    "log": r"\\r|\\n|replace|escape|%q|repr\s*\(|encode",
    "mass": r"permit\s*\(|only\s*\(|pick\s*\(|fillable|validated\s*\(|\.dict\(|serializer|allowed",
}
# Allow-list check, valid for every family
ALLOW = (r"(?i)\b(allow(ed)?|permitted|valid|white|safe|trusted)_?(list|(\w*_)?(domain|host|url|origin|ext|extension|type|path|cmd|command|file|column|field|key|name)\w*)\b|"
         r"\bin\s+(allowed|valid|safe|white)\w*|\b(in_array|array_key_exists)\s*\(")
_GUARD = {k: re.compile(rx) for k, rx in GUARDS.items()}
_ALLOW = re.compile(ALLOW)

# ---------------------------------------------------------------- Dangerous operations
# (languages, pattern, family, CWEs, description, whether data from parameters also counts)
SINKS = [
    # Server-side request
    ({"python"}, r"\b(urlopen|urlretrieve|requests\.(get|post|put|patch|delete|head|request)|httpx\.\w+|(session|client|http)\.(get|post|request)|"
                 r"urllib3\.\w+|aiohttp\.\w+|pycurl|HTTPS?Connection)\s*\(", "ssrf", ["CWE-918"], True),
    ({"php"}, r"\b(curl_init|curl_setopt|file_get_contents|fopen|readfile|get_headers|getimagesize|simplexml_load_file)\s*\((?=[^;]*(https?|url|uri|URL|curl|host))", "ssrf", ["CWE-918"], True),
    ({"java"}, r"\bnew\s+URL\s*\(|\bURI\.create\s*\(|\bnew\s+Http(Get|Post)\s*\(|(restTemplate|webClient)\.\w+\s*\(|HttpRequest\.newBuilder\s*\(|Jsoup\.connect\s*\(", "ssrf", ["CWE-918"], True),
    ({"javascript"}, r"\b(axios(\.\w+)?|fetch|got(\.\w+)?|needle(\.\w+)?|superagent\.\w+|https?\.(get|request)|request(\.(get|post))?)\s*\(", "ssrf", ["CWE-918"], True),
    ({"go"}, r"\bhttp\.(Get|Post|Head|PostForm|NewRequest\w*)\s*\(|client\.Get\s*\(|net\.Dial\w*\s*\(", "ssrf", ["CWE-918"], True),
    ({"csharp"}, r"\b(WebRequest\.Create|DownloadString|DownloadData|GetAsync|GetStringAsync|PostAsync|new\s+Uri)\s*\(", "ssrf", ["CWE-918"], True),
    ({"ruby"}, r"\b(URI\.open|open|Net::HTTP\.\w+|HTTParty\.\w+|RestClient\.\w+|Faraday\.\w+|Excon\.\w+)\s*\(?(?=.*(url|uri|URI|host|http))", "ssrf", ["CWE-918"], False),
    ({"rust"}, r"\breqwest::(blocking::)?get\s*\(|client\.(get|post)\s*\(", "ssrf", ["CWE-918"], True),
    # File path
    ({"python"}, r"(?<![\w.])open\s*\(|\b(send_file|FileResponse|os\.(remove|unlink|rename|listdir|makedirs|path\.join)|shutil\.\w+|Path)\s*\(|\.extract(all)?\s*\(|\.(read_text|write_text|read_bytes|write_bytes)\s*\(", "path", ["CWE-22"], True),
    ({"php"}, r"\b(fopen|file_get_contents|file_put_contents|readfile|file|unlink|copy|rename|opendir|scandir|include(_once)?|require(_once)?|extractTo)\b\s*\(?", "path", ["CWE-22", "CWE-98"], True),
    ({"java"}, r"\bnew\s+(File|FileInputStream|FileOutputStream|FileReader|FileWriter|RandomAccessFile)\s*\(|\bPaths?\.(get|of)\s*\(|\.resolve\s*\(|Files\.\w+\s*\(", "path", ["CWE-22"], True),
    ({"javascript"}, r"\b(readFile|writeFile|createReadStream|createWriteStream|unlink|readdir|appendFile|stat|sendFile|download)(Sync)?\s*\(|\bpath\.join\s*\(", "path", ["CWE-22"], True),
    ({"go"}, r"\b(os\.(Open|OpenFile|Create|ReadFile|WriteFile|Remove|MkdirAll)|ioutil\.(ReadFile|WriteFile)|filepath\.Join|path\.Join|http\.ServeFile)\s*\(", "path", ["CWE-22"], True),
    ({"csharp"}, r"\b(File\.\w+|Path\.Combine|PhysicalFile|new\s+(FileStream|StreamReader|StreamWriter)|ExtractToFile|MapPath|TransmitFile|WriteFile)\s*\(", "path", ["CWE-22"], True),
    ({"ruby"}, r"\b(File\.(open|read|write|new|join|delete)|IO\.(read|readlines)|send_file|Dir\.\w+|FileUtils\.\w+)\b", "path", ["CWE-22"], True),
    ({"rust"}, r"\b(File::(open|create)|fs::\w+|NamedFile::open)\s*\(|\.join\s*\(", "path", ["CWE-22"], True),
    ({"c", "cpp"}, r"\b(fopen|open|unlink|remove|chmod|rename|opendir|ifstream|ofstream)\s*\(", "path", ["CWE-22", "CWE-73"], False),
    # Command
    ({"python"}, r"\b(os\.(system|popen|exec\w+|spawn\w+)|subprocess\.\w+|commands\.\w+|pty\.spawn)\s*\((?!\s*\[)", "cmd", ["CWE-78"], True),
    ({"php"}, r"\b(system|exec|shell_exec|passthru|popen|proc_open|pcntl_exec)\s*\(|`[^`]*\$", "cmd", ["CWE-78"], True),
    ({"java"}, r"\.exec\s*\(|new\s+ProcessBuilder\s*\(", "cmd", ["CWE-78"], True),
    ({"javascript"}, r"\bexec(Sync)?\s*\(|\bspawn(Sync)?\s*\(", "cmd", ["CWE-78"], True),
    ({"go"}, r"\bexec\.Command(Context)?\s*\(|syscall\.Exec\s*\(", "cmd", ["CWE-78"], True),
    ({"csharp"}, r"Process\.Start\s*\(|\.Arguments\s*=|\.FileName\s*=", "cmd", ["CWE-78"], True),
    ({"ruby"}, r"\b(system|exec|spawn|popen\w*|capture\w*)\b\s*\(?(?=.*(#\{|\+|\w))|`[^`]*#\{|%x[\[({]", "cmd", ["CWE-78"], True),
    ({"rust"}, r"Command::new\s*\(|\.args?\s*\(", "cmd", ["CWE-78"], False),
    ({"c", "cpp"}, r"\b(system|popen|exec[lv]p?e?)\s*\(", "cmd", ["CWE-78"], True),
    ({"shell"}, r"\beval\b|\b(ba)?sh\s+-c\b|\bxargs\b", "cmd", ["CWE-78"], True),
    # SQL: raw query + concatenation
    (WEB, r"(?i)[\"'`].*\b(select\b.+\bfrom|insert\s+into|update\b.+\bset|delete\s+from|where|order\s+by)\b.*([\"']\s*(\+|\.|%|<<)|\$\{|#\{|\{\w|\$[A-Za-z_{]|%[sdv]|\.format)", "sqli", ["CWE-89"], True),
    ({"ruby"}, r"\.(where|find_by_sql|order|joins|having|group|pluck|exists\?|update_all|delete_all|execute)\s*\(?\s*[\"'].*#\{", "sqli", ["CWE-89"], True),
    ({"javascript"}, r"\.(find|findOne|updateOne|deleteOne|updateMany|deleteMany|\$where)\s*\((?=[^)]*\breq)", "sqli", ["CWE-943"], False),
    # HTML output
    ({"php"}, r"\b(echo|print|printf)\b|<\?=", "xss", ["CWE-79"], False),
    ({"python"}, r"\breturn\s+.*<\w|HttpResponse\s*\(|make_response\s*\(|render_template_string\s*\(|Markup\s*\(|mark_safe\s*\(|\.write\s*\(.*<", "xss", ["CWE-79", "CWE-1336"], False),
    ({"java"}, r"(?<!System\.out)(?<!System\.err)\.(print|println|write|append)\s*\(.*(<|\+)|<%=", "xss", ["CWE-79"], False),
    ({"javascript"}, r"\bres(ponse)?\.(send|write|end)\s*\((?!\s*\{)|innerHTML|outerHTML|document\.write|insertAdjacentHTML|dangerouslySetInnerHTML|\.(html|append|prepend)\s*\(", "xss", ["CWE-79"], False),
    ({"go"}, r"\bfmt\.Fprint\w*\s*\(\s*w\b|\bw\.Write\s*\(|template\.(HTML|JS|URL)\s*\(|io\.WriteString\s*\(\s*w\b", "xss", ["CWE-79"], False),
    ({"csharp"}, r"Response\.Write\s*\(|Html\.Raw\s*\(|\bContent\s*\(|InnerHtml\s*=", "xss", ["CWE-79"], False),
    ({"ruby"}, r"\braw\b|html_safe|render\s*\(?\s*(inline|html|text)|<%==", "xss", ["CWE-79"], False),
    # Redirect
    ({"python"}, r"\b(redirect|HttpResponseRedirect|RedirectResponse)\s*\(", "redirect", ["CWE-601"], False),
    ({"php"}, r"(?i)header\s*\(\s*[\"']\s*Location|->redirect\s*\(|wp_redirect\s*\(", "redirect", ["CWE-601"], True),
    ({"java"}, r"\.sendRedirect\s*\(|\"redirect:\"|setHeader\s*\(\s*\"Location", "redirect", ["CWE-601"], True),
    ({"javascript"}, r"\bres\.redirect\s*\(|location(\.href)?\s*=(?!=)|location\.(assign|replace)\s*\(", "redirect", ["CWE-601"], True),
    ({"go"}, r"\bhttp\.Redirect\s*\(|c\.Redirect\s*\(", "redirect", ["CWE-601"], True),
    ({"csharp"}, r"\bRedirect(Permanent)?\s*\(", "redirect", ["CWE-601"], True),
    ({"ruby"}, r"\bredirect_to\b", "redirect", ["CWE-601"], True),
    # Code / template / deserialization
    ({"python"}, r"(?<![\w.])(eval|exec)\s*\(|\b(Template|from_string|render_template_string)\s*\(", "code", ["CWE-95", "CWE-1336"], True),
    ({"php"}, r"\b(eval|assert|create_function|call_user_func(_array)?)\s*\(|\$\w+\s*\(\s*\$", "code", ["CWE-95", "CWE-470"], False),
    ({"javascript"}, r"(?<![\w.])eval\s*\(|new\s+Function\s*\(|vm\.run\w+\s*\(|(?<![\w.])require\s*\(\s*[a-z]", "code", ["CWE-95"], True),
    ({"java"}, r"\.eval\s*\(|parseExpression\s*\(|Class\.forName\s*\(|\.lookup\s*\(|createValueExpression\s*\(", "code", ["CWE-94", "CWE-917", "CWE-470"], True),
    ({"csharp"}, r"CSharpScript\.\w+|Type\.GetType\s*\(|Assembly\.Load\w*\s*\(", "code", ["CWE-94", "CWE-470"], True),
    ({"ruby"}, r"(?<![\w.])eval\b|instance_eval|class_eval|\.(send|public_send|constantize)\b", "code", ["CWE-95", "CWE-470"], True),
    ({"python"}, r"\b(pickle|cPickle|dill|marshal|jsonpickle)\.(loads?|decode)\s*\(|yaml\.(load|unsafe_load|full_load)\s*\(", "deser", ["CWE-502"], True),
    ({"php"}, r"\bunserialize\s*\(", "deser", ["CWE-502"], True),
    ({"java"}, r"new\s+ObjectInputStream\s*\(|\.fromXML\s*\(|new\s+XMLDecoder\s*\(|enableDefaultTyping", "deser", ["CWE-502"], True),
    ({"csharp"}, r"\.Deserialize\w*\s*\((?!<)|TypeNameHandling\.(All|Auto|Objects)", "deser", ["CWE-502"], True),
    ({"ruby"}, r"\bMarshal\.load|YAML\.(load|unsafe_load)\b|Oj\.load", "deser", ["CWE-502"], True),
    ({"javascript"}, r"\bunserialize\s*\(|serialize\.unserialize|yaml\.load\s*\(", "deser", ["CWE-502"], True),
    # LDAP / XPath / header / log / mass assignment / ReDoS
    (WEB, r"(?i)\(\s*(uid|cn|sAMAccountName|mail|ou)\s*=.*([\"']\s*[+.%]|\$|\{|%s)", "ldap", ["CWE-90"], True),
    (WEB, r"(?i)(xpath|selectNodes|SelectSingleNode|evaluate)\w*\s*\(.*([\"']\s*[+.%]|\$|\{)", "xpath", ["CWE-643"], True),
    (WEB - {"php"}, r"(?i)\b(set_?header|add_?header|setcookie|header)\s*\(|\.headers\[[^\]]+\]\s*=", "header", ["CWE-113"], False),
    ({"python", "java", "go", "csharp", "javascript"}, r"\b(log(ger|ging)?|LOG|console)\.(info|warn(ing)?|error|debug|log|Print\w*)\s*\(", "log", ["CWE-117"], False),
    ({"javascript"}, r"\.(create|update|updateOne|findByIdAndUpdate|assign|build|merge)\s*\((?=.*\breq\.body\s*[,)])", "mass", ["CWE-915"], False),
    ({"python"}, r"\*\*\s*\(?request\.\w+|setattr\s*\(", "mass", ["CWE-915"], False),
    ({"ruby"}, r"\.(new|create|update|update_attributes|assign_attributes)!?\s*\(?\s*params\b(?!\.)", "mass", ["CWE-915"], False),
    (WEB, r"\bre\.(compile|match|search)\s*\(|new\s+RegExp\s*\(|Pattern\.compile\s*\(|new\s+Regex\s*\(|Regexp\.new", "regex", ["CWE-1333", "CWE-400"], False),
]
FLOW_DESC = {
    "ssrf": "server-side request to a URL/host controlled by the user", "path": "file path built from untrusted data",
    "cmd": "OS command built from untrusted data", "sqli": "SQL query built from untrusted data",
    "xss": "untrusted data written to HTML output without encoding", "redirect": "redirect target controlled by the user",
    "code": "untrusted data evaluated as code/template/class name", "deser": "deserialization of untrusted data",
    "ldap": "LDAP filter built from untrusted data", "xpath": "XPath query built from untrusted data",
    "header": "untrusted data in an HTTP header/cookie (CRLF)", "log": "untrusted data written to the log unescaped",
    "mass": "request fields copied into an object without an allow-list", "regex": "regular expression built from untrusted data",
}
# Families with low priority on their own: reported only if the data comes directly from an external source
_SINKS = [(ls, re.compile(rx), fam, cwes, par) for ls, rx, fam, cwes, par in SINKS]

# ---------------------------------------------------------------- Context rules (no flow needed)
SECRETISH = (r"(?i)token|passw|secret|session|\botp\b|nonce|salt|csrf|reset|api_?key|priv(ate)?_?key|verification|captcha|invite|"
             r"credential|\biv\b|cookie|auth|sifre|parola|sifirla|dogrula|onay_?kod|davet|gizli|anahtar")
# (languages, pattern, pattern required nearby (±6 lines) | None, pattern in the function that silences it | None, CWEs, description)
CONTEXT = [
    ({"php"}, r"\b(mt_rand|rand|mt_srand|srand|uniqid|lcg_value|str_shuffle|array_rand)\s*\(", SECRETISH, r"random_bytes|random_int|openssl_random", ["CWE-338", "CWE-330"], "predictable random value used for a secret"),
    ({"python"}, r"\brandom\.(random|randint|randrange|choices?|sample|getrandbits|seed|uniform|shuffle)\s*\(", SECRETISH, r"SystemRandom|secrets\.|os\.urandom", ["CWE-338", "CWE-330"], "predictable random value used for a secret"),
    ({"javascript"}, r"Math\.random\s*\(", SECRETISH, r"randomBytes|getRandomValues|randomUUID", ["CWE-338", "CWE-330"], "predictable random value used for a secret"),
    ({"java"}, r"new\s+(java\.util\.)?Random\s*\(|Math\.random\s*\(|RandomStringUtils|ThreadLocalRandom", SECRETISH, r"SecureRandom", ["CWE-338", "CWE-330"], "predictable random value used for a secret"),
    ({"csharp"}, r"new\s+(System\.)?Random\s*\(", SECRETISH, r"RandomNumberGenerator|RNGCrypto", ["CWE-338", "CWE-330"], "predictable random value used for a secret"),
    ({"go"}, r"\brand\.(Int\w*|Read|Seed|Float\w*|Uint\w*|Perm|New)\s*\(", None, r"crypto/rand", ["CWE-338"], "math/rand is not cryptographically secure"),
    ({"ruby"}, r"\b(rand|Random\.(rand|new)|srand)\b", SECRETISH, r"SecureRandom", ["CWE-338", "CWE-330"], "predictable random value used for a secret"),
    ({"php"}, r"(?i)\$?\w*(token|passw(or)?d|hash|hmac|signature|secret|nonce|otp|digest|\bpin|\bsig)\w*(\[[^\]]*\]|->\w+|\([^)]*\))*[\"'\])]*\s*[!=]=(?!=)|[!=]=(?!=)\s*\$\w*(\[\s*[\"'])?\w*(token|passw|hash|hmac|signature|secret|nonce|otp|digest)", None, None, ["CWE-697", "CWE-208"], "loose == comparison of a secret (type juggling)"),
    ({"php"}, r"\bin_array\s*\([^;]*\$_(GET|POST|REQUEST)[^;]*\)(?!.*true)|\bstrcmp\s*\([^)]*\$_(GET|POST|REQUEST|COOKIE)[^)]*\)\s*==(?!=)", None, None, ["CWE-697"], "loose comparison with request data (type juggling)"),
    # JWT / signature
    ({"javascript"}, r"\bjwt\.decode\s*\(|\bjwt_?decode\s*\(|\bdecodeJwt\s*\(", None, r"jwt\.verify|jwtVerify", ["CWE-347", "CWE-345"], "JWT decoded without verifying its signature"),
    ({"python"}, r"verify_signature[\"']?\s*:\s*False|jwt\.decode\s*\([^)]*verify\s*=\s*False|get_unverified_claims|algorithms\s*=\s*\[[^\]]*none", None, None, ["CWE-347"], "JWT decoded without verifying its signature"),
    ({"java"}, r"\.parseClaimsJwt\s*\(|\bJWT\.decode\s*\(|Algorithm\.none", None, r"\.verify\s*\(|parseClaimsJws", ["CWE-347"], "JWT decoded without verifying its signature"),
    ({"go"}, r"\.ParseUnverified\s*\(|SigningMethodNone|UnsafeAllowNoneSignatureType", None, None, ["CWE-347"], "JWT decoded without verifying its signature"),
    ({"php", "ruby", "csharp"}, r"JWT\.decode\s*\([^)]*(false|nil,\s*false)|RequireSignedTokens\s*=\s*false|ValidateIssuerSigningKey\s*=\s*false|explode\s*\(\s*['\"]\.['\"]\s*,\s*\$\w*(jwt|token)", None, r"hash_hmac|openssl_verify|hash_equals", ["CWE-347"], "JWT decoded without verifying its signature"),
    # TLS
    ({"python"}, r"_create_unverified_context|CERT_NONE|check_hostname\s*=\s*False|verify\s*=\s*False|AutoAddPolicy", None, None, ["CWE-295"], "TLS/host verification disabled"),
    ({"php"}, r"CURLOPT_SSL_VERIFY(PEER|HOST)\s*,\s*(0|false|FALSE)|verify_peer[\"']\s*=>\s*false", None, None, ["CWE-295"], "TLS/host verification disabled"),
    ({"java"}, r"ALLOW_ALL_HOSTNAME|NoopHostnameVerifier|TrustAll|checkServerTrusted\s*\([^)]*\)[^{;]*\{\s*(\}|$)|verify\s*\(String\s+\w+,\s*SSLSession\s+\w+\)\s*\{\s*(return true|$)", None, None, ["CWE-295"], "TLS/host verification disabled"),
    ({"javascript"}, r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED|strictSSL\s*:\s*false", None, None, ["CWE-295"], "TLS/host verification disabled"),
    ({"csharp"}, r"ServerCertificate(Custom)?ValidationCallback\s*(\+?=)|DangerousAcceptAnyServerCertificate", None, r"SslPolicyErrors\.None", ["CWE-295"], "TLS/host verification disabled"),
    ({"ruby"}, r"VERIFY_NONE|verify(_ssl)?\s*(=>|:)\s*false", None, None, ["CWE-295"], "TLS/host verification disabled"),
    ({"rust"}, r"danger_accept_invalid_(certs|hostnames)\s*\(\s*true", None, None, ["CWE-295"], "TLS/host verification disabled"),
    ({"c", "cpp"}, r"SSL_VERIFY_NONE|CURLOPT_SSL_VERIFY(PEER|HOST)\s*,\s*0", None, None, ["CWE-295"], "TLS/host verification disabled"),
    ({"go"}, r"InsecureIgnoreHostKey\s*\(|InsecureSkipVerify\s*[:=]+\s*(?!false|true)|\.InsecureSkipVerify\s*=\s*true|VersionTLS1[01]\b|VersionSSL30", None, None, ["CWE-295", "CWE-327"], "weak TLS/SSH host verification"),
    # XXE
    ({"python"}, r"\b(etree\.(parse|fromstring|XMLParser)|minidom\.parse\w*|sax\.(parse\w*|make_parser)|pulldom\.parse\w*)\s*\(", r"lxml|sax|minidom|pulldom|resolve_entities", GUARDS["xxe"], ["CWE-611"], "XML parser may resolve external entities"),
    ({"php"}, r"LIBXML_NOENT|LIBXML_DTDLOAD", None, None, ["CWE-611"], "XML parser may resolve external entities"),
    ({"java"}, r"\b(DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory|SchemaFactory|SAXReader|SAXBuilder|XMLReaderFactory)\b.*(newInstance|newFactory|create|new\s)", None, GUARDS["xxe"], ["CWE-611"], "XML parser may resolve external entities"),
    ({"csharp"}, r"new\s+(XmlDocument|XmlTextReader|XPathDocument)\s*\(|DtdProcessing\.Parse|new\s+XmlUrlResolver", None, GUARDS["xxe"], ["CWE-611"], "XML parser may resolve external entities"),
    ({"javascript"}, r"noent\s*:\s*true|expandEntities\s*:\s*true", None, None, ["CWE-611"], "XML parser may resolve external entities"),
    ({"ruby"}, r"(\.noent|NOENT|DTDLOAD)\b", None, None, ["CWE-611"], "XML parser may resolve external entities"),
    ({"c", "cpp"}, r"XML_PARSE_NOENT|XML_PARSE_DTDLOAD|setCreateEntityReferenceNodes", None, r"setDisableDefaultEntityResolution\s*\(\s*true", ["CWE-611"], "XML parser may resolve external entities"),
    # Cryptography
    ({"python"}, r"\bMODE_ECB\b|modes\.ECB|\b(DES3?|ARC4|Blowfish)\.new|algorithms\.(ARC4|TripleDES|Blowfish)|hashlib\.new\s*\(\s*[\"'](md5|sha1|md4)", None, None, ["CWE-327"], "weak or broken cryptographic algorithm"),
    ({"php"}, r"(?i)\b(mcrypt_\w+|openssl_encrypt\s*\([^;]*(ecb|des|rc4)|crypt\s*\()", None, None, ["CWE-327"], "weak or broken cryptographic algorithm"),
    ({"java"}, r"getInstance\s*\(\s*\"(DES|DESede|RC2|RC4|ARCFOUR|Blowfish|AES\"|AES/ECB|MD2|MD4|MD5|SHA-?1\")|NullCipher|ECBMode", None, None, ["CWE-327"], "weak or broken cryptographic algorithm"),
    ({"javascript"}, r"(?i)create(Cipher|Decipher)\s*\(|createHash\s*\(\s*['\"](md5|sha1|md4)|createCipheriv\s*\(\s*['\"](des|rc4|[^'\"]*ecb)|CryptoJS\.(MD5|SHA1|DES|RC4)|mode\.ECB", None, None, ["CWE-327"], "weak or broken cryptographic algorithm"),
    ({"csharp"}, r"\b(MD5|SHA1|DES|TripleDES|RC2)(CryptoServiceProvider|Managed|Cng)?\.Create|new\s+(MD5|SHA1|DES|TripleDES|RC2)\w*\s*\(|CipherMode\.ECB", None, None, ["CWE-327"], "weak or broken cryptographic algorithm"),
    ({"go"}, r"\b(md5|sha1)\.(New|Sum)\b|\bdes\.New|\brc4\.New|NewECB", None, None, ["CWE-327"], "weak or broken cryptographic algorithm"),
    ({"ruby"}, r"Digest::(MD5|SHA1)|(?i:Cipher(\.new|::Cipher\.new)\s*\(\s*['\"][^'\"]*(des|rc4|ecb))", None, None, ["CWE-327"], "weak or broken cryptographic algorithm"),
    ({"c", "cpp"}, r"\b(MD5|SHA1|DES|RC4)(_Init|_Update|_set_key|_encrypt|_ecb_encrypt)?\s*\(|EVP_(md5|sha1|des\w*|rc4|\w+_ecb)\s*\(|CALG_(MD5|SHA1|DES|RC4)", None, None, ["CWE-327"], "weak or broken cryptographic algorithm"),
    ({"java", "csharp", "go", "javascript", "python"}, r"(?i)(IvParameterSpec|NewCBC\w+|NewCTR|\biv\s*[:=]+)\s*\(?\s*(new\s+byte\s*\[|b?[\"'][^\"']+[\"']|\[\]byte\(\s*\")", None, None, ["CWE-329", "CWE-1204"], "static initialization vector"),
    # Prototype pollution: write with a variable key + object traversal/recursion
    ({"javascript"}, r"\b\w+\[\s*[a-zA-Z_]\w*(\[\w+\])?\s*\]\s*=(?!=)|\]\s*\[\s*\w+\s*\]\s*=(?!=)", r"for\s*\(.*\bin\b|Object\.(keys|entries)|\.split\s*\(|merge|extend|\.reduce\s*\(", GUARDS["proto"], ["CWE-1321"], "object key taken from data (prototype pollution)"),
    # Configuration
    ({"python", "go", "php", "ruby", "c", "cpp", "shell"}, r"chmod\w*\s*\(?[^;\n]*\b0?o?(777|666)\b|umask\s*\(\s*0+\s*\)|os\.(OpenFile|WriteFile|Mkdir\w*)\s*\([^\n]*0o?(777|666)", None, None, ["CWE-732", "CWE-276"], "world-writable permissions"),
    ({"python", "javascript", "java", "php", "csharp", "go", "ruby"}, r"(?i)Access-Control-Allow-Origin[\"']?\s*[,:=]\s*[\"']?\s*\*|AllowAnyOrigin|csrf_exempt|csrf\s*\(\s*\)\s*\.\s*disable|CSRFProtect\s*=\s*False|skip_before_action\s+:verify_auth", None, None, ["CWE-942", "CWE-352"], "cross-origin/CSRF protection weakened"),
    ({"java", "javascript", "csharp", "go", "python"}, r"(?i)(setSecure|setHttpOnly)\s*\(\s*false|\b(httpOnly|secure)\s*[:=]\s*false", None, None, ["CWE-614", "CWE-1004"], "cookie without Secure/HttpOnly"),
    ({"c", "cpp"}, r"\b(access|stat|lstat)\s*\(", r"\b(fopen|open|unlink|chmod|rename)\s*\(", r"fstat|O_NOFOLLOW", ["CWE-367"], "file checked then used (TOCTOU)"),
    ({"python"}, r"tempfile\.mktemp\s*\(", None, None, ["CWE-377"], "insecure temp file"),
]
_CONTEXT = [(ls, re.compile(rx), re.compile(near) if near else None, re.compile(no) if no else None, c, d)
            for ls, rx, near, no, c, d in CONTEXT]

# ---------------------------------------------------------------- Code that builds HTML text
_TAG = (r"</?(h[1-6]|p|div|span|a|t[dhr]|table|li|[uo]l|b|i|em|strong|input|img|script|style|body|html|head|title|form|button|"
        r"option|select|textarea|label|section|article|header|footer|nav|br|hr|pre|code|svg|iframe|small|blockquote)\b")
HTML_TAG = re.compile("(?i)" + _TAG)
# Expressions embedded in text: ${x}, #{x}, {x} (f-string / $"") and + x + / . $x . concatenation
_INTERP = {
    "javascript": r"\$\{([^{}]*(?:\{[^{}]*\}[^{}]*)*)\}?", "ruby": r"#\{([^{}]+)\}", "python": r"\{([^{}]+)\}",
    "csharp": r"\{([^{}]+)\}", "php": r"\{?(\$\w+(?:->\w+|\[[^\]]*\])*)",
}
_INTERP = {l: re.compile(rx) for l, rx in _INTERP.items()}
_JOIN = {l: re.compile(r"[\"'`]\s*" + op + r"\s*([^\"'`;]+)|([\w$.\[\]()>-]+)\s*" + op + r"\s*(?=[\"'`])")
         for l, op in (("javascript", r"\+"), ("java", r"\+"), ("python", r"\+"), ("csharp", r"\+"), ("go", r"\+"), ("ruby", r"\+"),
                       ("php", r"\."))}
_FORMAT = {"python": re.compile(r"[\"']\s*%\s*(.+)|\.format\s*\((.+)"), "go": re.compile(r"printf\s*\((.+)"),
           "java": re.compile(r"\.format(?:ted)?\s*\((.+)"), "php": re.compile(r"printf\s*\((.+)")}
# Expression that applies escaping or yields only a number/constant
HTML_SAFE = re.compile(r"(?i)\w*(escape|encode|sanitiz|purif|clean|htmlspecialchars|htmlentities|striptags|strip_tags|\besc_?)\w*\s*[(.]|"
                       r"^\s*\(?\s*(h|e|esc|Number|parseInt|parseFloat|intval|int|len|count|str\(len)\s*\(|\.(length|size|toFixed\([^)]*\))\s*$")
SAFE_CALL = re.compile(r"(?i)[\w.]*(escape|encode|sanitiz|purify|htmlspecialchars|htmlentities|strip_?tags)\w*\((?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)")
AUTO_ESCAPED = re.compile(r"\b(html|svg|safeHtml|htl)`|html/template|render_template\s*\(")


# Record read from the database: a user may have written it earlier (stored XSS)
DB_ROW = re.compile(r"(?i)fetch_?(assoc|array|object|row|all|one|many|column)?\s*\(|->fetch\w*\s*\(|\.(getString|fetchone|fetchall|findAll|findMany|"
                    r"toArray|objects\.(all|filter|get))\s*\(|\bget_results?\s*\(")
PLAIN_FIELD = re.compile(r"(?i)(\[\s*[\"']?|->|\.)(id|\w+_id|count|total|adet|sayi|puan|kredi|price|fiyat|tarih|date|created_at)[\"']?\s*\]?\s*$")


def _html_hits(nums, body, lang, level):
    """[(line, level)] ; variables written into HTML text without escaping."""
    text = "\n".join(body[n] for n in nums)
    if lang not in _INTERP and lang not in _JOIN or not HTML_TAG.search(text) or AUTO_ESCAPED.search(text):
        return []
    safe = set()
    for i, n in enumerate(nums):
        m = ASSIGN.match(body[n])
        if m and HTML_SAFE.search(m.group(2) + (body[nums[i + 1]] if i + 1 < len(nums) and m.group(2).count("(") > m.group(2).count(")") else "")):
            safe.add(m.group(1))
    stored = set()
    for _ in range(2):
        for n in nums:
            pairs = [(m.group(1), m.group(2)) for m in [ASSIGN.match(body[n]) or re.search(r"\bwhile\s*\(\s*(\$\w+)\s*=(?!=)\s*(.+)", body[n])] if m]
            for k, rx in enumerate(LOOPS):
                m = rx.search(body[n])
                if m:
                    pairs.append((m.group(1), m.group(2)) if k == 0 else (m.group(2), m.group(1)))
            for lhs, rhs in pairs:
                if (DB_ROW.search(rhs) or _uses(rhs, stored)) and not HTML_SAFE.search(rhs) and not CAST.match(rhs):
                    stored.update(set(_idents(lhs)) - {"_", "err", "ok", "error"} - safe)
    out, open_tpl = [], False
    for n in nums:
        l = body[n]
        inside = open_tpl
        if lang == "javascript" and l.count("`") % 2:
            open_tpl = not open_tpl
        if not inside and not HTML_TAG.search(l):
            continue
        exprs, l = [], SAFE_CALL.sub("0", l)
        if lang in _INTERP and (lang != "python" or re.search(r"\b[rR]?[fF][rR]?[\"']", l)) and (
                lang != "csharp" or '$"' in l or '$@"' in l) and (lang != "javascript" or inside or "`" in l):
            exprs += _INTERP[lang].findall(l)
        if lang in _JOIN:
            exprs += [a or b for a, b in _JOIN[lang].findall(l)]
        if lang in _FORMAT:
            for m in _FORMAT[lang].finditer(l):
                exprs.append(next(g for g in m.groups() if g))
        best = 0
        for e in exprs:
            if not HTML_SAFE.search(e) and not _uses(e, safe):
                if _uses(e, stored) and not PLAIN_FIELD.search(e.strip()):
                    best = max(best, 1)
                best = max(best, level(re.sub(r"\"[^\"]*\"|'[^']*'", "''", e) if lang != "php" else e))
        if best:
            out.append((n, best))
    return out


CWE_GUARD = {"CWE-611": "xxe", "CWE-1321": "proto", "CWE-78": "cmd", "CWE-502": "deser", "CWE-22": "path",
             "CWE-98": "path", "CWE-79": "xss", "CWE-918": "ssrf"}


def strip_comments(code, lang):
    """Blanks out comments but keeps the line count, so 'protection' words written in comments do not count."""
    hash_c = lang in ("python", "ruby", "shell", "php")
    slash_c = lang not in ("python", "ruby", "shell")
    out, quote, block, i = [], None, False, 0
    while i < len(code):
        ch, two = code[i], code[i:i + 2]
        if block:
            if two == "*/":
                block, i = False, i + 2
                continue
            if ch == "\n":
                out.append(ch)
        elif quote:
            out.append(ch)
            if ch == "\\" and i + 1 < len(code):
                out.append(code[i + 1])
                i += 1
            elif ch == quote or (ch == "\n" and quote != "`"):
                quote = None
        elif slash_c and two == "/*":
            block, i = True, i + 2
            continue
        elif (slash_c and two == "//") or (hash_c and ch == "#" and code[i + 1:i + 2] != "{"
                                           and (i == 0 or code[i - 1] not in "$&{")):
            while i < len(code) and code[i] != "\n":
                i += 1
            continue
        else:
            if ch in "\"'`":
                quote = ch
            out.append(ch)
        i += 1
    return "".join(out)


ASSIGN = re.compile(r"^\s*(?:(?:const|let|var|final|auto|static|mut|my)\s+)*(?:[A-Za-z_][\w<>\[\],.?*&:]*\s+[*&]*)?"
                    r"(\$?[A-Za-z_][\w$]*(?:\s*,\s*\$?\w+)*)(?:\[[^\]]*\])?\s*(?::=|\.=|\+=|=(?![=>~]))\s*(.+)$")
DESTRUCT = re.compile(r"^\s*(?:const|let|var)\s*[{\[]\s*([^}\]]+)[}\]]\s*=\s*(.+)$")
LOOPS = [re.compile(r"\bfor(?:each)?\s*\(?\s*(?:const|let|var|final)?\s*(?:[\w<>.\[\]]+\s+)?(\$?\w+(?:\s*,\s*\w+)?)\s*(?:in|of|:|:=\s*range)\s+(.+)"),
         re.compile(r"\bforeach\s*\((.+?)\s+as\s+(.+?)\)"),
         re.compile(r"^\s*(.+?)\.(?:each|map|forEach)\w*\s*(?:do\s*|\{\s*|\(\s*\(?)\|?\s*(?:function\s*\()?(\w+)")]
WITH = re.compile(r"\b(?:with|using)\s*\(?\s*(.+?)\s+as\s+(\w+)")
PARAMS = re.compile(r"\(([^()]*(?:\([^()]*\)[^()]*)*)\)")


CONST_ARGS = re.compile(r"^[^(]*\(\s*(\[?\s*(\"(\\\\.|[^\"\\\\$#{])*\"|'(\\\\.|[^'\\\\])*'|-?\d+|true|false|True|False|null|None)\s*\]?\s*,?\s*)*\)")
IMPORT = re.compile(r"^\s*(import|using|use|package)\s+[\w.*{}, \\:]+(\s+as\s+\w+)?;?\s*$|^\s*from\s+\S+\s+import\b[^;]*$|"
                    r"^\s*(const|let|var)?\s*[\w{}, :]+=\s*require\s*\(\s*['\"][\w./@:-]+['\"]\s*\)\s*[;,]?\s*$")


def constant_call(text):
    """If all arguments of the call are constants (exec.Command("ls", "-la")) there is no user data."""
    return bool(CONST_ARGS.match(text))


def _idents(text):
    return [w for w in re.findall(r"\$?[A-Za-z_]\w*", text or "")]


def _uses(text, names):
    return any(re.search(r"(?<![\w$.])" + re.escape(n) + r"(?!\w)", text) for n in names) if names else False


def _param_names(header, lang):
    m = PARAMS.search(header)
    if not m:
        return set()
    out = set()
    for p in m.group(1).split(","):
        p = p.split("=")[0].strip()
        if not p or p in ("self", "cls", "void"):
            continue
        ids = _idents(p.split(":")[0] if lang in ("python", "javascript", "rust", "ruby") else p)
        if ids:
            out.add(ids[0] if lang in ("go", "python", "javascript", "rust", "ruby") else ids[-1])
    out |= set(re.findall(r"\w+", re.sub(r"[:=][^,}]*", "", m.group(1)))) if lang == "javascript" and "{" in m.group(1) else set()
    return out - {"req", "res", "request", "response", "w", "r", "ctx", "next", "resp", "err", "context", "conn", "db"}


def _blocks(code, lang):
    """[(start_line, [lines], header)] ; functions and the code left outside them."""
    lines = code.splitlines()
    us = units.split_units(code, lang)
    if not us:
        return [(list(range(1, len(lines) + 1)), "")]
    out, covered = [], set()
    for u in us:
        nums = sorted(u["only"]) if u.get("only") else list(range(u["start"], u["end"] + 1))
        covered.update(nums)
        head = " ".join(lines[n - 1] for n in nums[:4]) if u["name"] != "<top-level>" else ""
        out.append((nums, head))
    rest = [n for n in range(1, len(lines) + 1) if n not in covered and lines[n - 1].strip()]
    if rest:
        out.append((rest, ""))
    return out


WRITES = re.compile(r"(file_put_contents|(writeFile|appendFile)(Sync)?|(os|ioutil)\.WriteFile|File\.(Write|Append)All\w*)\s*\(")


def _first_arg(call):
    """f(a, b) -> 'f(a' ; skips nested parentheses and quotes."""
    depth, quote = 0, None
    for i, ch in enumerate(call):
        if quote:
            quote = None if ch == quote and call[i - 1] != "\\" else quote
        elif ch in "\"'`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 1:
            return call[:i]
    return call


def scan(code, lang):
    """[{"line", "code", "cwes", "desc", "flow"}] ; also the set of (line, family) pairs to silence."""
    raw = code.splitlines()
    clean = strip_comments(code, lang).split("\n")
    clean += [""] * (len(raw) - len(clean))
    src = _SRC.get(lang)
    hits, seen = [], set()

    def add(n, cwes, desc, flow):
        if (n, cwes[0]) not in seen:
            seen.add((n, cwes[0]))
            hits.append({"line": n, "code": raw[n - 1].strip()[:160], "cwes": cwes, "desc": desc, "flow": flow})

    for nums, head in _blocks(code, lang):
        body = {n: clean[n - 1] for n in nums}
        text = "\n".join(body.values())
        tainted, params = set(), _param_names(strip_comments(head, lang), lang) if head else set()
        if re.search(r"@(RequestParam|PathVariable|RequestBody|QueryParam|FormParam)|\[From(Query|Body|Route)|web::(Query|Path|Json|Form)|@\w+\.(route|get|post|put|delete)\s*\(.*[<{]", head):
            tainted |= params  # the framework fills these parameters from the request

        if lang == "python" and not head and HTML_TAG.search(text):  # short functions that are not a separate unit
            for n in nums:
                if re.match(r"\s*(async\s+)?def\s", body[n]):
                    params |= _param_names(body[n], lang)
        if lang == "javascript":  # parameters of functions inside objects and of arrow (=>) functions
            for n in nums:
                if re.search(r"\bfunction\b|=>", body[n]) and HTML_TAG.search(text):
                    m = re.search(r"(?:function\s*\w*\s*|=\s*(?:async\s*)?)(\([^()]*\))|(\([^()]*\)|\b\w+)\s*=>", body[n])
                    if m:
                        g = m.group(1) or m.group(2)
                        params |= _param_names(g if g.startswith("(") else f"({g})", lang)

        def level(t):
            if (src and src.search(t)) or _ARC.search(t) or _uses(t, tainted):
                return 2
            return 1 if _uses(t, params) else 0

        for _ in range(2):  # two passes: loops and variables assigned later
            for n in nums:
                l = body[n]
                pairs = []
                m = DESTRUCT.match(l) or ASSIGN.match(l)
                if m:
                    pairs.append((m.group(1), m.group(2)))
                for k, rx in enumerate(LOOPS):
                    m = rx.search(l)
                    if m:
                        pairs.append((m.group(1), m.group(2)) if k == 0 else (m.group(2), m.group(1)))
                m = WITH.search(l)
                if m:
                    pairs.append((m.group(2), m.group(1)))
                for lhs, rhs in pairs:
                    if CAST.match(rhs):
                        continue
                    lv = level(rhs)
                    if lv:
                        names = set(_idents(lhs)) - {"_", "err", "ok", "error"}
                        (tainted if lv == 2 else params).update(names)

        guards = {}

        def guarded(fam):
            if fam not in guards:
                rx = _GUARD.get(fam)
                guards[fam] = bool((rx and rx.search(text)) or _ALLOW.search(text))
            return guards[fam]

        html = dict(_html_hits(nums, body, lang, level))
        for idx, n in enumerate(nums):
            l = body[n]
            if not l.strip():
                continue
            for ls, rx, fam, cwes, par in _SINKS:
                m = rx.search(l) if lang in ls else None
                if not m:
                    continue
                arg = l[m.start():]
                for k in nums[idx + 1:idx + 4]:  # a call that continues on the next lines
                    if arg.count("(") <= arg.count(")"):
                        break
                    arg += " " + body[k]
                if fam == "path" and WRITES.match(arg):
                    arg = _first_arg(arg)  # the second argument is the content, not the file name
                lv = level(arg)
                if lv == 2 and not guarded(fam):
                    add(n, cwes, FLOW_DESC[fam], True)
                elif lv == 1 and par and not guarded(fam):
                    add(n, cwes, FLOW_DESC[fam] + " (function parameter)", False)
            if n in html:
                add(n, ["CWE-79"], "variable inserted into HTML text without escaping", html[n] == 2)
            for ls, rx, near, absent, cwes, desc in _CONTEXT:
                if lang not in ls or not rx.search(l):
                    continue
                if near and not near.search("\n".join(clean[max(0, n - 7):n + 6]) + "\n" + head):
                    continue
                if absent and absent.search("\n".join(clean) if "crypto/rand" in absent.pattern else text):
                    continue
                add(n, cwes, desc, False)
    return hits


# ---------------------------------------------------------------- Definite protections
# Drops the model's claim if the protection in the code is indisputable. Only protections with a known
# form that cover all dangerous calls count; in doubt it returns None and the model decides.
_EXIT = re.compile(r"\b(throw|return|raise|abort|exit|die|panic|continue|reject|next)\b")
_CONTAIN = re.compile(
    r"!\s*(\w+)(?:\.getCanonicalPath\(\)|\.toString\(\))?\.(?:startsWith|StartsWith)\s*\([^)]*(?:\bsep\b|separator\w*|SeparatorChar|['\"][/\\\\]+['\"])"
    r"|\bnot\s+(\w+)\.(?:startswith\s*\([^)]*(?:\bsep\b|['\"]/['\"])|is_relative_to\s*\()"
    r"|commonpath\s*\(\s*[\[(][^\])]*\b(\w+)\s*[\])]\s*\)\s*!=")
_FILE_USE = re.compile(r"(?<![\w.])open\s*\(|\b(?:fs|File|Files|os|io|shutil)\.(?!path\b|sep\b|separator)\w+\s*\(|\b(?:readFile|writeFile|createReadStream|"
                       r"createWriteStream|sendFile|send_file|download|unlink)\w*\s*\(|new\s+File(?:Input|Output)Stream\s*\(|\.extract\w*\s*\(")
_RESOLVED = r"resolve\s*\(|normalize\s*\(|realpath|abspath|getCanonical|toRealPath|GetFullPath|path\.join\s*\("
_SHELLS = r"(?:/bin/|/usr/bin/)?(?:sh|bash|zsh|ksh|cmd|cmd\.exe|powershell|pwsh|env|python\d?|perl|ruby|node|php|xargs|find|ssh|eval|awk|sed|tar|git|wget|curl|rsync|zip)"
_LIST_CMD = re.compile(r"[\[(]\s*['\"](?!" + _SHELLS + r"['\"])[\w./-]+['\"]\s*[,\]]")
_UNSAFE_DESER = re.compile(r"(?i)pickle|marshal|yaml|unserialize|ObjectInputStream|Deserializ|\beval\b|shelve|dill|joblib|torch|readObject|"
                           r"XMLDecoder|fromXML|XStream|\bnew\s+Function|TypeNameHandling|DefaultTyping|\bOj\b|create_additions|object_hook|->\w*decode\s*\(")


def proven_safe(cwe, code_lines, lang):
    """code_lines: [(line, text)] ; a short description if the protection is certain, otherwise None."""
    body = strip_comments("\n".join(l for _, l in code_lines), lang).split("\n")
    text = "\n".join(body)
    if cwe in ("CWE-22", "CWE-23", "CWE-36", "CWE-73"):
        for i, l in enumerate(body):
            m = _CONTAIN.search(l)
            if not m or not re.search(r"\bif\b", l) or "||" in l or not _EXIT.search(" ".join(body[i:i + 3])):
                continue
            var = next(g for g in m.groups() if g)
            made = [x for x in body[:i] if re.search(r"(?<![\w$.])" + var + r"\b[^=]*=(?!=)", x)]
            uses = [(k, x) for k, x in enumerate(body) if _FILE_USE.search(x)]
            if made and re.search(_RESOLVED, made[-1]) and uses and all(k > i and _uses(x, {var}) for k, x in uses):
                return f"path is checked to stay inside the base directory: {l.strip()}"
    elif cwe in ("CWE-78", "CWE-77"):
        if lang == "python" and not re.search(r"shell\s*=\s*(?!False)|\bos\.(system|popen|exec|spawn)|getoutput|pty\.|\beval\b|\bexec\b|create_subprocess_shell", text):
            calls = re.findall(r"subprocess\.(?:run|Popen|call|check_\w+)\s*\(\s*([\[\w][^\n]*)", text)
            ok = [_LIST_CMD.match(c) or (re.match(r"\w+\s*[,)]", c) and re.search(
                r"(?m)^\s*" + re.match(r"\w+", c).group(0) + r"\s*(?::[^=\n]+)?=\s*" + _LIST_CMD.pattern, text) and len(re.findall(
                    r"(?m)^\s*" + re.match(r"\w+", c).group(0) + r"\s*(?::[^=\n]+)?\+?=(?!=)", text)) == 1) for c in calls]
            if calls and all(ok):
                return "fixed program with an argument list, no shell is involved"
        if lang == "javascript" and not re.search(r"\bexec(Sync)?\s*\(|shell\s*:|\beval\b", text):
            calls = re.findall(r"\b(?:execFile|spawn)(?:Sync)?\s*(\([^\n]*)", text)
            if calls and all(re.match(_LIST_CMD.pattern + r"\s*\[", c) for c in calls):
                return "fixed program with an argument list, no shell is involved"
    elif cwe == "CWE-502":
        if re.search(r"\bjson\.loads?\s*\(|JSON\.parse\s*\(|json_decode\s*\(", text) and not _UNSAFE_DESER.search(text):
            return "only JSON is parsed; JSON cannot create arbitrary objects"
    elif cwe == "CWE-434":
        # Only code that serves files (download): no writing, uploading or extension handling
        if re.search(r"\b(readfile|fpassthru|send_file|sendFile|ServeFile|TransmitFile|PhysicalFile|FileInputStream)\s*\(", text) and not re.search(
                r"(?i)upload|multipart|_FILES|\bfiles?\b\s*(\[|\.save|\.mv)|transferTo|IFormFile|HttpPostedFile|formidable|multer|getPart|"
                r"write|\bput\w*\s*\(|save|copy|move|rename|OutputStream|\bext\w*|mime|allowed", text):
            return "this code only sends an existing file, it does not store an uploaded one"
    elif cwe == "CWE-89" and lang == "php" and _constant_php_sql(body):
        return "every SQL text is a constant string; values are bound separately"
    elif cwe == "CWE-89" and lang == "python":
        marks = set(re.findall(r"(?m)^\s*(\w+)\s*=\s*['\"]\s*,\s*['\"]\.join\s*\(.*['\"](?:\?|%s)['\"].*\)\s*$", text))
        sql = [l for l in body if re.search(r"(?i)\b(select|insert|update|delete)\b.*\b(from|into|set|where)\b", l)]
        holes = [h.strip() for l in sql for h in re.findall(r"\{([^{}]*)\}", l)]
        if marks and holes and set(holes) <= marks and not any(re.search(r"['\"]\s*[+%]|[+]\s*['\"]|\.format\s*\(", l) for l in sql):
            return "only generated ? placeholders are inserted into the query; values are bound separately"
    elif cwe in ("CWE-190", "CWE-680") and lang in ("c", "cpp"):
        g = re.search(r"(?:\w*MAX\w*|\(\s*size_t\s*\)\s*\(?\s*-\s*1\s*\)?)\s*/\s*(\w+)|__builtin_\w*mul_overflow\s*\(\s*(\w+)", text)
        if g:
            v = g.group(1) or g.group(2)
            line = next(l for l in body if g.group(0).split("\n")[0] in l)
            pairs = {tuple(sorted(p)) for l in body for p in re.findall(r"\b([a-z_]\w*)\s*\*\s*([a-z_]\w*)\b(?!\s*[,)]?\s*\{)", l)
                     if p[0] not in ("char", "int", "void", "short", "long", "unsigned", "float", "double", "size_t", "const", "struct")}
            k = body.index(line)
            if (re.search(r"\bif\b", line) and _EXIT.search(" ".join(body[k:k + 3])) and pairs
                    and all(v in p and _uses(line, set(p) - {v}) for p in pairs)
                    and not re.search(r"alloc\s*\([^;]*\+|\w\s*\*\s*\w+\s*\*\s*\w", text)):
                return f"multiplication is checked before use: {line.strip()}"
    elif cwe in ("CWE-787", "CWE-125", "CWE-129", "CWE-193", "CWE-120", "CWE-119", "CWE-122", "CWE-121", "CWE-788") and lang in ("c", "cpp"):
        return _bounded_memory(body, text)
    return None


def _constant_php_sql(body):
    """Are all queries prepared directly from constant text? False on any uncertainty."""
    text = "\n".join(body)
    calls = re.findall(r"(?:mysqli_(?:query|prepare|multi_query|real_query|execute_query)\s*\(\s*\$[\w>-]+\s*,|"
                       r"->\s*(?:query|prepare|exec|multi_query|raw|select|whereRaw)\s*\()\s*([^\n]*)", text)
    n_calls = len(re.findall(r"(?i)\b(mysqli?_\w*query|pg_query\w*|mysqli_prepare|sqlsrv_query|sqlite_query|DB::\w+)\s*\(|->\s*(query|prepare|exec|multi_query|raw|select|whereRaw)\s*\(", text))
    if not calls or n_calls != len(calls):
        return False
    return all(re.match(r"('[^'\n]*'|\"[^\"$\n]*\")\s*\)", c) for c in calls)


def _bounded_memory(body, text):
    if re.search(r"\b(mem(cpy|move)|str\w*cpy|str\w*cat|gets|\w*scanf|v?sprintf|read|recv|fread|alloca)\s*\(", text):
        return None
    index = re.findall(r"\b\w+\s*\[\s*([^\]]+?)\s*\]", text)
    # a) One loop, two upper bounds: both the destination capacity and the source length
    loops = re.findall(r"\bfor\s*\(([^;]*);([^;]*);", text)
    if len(loops) == 1 and index and not re.search(r"\bwhile\b|\*\s*\(|\+\+\s*\)?\s*=|\*\w+\+\+", text):
        m = re.fullmatch(r"\s*(\w+)\s*<\s*(\w+)\s*&&\s*(\w+)\s*<\s*(\w+)\s*", loops[0][1])
        if m and m.group(1) == m.group(3) and m.group(2) != m.group(4) and set(index) == {m.group(1)} \
                and re.search(r"(?i)cap|size|max|len|limit", m.group(2) + m.group(4)) and re.search(r"=\s*0", loops[0][0]):
            head = next(i for i, l in enumerate(body) if re.search(r"\bfor\s*\(", l))
            depth, end = 0, len(body)
            for i in range(head, len(body)):
                depth += body[i].count("{") - body[i].count("}")
                if i > head and depth <= 0:
                    end = i
                    break
            if "{" in body[head] and not any("[" in l for l in body[end:]):
                return f"every index is bounded by both limits: {body[head].strip()}"
    # b) memset with the same size as the allocated block
    sets = re.findall(r"\bmemset\s*\(\s*(\w+)\s*,[^,]+,\s*([^;]+)\)\s*;", text)
    if sets and not index and not re.search(r"\*\s*\(\s*\w+\s*\+", text) and all(
            re.search(r"\b" + p + r"\s*=\s*(?:\([^)]*\)\s*)?malloc\s*\(\s*" + re.escape(sz.strip()) + r"\s*\)\s*;", text) for p, sz in sets):
        return "memset length equals the allocated size"
    return None


def silenced(code, lang):
    """Hits from the line rules of sinks.py whose function has a clear protection: {(line, CWE)}."""
    clean = strip_comments(code, lang).split("\n")
    out = set()
    for nums, _ in _blocks(code, lang):
        text = "\n".join(clean[n - 1] for n in nums if n <= len(clean))
        for c, fam in CWE_GUARD.items():
            if _GUARD[fam].search(text):
                out.update((n, c) for n in nums)
    return out
