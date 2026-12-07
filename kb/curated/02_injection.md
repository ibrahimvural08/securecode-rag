# Injection Patterns (all languages)

## SQL injection (CWE-89)
What to look for: SQL text built with string concatenation, f-strings, format(), template literals or sprintf that includes any value derived from a request, file, CLI argument or a function parameter. Second-order variants: a value stored earlier (username, profile field) later concatenated into SQL. ORDER BY / table / column names inserted from input cannot be parameterized and need allow-listing.
Vulnerable:
cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
$q = "SELECT * FROM items WHERE id=" . $_GET['id'];
stmt.executeQuery("SELECT * FROM t WHERE u='" + user + "'");
Fix: parameterized queries / prepared statements (?, :name, $1), ORM binding, strict allow-list for identifiers, least-privilege DB account.

## OS command injection (CWE-78, CWE-77)
What to look for: system(), popen(), exec*, os.system, subprocess with shell=True, Runtime.exec with a single string, child_process.exec, PHP backticks/shell_exec, Process.Start with cmd.exe /c, where any part of the command line comes from input (file names, hosts, IP addresses in "ping" utilities are classic). Also argument injection (CWE-88): input starting with "-" passed as an argument to tar, git, curl, find.
Fix: avoid the shell; call the program with an argument array (subprocess.run([...]), execve), validate against a strict allow-list, use "--" before user arguments.

## Code injection / eval (CWE-94, CWE-95)
What to look for: eval, exec, Function(), setTimeout(string), PHP eval/assert/create_function, preg_replace /e, template engines rendering user-provided templates (server-side template injection, CWE-1336), dynamic import/require of user paths.
Fix: never evaluate input; use data formats (JSON) and explicit dispatch tables.

## Path traversal and file inclusion (CWE-22, CWE-23, CWE-98)
What to look for: open/readFile/include/send_file with a path built from input ("uploads/" + filename). Checks like startswith("/safe") on the unnormalized string, removing "../" once (bypass with "....//"), URL-decoded twice, or absolute paths ignoring the base when joined (os.path.join(base, "/etc/passwd") returns "/etc/passwd"). Archive extraction writing entries with "../" names (zip slip).
Fix: canonicalize (realpath / Path.resolve / getCanonicalPath) then verify the result is inside the base directory; use generated file names; allow-list.

## Unsafe deserialization (CWE-502)
What to look for: pickle.loads, yaml.load without SafeLoader, PHP unserialize, Java ObjectInputStream.readObject, XMLDecoder, .NET BinaryFormatter, Json.NET TypeNameHandling.All, node-serialize, on data from cookies, requests, files or sockets. Magic methods (__wakeup, __destruct, readObject, __reduce__) turn it into code execution.
Fix: use data-only formats (JSON) with schema validation, signed/encrypted tokens, type allow-lists.

## XML external entities (CWE-611) and XML/XPath injection (CWE-643)
What to look for: XML parsers created with defaults that resolve DTDs/external entities (Java DocumentBuilderFactory, SAXParser, PHP libxml with LIBXML_NOENT, lxml with resolve_entities). XPath expressions built by string concatenation.
Fix: disable DTDs and external entities (disallow-doctype-decl), defusedxml in Python, parameterized XPath.

## LDAP, NoSQL, header and log injection (CWE-90, CWE-943, CWE-113, CWE-117)
What to look for: LDAP filters built with input "(uid=" + user + ")"; MongoDB queries that accept objects from JSON body ({"$ne": null} bypasses login); user data written into HTTP headers (CRLF) or log lines (forged log entries).
Fix: escape for the target syntax, cast input to expected primitive types, strip CR/LF.
