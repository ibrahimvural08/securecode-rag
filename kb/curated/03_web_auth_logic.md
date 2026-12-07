# Web, Authentication and Logic Flaw Patterns

## Cross-site scripting (CWE-79)
What to look for: request data, database values or file content written to HTML without context-aware encoding: echo $_GET, innerHTML = location.hash, document.write, res.send("<p>" + q), |safe, Html.Raw, dangerouslySetInnerHTML, building JavaScript or attributes with user values. Stored XSS: user-submitted content saved then rendered to other users.
Fix: output encoding for the right context (HTML body, attribute, JS, URL), templating engines with auto-escape, textContent instead of innerHTML, Content-Security-Policy.

## Missing authorization / IDOR (CWE-862, CWE-639, CWE-285)
What to look for: handlers that load an object by an id from the request (/invoice?id=42, /api/users/{id}) without checking that the current user owns it or has the role; admin functions reachable without a role check; authorization decided by a client-controlled value (cookie role=admin, hidden form field, isAdmin in JSON body, JWT claims accepted without verifying the signature).
Fix: enforce authorization on the server for every request, derive identity from the verified session, check ownership in the query (WHERE id=? AND owner_id=?).

## Broken authentication (CWE-287, CWE-306, CWE-307, CWE-521)
What to look for: sensitive endpoints without authentication; login logic that returns early or uses == on hashes; comparisons that short-circuit (strcmp result misused, PHP loose == with "0e..." hashes, type juggling); no rate limiting; password reset tokens that are predictable or not expired; JWT "alg: none" accepted or verification skipped (CWE-347).
Fix: centralized auth middleware, constant-time comparison, strong hashing, lockout/rate limit, verify JWT signature with a fixed algorithm.

## Insecure password and secret storage (CWE-798, CWE-256, CWE-916, CWE-327)
What to look for: hard-coded passwords, API keys or private keys in source; passwords stored in plaintext, base64, MD5 or SHA-1 (even salted); encryption with DES, RC4, AES-ECB, static IV, or a key derived from a constant.
Fix: bcrypt/scrypt/Argon2 for passwords, secrets from environment/vault, AES-GCM with random nonces.

## Insecure randomness (CWE-330, CWE-338)
What to look for: rand(), random.random, Math.random, java.util.Random, time-based seeds used for session IDs, tokens, password reset codes, OTPs, nonces.
Fix: secrets module, /dev/urandom, SecureRandom, crypto.randomBytes.

## Server-side request forgery (CWE-918) and open redirect (CWE-601)
What to look for: server fetches a URL supplied by the user (image import, webhook, PDF render) allowing http://127.0.0.1, cloud metadata 169.254.169.254, file://, gopher://; redirect(request.args["next"]) to arbitrary domains.
Fix: allow-list hosts and schemes, resolve and block private address ranges after DNS resolution, relative-only redirects.

## Unrestricted file upload (CWE-434)
What to look for: uploads saved under the web root with the user-supplied file name/extension; validation by Content-Type header or by checking only that the name contains ".jpg"; no size limit.
Fix: generate names, allow-list extensions and verify content, store outside web root, disable execution in upload directory.

## CSRF and session issues (CWE-352, CWE-384, CWE-614)
What to look for: state-changing GET requests or POST handlers without CSRF tokens; session id not regenerated after login (fixation); cookies without Secure/HttpOnly/SameSite.
Fix: CSRF tokens or SameSite cookies, regenerate session on privilege change, secure cookie flags.

## Business logic and validation errors (CWE-840, CWE-20, CWE-1284)
What to look for: negative quantities or amounts accepted (refund by buying -5 items), prices or totals taken from the client, steps of a workflow that can be skipped, missing checks on numeric ranges, trusting length fields, race conditions on balance updates (check balance then withdraw without a transaction/lock).
Fix: validate every input on the server (type, range, length), recompute totals server-side, use atomic transactions.

## Information exposure (CWE-200, CWE-209, CWE-532, CWE-489)
What to look for: stack traces or SQL errors returned to users, debug mode enabled in production, secrets or passwords written to logs, verbose error messages revealing whether a user exists.
Fix: generic error messages, disable debug, redact logs.

## Resource exhaustion and ReDoS (CWE-400, CWE-770, CWE-1333)
What to look for: unbounded loops or allocations driven by input sizes, recursion on attacker-controlled depth (XML/JSON nesting), regex with nested quantifiers like (a+)+ applied to user input, new RegExp(userInput), missing timeouts.
Fix: limits on size/depth/time, safe regex, pagination.

## Prototype pollution (CWE-1321)
What to look for: JavaScript deep merge/clone/set-by-path functions that copy keys from JSON input without blocking "__proto__", "constructor", "prototype".
Fix: block these keys, use Object.create(null) or Map, schema validation.
