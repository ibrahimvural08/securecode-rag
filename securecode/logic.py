"""Triggers and single-topic questions for logic flaws.

These vulnerabilities have no dangerous function; the problem is a missing check. A small model
skips them when it reviews all the code at once. Here a rule first finds where a check seems to be
missing, then the model is asked only about that. The model decides: a trigger alone is not a finding.
"""
import re

from . import taint

OWNER = r"(?i)(user_?id|owner|current_?user|req\.user|created_?by|account_?id|tenant|customer_?id|member_?id|\buid\b|author|ogrenci_?id|kullanici_?id|musteri_?id|uye_?id|sahip)"
OWNER_CHECK = re.compile(OWNER + r"[\w.()\]\[\"']*\s*(!==?|===?|\.equals|<>)|(!==?|===?)\s*[\w.$\[\"'>-]*" + OWNER[4:]
                         + r"|(?i:authorize|has_?perm|can_?access|is_?owner|check_?access|policy|belongs_?to)")
# Identity of the user in the session
SESSION_ID = re.compile(r"(?i)\$_SESSION\s*\[|\bsession(\[|\.get|\.\w*id)|current_?user|req\.user|request\.user|Auth::(id|user)|auth\(\)->|principal|\bg\.user|"
                        r"getUserPrincipal|User\.Identity|\bclaims\b")
FETCH = re.compile(r"(?i)\b(select\b.+\bfrom|update\b.+\bset|delete\s+from)\b.+\bwhere\b.*\b(\w+_)?(id|no)\b\s*=|"
                   r"\b(findById|find_by_id|findByPk|findOne|findUnique|get_object_or_404|findOrFail|FindAsync|getOne|"
                   r"getReferenceById|deleteById|destroy|find_by)\b\s*\(?|\.objects\.(get|filter)\s*\(|\bfind\s*\(?\s*params|"
                   r"\.query\.get\s*\(|\.(First|Find)\s*\(\s*&")
ID_NAME = re.compile(r"(?i)\b\$?\w*(id|uuid|number|no|key|slug)\b")

AMOUNT = r"\$?\b\w*(?:amount|qty|quantity|price|total|points|credits?|units|deposit|withdraw\w*|tutar|miktar|adet)\w*\b"
AMOUNT_RX = re.compile("(?i)" + AMOUNT)
ARITH = re.compile(r"(?i)[-+*]=|(?<![-\w])[\w.$\]\)>]+\s*[-+*]\s*[\w.$(?:@]+|\b(add|subtract|multiply|decrement|increment|transfer|charge|refund)\w*\s*\(")
POSITIVE = re.compile(r"(?i)(" + AMOUNT + r"[\w.()\]\"']*\s*(<=?|>=?)\s*-?[01]\b|[01]\s*(<=?|>=?)\s*" + AMOUNT
                      + r"|\babs\s*\(|positive|\bmin(imum)?\s*[:=(]\s*[01]\b|gt\s*=\s*0|ge\s*=\s*[01]|@Min|unsigned|\buint)")

STATE = r"(?:balance|stock|inventory|seats?|quota|remaining|available|coupon|voucher|kontenjan|kupon|redeemed|used|credits?|limit|votes?|bakiye|stok)"
CHECK = re.compile(r"(?i)\b(if|unless|while)\b.*\b\w*" + STATE + r"\w*\b")
ACT = re.compile(r"(?i)\bupdate\b.+\bset\b.*" + STATE + r"|\b\w*" + STATE + r"\w*(\[[^\]]*\]|\.\w+)*\s*([-+]=|=(?!=))|\.save\s*\(|"
                 r"\b(decrement|increment|redeem|withdraw|setBalance|setStock)\w*\s*\(")
ATOMIC = re.compile(r"(?i)for\s+update|transaction|atomic|\block\w*\b|synchronized|mutex|semaphore|select_for_update|compareAndSet|"
                    r"with_lock|\bBEGIN\b|serializable|where\b.*" + STATE + r"\w*\s*>=?|setnx")

ROUTE = re.compile(r"(?i)@\w+\.(route|get|post|put|patch|delete)\s*\(|@(Get|Post|Put|Delete|Request)Mapping|"
                   r"\b(app|router)\.(get|post|put|patch|delete)\s*\(|\[Http(Get|Post|Put|Delete)|HandleFunc\s*\(")
PRIVILEGED = re.compile(r"(?i)admin|yonetici|/users?/.*(delete|role)|delete_?user|set_?role|grant|promote|impersonate|/config|/settings|shutdown|backup|export")
AUTH = re.compile(r"(?i)login_required|auth|session|current_?user|jwt|token|permission|\brole\b.*(==|!=)|passport|principal|before_request|"
                  r"middleware|\[Authorize|@Secured|api_?key")

QUESTIONS = {
    "ownership": ("CWE-639", "Missing ownership check (IDOR)",
                  "A record is loaded or changed using an id that the caller supplies. Answer true if the record looks private to one "
                  "user or tenant (invoice, order, message, account, document, profile...) AND nothing verifies that it belongs to the "
                  "logged-in user. Being logged in is NOT an ownership check. Answer false for public data (products, articles) or if "
                  "the query or a later check ties the record to the current user."),
    "amount": ("CWE-1284", "Negative or zero amount accepted",
               "An amount/quantity supplied by the caller is used in arithmetic or stored. Try the value -100: would the code accept it and "
               "change a balance, price or stock in the attacker's favour? Answer true if no line rejects negative values before use. "
               "A check like 'balance < amount' does NOT reject negative amounts."),
    "race": ("CWE-362", "Race condition: check and update are not atomic",
             "The code first checks shared state and then changes it in a separate step. Imagine two identical requests at the same "
             "moment: can both pass the check before either one writes? Answer true if there is no lock, transaction with row locking, "
             "or single conditional UPDATE. Answer false if the state is local to one request."),
    "auth": ("CWE-306", "Missing authentication for a privileged function",
             "This handler performs a privileged action. Answer true if any anonymous visitor can call it, i.e. there is no login, role "
             "or token check in the function, its decorators/annotations or visible middleware."),
}


def triggers(pairs, lang, file_code, head=""):
    """[{"kind", "lines", "cwe", "title", "question"}] ; pairs = [(line_no, text)]."""
    clean = taint.strip_comments("\n".join(l for _, l in pairs), lang).split("\n")
    rows = [(n, clean[i] if i < len(clean) else "") for i, (n, _) in enumerate(pairs)]
    text = "\n".join(l for _, l in rows)
    src = taint._SRC.get(lang)
    header = " ".join(l for _, l in rows[:3])
    params = taint._param_names(header, lang)
    external = bool(src and src.search(text)) or bool(ROUTE.search(text)) or bool(params)
    out = []

    def add(kind, lines):
        cwe, title, q = QUESTIONS[kind]
        out.append({"kind": kind, "lines": sorted(set(lines)), "cwe": cwe, "title": title, "question": q})

    if not external:
        return out
    # Authorization: only queries that use an id taken from the request (not helper functions)
    if (src and src.search(text)) or ROUTE.search(text):
        mine, asked = set(), set()
        for _, l in rows:
            m = taint.ASSIGN.match(l)
            if m and SESSION_ID.search(m.group(2)):
                mine.add(m.group(1))
            elif m and src and src.search(m.group(2)) and re.search(r"(?i)id|no\b|uuid", l):
                asked.add(m.group(1))
        for i, (n, l) in enumerate(rows):
            stmt = " ".join(x for _, x in rows[i:i + 3])
            window = " ".join(x for _, x in rows[max(0, i - 1):i + 5])
            tied = SESSION_ID.search(window) or taint._uses(window, mine)
            owner_col = re.search(OWNER, stmt.replace("WHERE id", ""))
            # If the owner column is compared with a value taken from the request, that is not a check
            if re.search(r"(?i)passw|sifre|parola|\bpwd\b", stmt):  # login query, not record access
                continue
            if FETCH.search(l) and ID_NAME.search(stmt) and not tied and not OWNER_CHECK.search(text) \
                    and (not owner_col or taint._uses(window, asked)):
                add("ownership", [n])
                break
    amounts = [(n, l) for n, l in rows if AMOUNT_RX.search(l)]
    if amounts and not POSITIVE.search(text):
        use = [n for n, l in amounts if ARITH.search(l) or re.search(r"(?i)\bupdate\b|\binsert\b|execute|bind\w*\s*\(|setParameter|set(Int|Double|BigDecimal|Long)\s*\(", l)]
        first = [n for n, l in amounts if (src and src.search(l)) or AMOUNT_RX.search(header)]
        if use and first:
            add("amount", [use[0]])
    if not ATOMIC.search(text):
        chk = next((n for n, l in rows if CHECK.search(l)), None)
        act = next((n for n, l in rows if chk and n > chk and ACT.search(l)), None)
        shared = re.search(r"(?i)\b(select|update|query|execute|save|find|redis|cache|global|static|self\.|this\.|session)", text)
        if chk and act and shared:
            add("race", [chk, act])
    if ROUTE.search(text) and PRIVILEGED.search(header) and not AUTH.search(text) and not AUTH.search(
            taint.strip_comments(file_code, lang).split(rows[0][1] or "\0")[0]):
        add("auth", [rows[0][0]])
    return out
