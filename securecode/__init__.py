import sys

# Windows konsolunda (cp1254/cp1252) ✓, emoji gibi karakterler hata vermesin
for _s in (sys.stdout, sys.stderr):
    if hasattr(_s, "reconfigure"):
        try:
            _s.reconfigure(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            pass
