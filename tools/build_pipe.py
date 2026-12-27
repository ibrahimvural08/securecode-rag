"""securecode/ modüllerini tek dosyalık Open WebUI Function'ına (openwebui_pipe.py) gömer.

Kullanım:  python tools/build_pipe.py
securecode/ altında bir değişiklik yaptıysan bunu tekrar çalıştır.
"""
import os
import pprint
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AUTHORS = os.getenv("PIPE_AUTHORS", "Takım 20 - Furkan Arık, İbrahim Vural, Mustafa Karçak")


def main():
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    srcs = {}
    for name in ("config", "clients", "units", "taint", "sinks", "fixes", "logic", "analyzer"):
        with open(os.path.join(ROOT, "securecode", f"{name}.py"), encoding="utf-8") as f:
            srcs[name] = f.read()
    with open(os.path.join(ROOT, "tools", "pipe_template.py"), encoding="utf-8") as f:
        tpl = f.read()
    out = (tpl.replace("__SOURCES__", pprint.pformat(srcs, width=100))
              .replace("__AUTHORS__", AUTHORS))
    dst = os.path.join(ROOT, "openwebui_pipe.py")
    with open(dst, "w", encoding="utf-8") as f:
        f.write(out)
    print(f"[✓] {dst} oluşturuldu ({len(out) / 1024:.0f} KB)")


if __name__ == "__main__":
    main()
