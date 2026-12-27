"""
title: SecureCode-RAG
author: __AUTHORS__
version: 1.0
license: MIT
description: Ollama + Qdrant RAG ile kaynak kodda (sıfır-gün dahil) güvenlik açığı tespiti. Offline/CPU.
requirements: requests
"""
# BU DOSYA tools/build_pipe.py TARAFINDAN ÜRETİLİR. Elle düzenleme; securecode/ altını düzenle.
import asyncio
import re
import sys
import types

from pydantic import BaseModel, Field

_SOURCES = __SOURCES__


def _load_package():
    if "securecode.analyzer" in sys.modules and getattr(sys.modules["securecode"], "_owui", False):
        return sys.modules["securecode"]
    pkg = types.ModuleType("securecode")
    pkg.__path__ = []
    pkg._owui = True
    sys.modules["securecode"] = pkg
    for name in ("config", "clients", "units", "taint", "sinks", "fixes", "logic", "analyzer"):
        mod = types.ModuleType(f"securecode.{name}")
        mod.__package__ = "securecode"
        mod.__file__ = f"<securecode/{name}.py>"
        sys.modules[f"securecode.{name}"] = mod
        exec(compile(_SOURCES[name], mod.__file__, "exec"), mod.__dict__)
        setattr(pkg, name, mod)
    return pkg


LANG_EXT = {"c": ".c", "cpp": ".cpp", "c++": ".cpp", "python": ".py", "py": ".py",
            "php": ".php", "java": ".java", "javascript": ".js", "js": ".js",
            "typescript": ".ts", "ts": ".ts", "csharp": ".cs", "cs": ".cs", "go": ".go",
            "ruby": ".rb", "sh": ".sh", "bash": ".sh", "kotlin": ".kt", "rust": ".rs"}

QA_SYSTEM = ("You are a secure coding assistant. Answer the question using the REFERENCE "
             "KNOWLEDGE (CWE / OWASP excerpts). Cite CWE ids. Be concise and practical. "
             "Answer in the same language as the question.")


def _extract_code(text):
    """Mesajdaki ``` bloklarını ya da düz kodu ayıklar -> (kod, dosya_adı)."""
    blocks = re.findall(r"```([\w+#-]*)[^\n]*\n(.*?)```", text, re.S)
    if blocks:
        lang = blocks[0][0].lower()
        code = "\n\n".join(b[1] for b in blocks)
        return code, "input" + LANG_EXT.get(lang, "")
    looks_like_code = (text.count("\n") >= 4 and
                       re.search(r"[;{}()]|^\s*(def|class|import|#include|<\?php)", text, re.M))
    return (text, "input") if looks_like_code else (None, None)


class Pipe:
    class Valves(BaseModel):
        OLLAMA_URL: str = Field(default="http://host.docker.internal:11434",
                                description="Open WebUI Docker içindeyse host.docker.internal")
        QDRANT_URL: str = Field(default="http://host.docker.internal:6333")
        CHAT_MODEL: str = Field(default="llama3.1:8b")
        EMBED_MODEL: str = Field(default="nomic-embed-text")
        COLLECTION: str = Field(default="security_kb")
        NUM_CTX: int = Field(default=8192)
        TOP_K: int = Field(default=6)

    def __init__(self):
        self.valves = self.Valves()

    def pipes(self):
        return [{"id": "securecode-rag", "name": "SecureCode-RAG"}]

    def _configure(self):
        pkg = _load_package()
        c = pkg.config
        v = self.valves
        c.OLLAMA_URL, c.QDRANT_URL = v.OLLAMA_URL.rstrip("/"), v.QDRANT_URL.rstrip("/")
        c.CHAT_MODEL, c.EMBED_MODEL, c.COLLECTION = v.CHAT_MODEL, v.EMBED_MODEL, v.COLLECTION
        c.NUM_CTX, c.TOP_K = v.NUM_CTX, v.TOP_K
        return pkg

    async def pipe(self, body: dict, __event_emitter__=None):
        pkg = self._configure()
        loop = asyncio.get_running_loop()

        async def status(msg, done=False):
            if __event_emitter__:
                await __event_emitter__({"type": "status",
                                         "data": {"description": msg, "done": done}})

        def progress(msg):
            if __event_emitter__:
                asyncio.run_coroutine_threadsafe(status(msg.strip("[*] ")), loop)

        messages = body.get("messages", [])
        user_msg = next((m.get("content", "") for m in reversed(messages)
                         if m.get("role") == "user"), "")
        if isinstance(user_msg, list):  # çok parçalı içerik
            user_msg = "\n".join(p.get("text", "") for p in user_msg if isinstance(p, dict))

        code, fname = _extract_code(user_msg)
        try:
            if code:
                rep = await asyncio.to_thread(pkg.analyzer.analyze, code, fname, None, progress)
                await status("Analiz tamamlandı", done=True)
                return pkg.analyzer.to_markdown(rep)

            # Kod yoksa: bilgi tabanına dayalı güvenlik soru-cevap
            await status("Bilgi tabanı aranıyor...")

            def qa():
                vec = pkg.clients.embed([user_msg], is_query=True)[0]
                docs = [p["payload"] for p in pkg.clients.search(vec, limit=pkg.config.TOP_K)]
                ref = "\n\n".join(f"[{i + 1}] {d.get('title', '')}\n{d.get('text', '')[:1200]}"
                                  for i, d in enumerate(docs))
                ans = pkg.clients.chat([{"role": "system", "content": QA_SYSTEM},
                                        {"role": "user",
                                         "content": f"REFERENCE KNOWLEDGE:\n{ref}\n\nQUESTION: {user_msg}"}],
                                       temperature=0.2)
                srcs = "\n".join(f"- {d.get('title', '')}" for d in docs)
                return f"{ans}\n\n**Kaynaklar:**\n{srcs}"

            out = await asyncio.to_thread(qa)
            await status("Tamamlandı", done=True)
            return out
        except pkg.clients.ServiceError as e:
            await status("Hata", done=True)
            return f"⚠️ {e}"
