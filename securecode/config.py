"""Shared settings. All of them can be changed with environment variables."""
import os

OLLAMA_URL = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")
QDRANT_URL = os.getenv("QDRANT_URL", "http://127.0.0.1:6333").rstrip("/")

CHAT_MODEL = os.getenv("CHAT_MODEL", "llama3.1:8b")
EMBED_MODEL = os.getenv("EMBED_MODEL", "nomic-embed-text")
COLLECTION = os.getenv("COLLECTION", "security_kb")

# Ollama opens models with a 2048-token context by default; that is not enough for RAG.
NUM_CTX = int(os.getenv("NUM_CTX", "8192"))
TOP_K = int(os.getenv("TOP_K", "6"))
# function: each function is reviewed separately with a checklist; file: whole file at once (old method)
ANALYSIS_MODE = os.getenv("ANALYSIS_MODE", "function")
# Each improvement can be switched off on its own (0), so a worse result is easy to trace
FLOW_SCAN = os.getenv("FLOW_SCAN", "1") != "0"            # data-flow scan + protection recognition
EXAMPLE_VERIFY = os.getenv("EXAMPLE_VERIFY", "1") != "0"  # similar example + evidence of protection during verification
MAX_UNITS = int(os.getenv("MAX_UNITS", "60"))             # maximum units per file; the report says so when it is exceeded
SAFE_PROOF = os.getenv("SAFE_PROOF", "1") != "0"          # drop the model's claim when the protection is indisputable
LOGIC_CHECKS = os.getenv("LOGIC_CHECKS", "1") != "0"      # single-topic questions for logic flaws
REQUEST_TIMEOUT = int(os.getenv("REQUEST_TIMEOUT", "600"))  # a CPU can be slow

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KB_DIR = os.path.join(BASE_DIR, "kb")
RAW_DIR = os.path.join(KB_DIR, "raw")
CURATED_DIR = os.path.join(KB_DIR, "curated")
EXAMPLES_DIR = os.path.join(KB_DIR, "examples")
EXPORT_FILE = os.path.join(BASE_DIR, "snapshot", "security_kb.jsonl.gz")
