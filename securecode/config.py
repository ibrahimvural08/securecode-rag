"""Ortak ayarlar. Hepsi ortam değişkeniyle değiştirilebilir."""
import os

OLLAMA_URL = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")
QDRANT_URL = os.getenv("QDRANT_URL", "http://127.0.0.1:6333").rstrip("/")

CHAT_MODEL = os.getenv("CHAT_MODEL", "llama3.1:8b")
EMBED_MODEL = os.getenv("EMBED_MODEL", "nomic-embed-text")
COLLECTION = os.getenv("COLLECTION", "security_kb")

# llama3.2 Ollama'da varsayılan 2048 token bağlamla açılır; RAG için yetmez.
NUM_CTX = int(os.getenv("NUM_CTX", "8192"))
TOP_K = int(os.getenv("TOP_K", "6"))
# function: her fonksiyon ayrı ve kontrol listesiyle incelenir; file: dosya tek parça (eski yöntem)
ANALYSIS_MODE = os.getenv("ANALYSIS_MODE", "function")
# Her geliştirme tek başına kapatılabilir (0): sonuç bozulursa nedeni hızla bulunur
FLOW_SCAN = os.getenv("FLOW_SCAN", "1") != "0"            # veri akışı taraması + koruma tanıma
EXAMPLE_VERIFY = os.getenv("EXAMPLE_VERIFY", "1") != "0"  # doğrulamada benzer örnek + koruma kanıtı
MAX_UNITS = int(os.getenv("MAX_UNITS", "60"))             # dosya başına en çok parça; aşılırsa raporda yazılır
SAFE_PROOF = os.getenv("SAFE_PROOF", "1") != "0"          # tartışmasız korumada modelin iddiasını ele
LOGIC_CHECKS = os.getenv("LOGIC_CHECKS", "1") != "0"      # mantık hataları için tek konulu sorular
REQUEST_TIMEOUT = int(os.getenv("REQUEST_TIMEOUT", "600"))  # CPU yavaş olabilir

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KB_DIR = os.path.join(BASE_DIR, "kb")
RAW_DIR = os.path.join(KB_DIR, "raw")
CURATED_DIR = os.path.join(KB_DIR, "curated")
EXAMPLES_DIR = os.path.join(KB_DIR, "examples")
EXPORT_FILE = os.path.join(BASE_DIR, "snapshot", "security_kb.jsonl.gz")
