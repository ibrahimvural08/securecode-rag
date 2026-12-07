#!/usr/bin/env bash
# SecureCode-RAG - Ubuntu / WSL tek adımlık kurulum
# Kullanım:  bash setup.sh
set -e
MODEL="${CHAT_MODEL:-llama3.1:8b}"

echo "[1/5] Ollama modelleri kontrol ediliyor..."
command -v ollama >/dev/null || { echo "Ollama yok: curl -fsSL https://ollama.com/install.sh | sh"; exit 1; }
ollama list | grep -q "${MODEL}" || ollama pull "${MODEL}"
ollama list | grep -q "nomic-embed-text" || ollama pull nomic-embed-text

echo "[2/5] Qdrant konteyneri..."
if docker ps -a --format '{{.Names}}' | grep -qx qdrant; then docker start qdrant >/dev/null;
else docker run -d --name qdrant -p 6333:6333 -v "$PWD/qdrant_data:/qdrant/storage" qdrant/qdrant >/dev/null; fi
for i in $(seq 30); do curl -sf http://127.0.0.1:6333/healthz >/dev/null && break; sleep 1; done

echo "[3/5] Python ortamı..."
[ -d .venv ] || python3 -m venv .venv
.venv/bin/pip install -q -r requirements.txt

echo "[4/5] Bilgi tabanı Qdrant'a yükleniyor..."
if [ -f snapshot/security_kb.jsonl.gz ]; then .venv/bin/python restore_snapshot.py; else .venv/bin/python ingest.py; fi

echo "[5/5] Örnek analiz..."
.venv/bin/python analyze.py examples/python_flask_tools.py
echo; echo "Kurulum tamam. Kendi dosyan için: .venv/bin/python analyze.py <dosya>"
