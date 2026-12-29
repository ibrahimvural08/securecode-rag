#!/usr/bin/env bash
# SecureCode-RAG - one-step setup for Ubuntu / WSL
# Usage:  bash setup.sh
set -e
MODEL="${CHAT_MODEL:-llama3.1:8b}"

echo "[1/5] Checking the Ollama models..."
command -v ollama >/dev/null || { echo "Ollama is missing: curl -fsSL https://ollama.com/install.sh | sh"; exit 1; }
ollama list | grep -q "${MODEL}" || ollama pull "${MODEL}"
ollama list | grep -q "nomic-embed-text" || ollama pull nomic-embed-text

echo "[2/5] Qdrant container..."
if docker ps -a --format '{{.Names}}' | grep -qx qdrant; then docker start qdrant >/dev/null;
else docker run -d --name qdrant -p 6333:6333 -v "$PWD/qdrant_data:/qdrant/storage" qdrant/qdrant >/dev/null; fi
for i in $(seq 30); do curl -sf http://127.0.0.1:6333/healthz >/dev/null && break; sleep 1; done

echo "[3/5] Python environment..."
[ -d .venv ] || python3 -m venv .venv
.venv/bin/pip install -q -r requirements.txt

echo "[4/5] Loading the knowledge base into Qdrant..."
if [ -f snapshot/security_kb.jsonl.gz ]; then .venv/bin/python restore_snapshot.py; else .venv/bin/python ingest.py; fi

echo "[5/5] Sample analysis..."
.venv/bin/python analyze.py examples/python_flask_tools.py
echo; echo "Setup complete. For your own file: .venv/bin/python analyze.py <file>"
