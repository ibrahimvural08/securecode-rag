# SecureCode-RAG - one-step setup for Windows (PowerShell)
# Usage:  Set-ExecutionPolicy -Scope Process Bypass ; .\setup.ps1
$ErrorActionPreference = "Stop"
$Model = if ($env:CHAT_MODEL) { $env:CHAT_MODEL } else { "llama3.1:8b" }

Write-Host "[1/5] Checking the Ollama models..."
$have = (ollama list | Out-String)
if ($have -notmatch [regex]::Escape($Model)) { ollama pull $Model }
if ($have -notmatch "nomic-embed-text") { ollama pull nomic-embed-text }

Write-Host "[2/5] Qdrant container..."
$running = docker ps -a --filter "name=^qdrant$" --format "{{.Names}}"
if (-not $running) {
    docker run -d --name qdrant -p 6333:6333 -v "${PWD}\qdrant_data:/qdrant/storage" qdrant/qdrant | Out-Null
} else { docker start qdrant | Out-Null }
for ($i = 0; $i -lt 30; $i++) {
    try { Invoke-RestMethod http://127.0.0.1:6333/healthz | Out-Null; break } catch { Start-Sleep 1 }
}

Write-Host "[3/5] Python environment..."
if (-not (Test-Path .venv)) { python -m venv .venv }
.\.venv\Scripts\python.exe -m pip install -q -r requirements.txt

Write-Host "[4/5] Loading the knowledge base into Qdrant..."
if (Test-Path snapshot\security_kb.jsonl.gz) {
    .\.venv\Scripts\python.exe restore_snapshot.py
} else {
    .\.venv\Scripts\python.exe ingest.py
}

Write-Host "[5/5] Sample analysis..."
.\.venv\Scripts\python.exe analyze.py examples\python_flask_tools.py
Write-Host "`nSetup complete. For your own file: .\.venv\Scripts\python.exe analyze.py <file>"
