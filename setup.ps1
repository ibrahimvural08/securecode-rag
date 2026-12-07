# SecureCode-RAG - Windows (PowerShell) tek adımlık kurulum
# Kullanım:  Set-ExecutionPolicy -Scope Process Bypass ; .\setup.ps1
$ErrorActionPreference = "Stop"
$Model = if ($env:CHAT_MODEL) { $env:CHAT_MODEL } else { "llama3.1:8b" }

Write-Host "[1/5] Ollama modelleri kontrol ediliyor..."
$have = (ollama list | Out-String)
if ($have -notmatch [regex]::Escape($Model)) { ollama pull $Model }
if ($have -notmatch "nomic-embed-text") { ollama pull nomic-embed-text }

Write-Host "[2/5] Qdrant konteyneri..."
$running = docker ps -a --filter "name=^qdrant$" --format "{{.Names}}"
if (-not $running) {
    docker run -d --name qdrant -p 6333:6333 -v "${PWD}\qdrant_data:/qdrant/storage" qdrant/qdrant | Out-Null
} else { docker start qdrant | Out-Null }
for ($i = 0; $i -lt 30; $i++) {
    try { Invoke-RestMethod http://127.0.0.1:6333/healthz | Out-Null; break } catch { Start-Sleep 1 }
}

Write-Host "[3/5] Python ortamı..."
if (-not (Test-Path .venv)) { python -m venv .venv }
.\.venv\Scripts\python.exe -m pip install -q -r requirements.txt

Write-Host "[4/5] Bilgi tabanı Qdrant'a yükleniyor..."
if (Test-Path snapshot\security_kb.jsonl.gz) {
    .\.venv\Scripts\python.exe restore_snapshot.py
} else {
    .\.venv\Scripts\python.exe ingest.py
}

Write-Host "[5/5] Örnek analiz..."
.\.venv\Scripts\python.exe analyze.py examples\python_flask_tools.py
Write-Host "`nKurulum tamam. Kendi dosyan için: .\.venv\Scripts\python.exe analyze.py <dosya>"
