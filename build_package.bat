@echo off
chcp 65001 >nul
cd /d "%~dp0"
call .venv\Scripts\activate.bat
echo [1/2] Exporting the knowledge base to the snapshot file...
python export_snapshot.py
echo.
echo [2/2] Building rag.zip...
python tools\make_zip.py
echo.
echo Done. rag.zip is ready.
pause
