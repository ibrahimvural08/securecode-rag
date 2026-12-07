@echo off
chcp 65001 >nul
cd /d "%~dp0"
call .venv\Scripts\activate.bat
echo [1/2] Bilgi tabani snapshot dosyasina aktariliyor...
python export_snapshot.py
echo.
echo [2/2] rag.zip olusturuluyor...
python tools\make_zip.py
echo.
echo Bitti. rag.zip hazir.
pause
