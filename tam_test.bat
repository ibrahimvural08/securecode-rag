@echo off
chcp 65001 >nul
cd /d "%~dp0"
call .venv\Scripts\activate.bat
echo ===== 1/2 Ornek dosyalar (examples) =====
python evaluate.py
echo.
echo ===== 2/2 Kor test (blindtest) =====
python evaluate.py --set blindtest
echo.
echo Bitti. Sonuclar eval klasorunde.
pause
