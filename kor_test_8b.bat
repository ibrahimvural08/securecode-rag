@echo off
chcp 65001 >nul
cd /d "%~dp0"
call .venv\Scripts\activate.bat
python evaluate.py --set blindtest --model llama3.1:8b
echo.
echo Bitti.
pause
