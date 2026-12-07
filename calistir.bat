@echo off
chcp 65001 >nul
cd /d "%~dp0"
call .venv\Scripts\activate.bat
python analyze.py examples
echo.
echo Bitti. Raporlar reports klasorunde.
pause
