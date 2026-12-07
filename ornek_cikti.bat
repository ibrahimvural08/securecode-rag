@echo off
chcp 65001 >nul
cd /d "%~dp0"
call .venv\Scripts\activate.bat
python analyze.py examples\python_flask_tools.py
echo.
echo Bitti.
pause
