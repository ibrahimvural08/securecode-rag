@echo off
chcp 65001 >nul
cd /d "%~dp0"
call .venv\Scripts\activate.bat
python analyze.py examples
echo.
echo Done. The reports are in the reports folder.
pause
