@echo off
chcp 65001 >nul
cd /d "%~dp0"
call .venv\Scripts\activate.bat
python evaluate.py
echo.
echo Done. Results are in the eval folder, reports in the reports folder.
pause
