@echo off
chcp 65001 >nul
cd /d "%~dp0"
call .venv\Scripts\activate.bat
echo ===== 1/2 Example files (examples) =====
python evaluate.py
echo.
echo ===== 2/2 Blind test (blindtest) =====
python evaluate.py --set blindtest
echo.
echo Done. Results are in the eval folder.
pause
