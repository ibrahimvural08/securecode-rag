@echo off
chcp 65001 >nul
cd /d "%~dp0"
call .venv\Scripts\activate.bat
python evaluate.py --set blindtest %*
echo.
echo Bitti. Sonuclar eval klasorunde, raporlar reports\blindtest klasorunde.
pause
