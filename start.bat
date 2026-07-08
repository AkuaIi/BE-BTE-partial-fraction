@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo.
echo  Dang khoi dong Batch Encryption File System...
echo.
python app\main.py
if errorlevel 1 (
  echo.
  echo  LOI: khong chay duoc server. Thu: pip install -r requirements.txt
  echo.
)
pause
