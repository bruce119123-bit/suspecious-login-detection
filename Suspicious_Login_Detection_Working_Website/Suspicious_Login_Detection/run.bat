@echo off
title Suspicious Login Detection
cd /d "%~dp0"
python -m pip install -r requirements.txt
if errorlevel 1 (
  echo Dependency installation failed. Check your Python installation.
  pause
  exit /b 1
)
python app.py
pause
