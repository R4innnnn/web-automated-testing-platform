@echo off
setlocal
for %%I in ("%~dp0..\..") do set "PROJECT_ROOT=%%~fI"
set "PYTHON=%PROJECT_ROOT%\code\backend\.venv\Scripts\python.exe"
if not exist "%PYTHON%" (
  echo Run code\scripts\setup.cmd first.
  exit /b 1
)
"%PYTHON%" -m uvicorn app.main:app --app-dir "%PROJECT_ROOT%\code\backend" --host 127.0.0.1 --port 8000
exit /b %errorlevel%
