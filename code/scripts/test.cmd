@echo off
setlocal
for %%I in ("%~dp0..\..") do set "PROJECT_ROOT=%%~fI"
set "PYTHON=%PROJECT_ROOT%\code\backend\.venv\Scripts\python.exe"
if not exist "%PYTHON%" (
  echo Run code\scripts\setup.cmd first.
  exit /b 1
)
"%PYTHON%" -m pip install -r "%PROJECT_ROOT%\code\backend\requirements-dev.txt"
if errorlevel 1 exit /b 1
"%PYTHON%" -m pytest "%PROJECT_ROOT%\code\backend\tests" -q %*
exit /b %errorlevel%
