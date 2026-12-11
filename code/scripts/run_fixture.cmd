@echo off
setlocal
for %%I in ("%~dp0..\..") do set "PROJECT_ROOT=%%~fI"
set "PYTHON=%PROJECT_ROOT%\code\backend\.venv\Scripts\python.exe"
if not exist "%PYTHON%" (
  echo Run code\scripts\setup.cmd first.
  exit /b 1
)
"%PYTHON%" "%PROJECT_ROOT%\code\scripts\check_service.py" fixture
if errorlevel 2 exit /b 0
if errorlevel 1 exit /b 1
"%PYTHON%" "%PROJECT_ROOT%\code\fixtures\mini_target.py" --port 8777
exit /b %errorlevel%
