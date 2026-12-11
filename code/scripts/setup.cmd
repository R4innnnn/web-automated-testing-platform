@echo off
setlocal
for %%I in ("%~dp0..\..") do set "PROJECT_ROOT=%%~fI"
set "PYTHON=%PROJECT_ROOT%\code\backend\.venv\Scripts\python.exe"
if exist "%PYTHON%" goto dependencies
python -m venv "%PROJECT_ROOT%\code\backend\.venv"
if errorlevel 1 exit /b 1
:dependencies
"%PYTHON%" -m pip install -r "%PROJECT_ROOT%\code\backend\requirements.txt"
if errorlevel 1 exit /b 1
if defined WEBTEST_BROWSER_CHANNEL goto frontend
"%PYTHON%" -m playwright install chromium
if errorlevel 1 exit /b 1
:frontend
pushd "%PROJECT_ROOT%\code\frontend"
if errorlevel 1 exit /b 1
call npm.cmd ci
if errorlevel 1 goto frontend_failed
call npm.cmd run build
if errorlevel 1 goto frontend_failed
popd
echo Setup complete. Run code\scripts\start.cmd
exit /b 0
:frontend_failed
popd
echo Frontend setup failed. Check the error above.
exit /b 1
