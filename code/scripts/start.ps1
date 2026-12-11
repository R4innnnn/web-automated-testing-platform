$ErrorActionPreference = "Stop"
$backend = (Resolve-Path (Join-Path $PSScriptRoot "..\backend")).Path
$python = Join-Path $backend ".venv\Scripts\python.exe"
if (-not (Test-Path -LiteralPath $python)) {
    throw "Python environment missing. Run code\scripts\setup.cmd first."
}
& $python -m uvicorn app.main:app --app-dir $backend --host 127.0.0.1 --port 8000
