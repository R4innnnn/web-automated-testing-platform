$ErrorActionPreference = "Stop"
$root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$python = Join-Path $root "backend\.venv\Scripts\python.exe"
if (-not (Test-Path -LiteralPath $python)) {
    throw "Run code\scripts\setup.cmd first."
}
& $python (Join-Path $root "fixtures\mini_target.py") --port 8777
