$ErrorActionPreference = "Stop"
$backend = Join-Path $PSScriptRoot "..\backend"
$frontend = Join-Path $PSScriptRoot "..\frontend"
$python = Join-Path $backend ".venv\Scripts\python.exe"

if (-not (Test-Path -LiteralPath $python)) {
    python -m venv (Join-Path $backend ".venv")
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
}
& $python -m pip install -r (Join-Path $backend "requirements.txt")
if ($LASTEXITCODE) { exit $LASTEXITCODE }
& $python -m playwright install chromium
if ($LASTEXITCODE) { exit $LASTEXITCODE }

Push-Location $frontend
try {
    npm ci
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
    npm run build
    if ($LASTEXITCODE) { exit $LASTEXITCODE }
} finally {
    Pop-Location
}
Write-Host "Setup complete. Run code\scripts\start.cmd to start."
