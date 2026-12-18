$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
if (-not (Test-Path ".venv\Scripts\python.exe")) {
    python -m venv .venv
    if ($LASTEXITCODE -ne 0) { throw "Virtual environment creation failed" }
}
& ".venv\Scripts\python.exe" -m pip install -r requirements.txt
if ($LASTEXITCODE -ne 0) { throw "Dependency installation failed" }
if (-not (Test-Path ".env")) { Copy-Item .env.example .env }
Write-Host "Setup complete. Demo: .\.venv\Scripts\python.exe main.py --demo"
Write-Host "Live: edit .env, configure infrastructure, then .\.venv\Scripts\python.exe main.py"
