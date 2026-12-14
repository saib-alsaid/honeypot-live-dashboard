# scripts/start_demo.ps1 - Start the honeypot in demo mode (Phase 6 Part B)
#
# Sets HONEYPOT_DEMO_MODE=1, activates the virtual environment, and runs
# python app.py. Use this for live demonstrations with simulated source IPs.
#
# Usage:
#   .\scripts\start_demo.ps1

$ErrorActionPreference = "Stop"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$projectRoot = Resolve-Path (Join-Path $scriptDir "..")

Write-Host "================================================"
Write-Host "  Honeypot Demo Mode Startup"
Write-Host "================================================"
Write-Host ""

# Set demo mode environment variable
$env:HONEYPOT_DEMO_MODE = "1"
Write-Host "[+] HONEYPOT_DEMO_MODE=1 (demo source IPs enabled)"

# Activate virtual environment
$venvActivate = Join-Path $projectRoot ".venv\Scripts\Activate.ps1"
if (-not (Test-Path $venvActivate)) {
    Write-Error "Virtual environment not found at $venvActivate. Run 'python -m venv .venv' and 'pip install -r requirements.txt' first."
    exit 1
}
Write-Host "[+] Activating virtual environment: $venvActivate"
& $venvActivate

# Run the honeypot
$appPy = Join-Path $projectRoot "app.py"
Write-Host "[+] Starting honeypot on http://127.0.0.1:5000/"
Write-Host "    Dashboard: http://127.0.0.1:5000/dashboard"
Write-Host "    Fake login: http://127.0.0.1:5000/login"
Write-Host "    Press Ctrl+C to stop."
Write-Host ""

& python $appPy
