# SOCShield — Windows PowerShell launcher (no Bash needed).
#   .\scripts\run_local.ps1            # start all services
#   .\scripts\run_local.ps1 demo       # start + run the SSH brute-force simulation
#   .\scripts\run_local.ps1 status | test | "reset --yes" | "simulate port-scan"
param([Parameter(ValueFromRemainingArguments = $true)] [string[]] $Rest)
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$env:PYTHONUTF8 = "1"
if (-not (Test-Path ".venv")) {
    Write-Host "Creating virtual environment .venv ..."
    python -m venv .venv
    & .\.venv\Scripts\python.exe -m pip install --upgrade pip
    & .\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
}
if (-not $Rest -or $Rest.Count -eq 0) { $Rest = @("run") }
& .\.venv\Scripts\python.exe scripts\socshield.py @Rest
