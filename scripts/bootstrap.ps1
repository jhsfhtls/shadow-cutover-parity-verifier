param(
    [int]$Seed = 42,
    [int]$Rows = 100000,
    [switch]$SkipWorkload
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$VenvDir = Join-Path $RepoRoot ".venv"
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"
$StateDir = Join-Path $HOME ".scp-verifier"

if (-not (Test-Path $VenvPython)) {
    python -m venv $VenvDir
}

& $VenvPython -m pip install --upgrade pip
& $VenvPython -m pip install -e "$RepoRoot[dev]"

New-Item -ItemType Directory -Force -Path $StateDir | Out-Null

if (-not $SkipWorkload) {
    & $VenvPython (Join-Path $RepoRoot "scripts\generate_cutover_workload.py") --seed $Seed --rows $Rows
}

Write-Host "[OK] shadow-cutover-parity-verifier bootstrapped in $VenvDir (state: $StateDir)"
