param(
    [switch]$Dev,
    [switch]$Gemini,
    [switch]$SkipPlaywright,
    [switch]$NoPath
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$VenvDir = Join-Path $RepoRoot ".venv"
$VenvPython = Join-Path $VenvDir "Scripts\python.exe"
$VenvCli = Join-Path $VenvDir "Scripts\vault-sentinel.exe"

Write-Host "==> Vault Sentinel One-Command Installer (Windows)" -ForegroundColor Cyan

if (-not (Test-Path $VenvPython)) {
    $PythonCmd = $null
    if (Get-Command python -ErrorAction SilentlyContinue) {
        $PythonCmd = "python"
    } elseif (Get-Command py -ErrorAction SilentlyContinue) {
        $PythonCmd = "py"
    } else {
        throw "Python 3.12+ is required on PATH. Install Python and re-run scripts\install.ps1."
    }

    if ($PythonCmd -eq "py") {
        & py -3 -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)"
        if ($LASTEXITCODE -ne 0) { throw "Python 3.12+ is required." }
        & py -3 -m venv $VenvDir
    } else {
        & python -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 12) else 1)"
        if ($LASTEXITCODE -ne 0) { throw "Python 3.12+ is required." }
        & python -m venv $VenvDir
    }
    if ($LASTEXITCODE -ne 0) { throw "Failed to create virtual environment at $VenvDir" }
}

$ExtrasList = @()
if ($Dev) { $ExtrasList += "dev" }
if ($Gemini) { $ExtrasList += "gemini" }
$InstallSpec = if ($ExtrasList.Count -gt 0) { ".[$($ExtrasList -join ',')]" } else { "." }

Write-Host "==> Installing Vault Sentinel ($InstallSpec) into .venv..." -ForegroundColor Cyan
& $VenvPython -m pip install -e $InstallSpec
if ($LASTEXITCODE -ne 0) { throw "pip install failed." }

if (-not $SkipPlaywright) {
    Write-Host "==> Installing Playwright Chromium..." -ForegroundColor Cyan
    & $VenvPython -m playwright install chromium
    if ($LASTEXITCODE -ne 0) { throw "Playwright Chromium installation failed." }
}

Write-Host "==> Installing global 'vault-sentinel' launcher..." -ForegroundColor Cyan
$InstallArgs = @("install-cli", "--target", $VenvCli)
if ($NoPath) { $InstallArgs += "--no-path" }
& $VenvCli @InstallArgs
if ($LASTEXITCODE -ne 0) { throw "install-cli failed." }

Write-Host ""
Write-Host "Setup complete! Open a new terminal and run 'vault-sentinel --help' (no venv activation needed)." -ForegroundColor Green
