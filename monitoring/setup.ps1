# Set up the monitoring engine on Windows: virtual environment, packages, tests.
#
# Run from the monitoring folder:
#     powershell -ExecutionPolicy Bypass -File setup.ps1
#
# Needs Python 3.11 or newer. Live capture also needs Npcap (https://npcap.com);
# the tests and the evaluation scripts on samples/ do not.

$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

# 1. Find Python 3.11+ (the "py" launcher first, then "python").
$python = $null
foreach ($candidate in @(@("py", "-3"), @("python"))) {
    $exe, $prefix = $candidate[0], @($candidate | Select-Object -Skip 1)
    if (-not (Get-Command $exe -ErrorAction SilentlyContinue)) { continue }
    $version = & $exe @prefix -c "import sys; print('%d.%d' % sys.version_info[:2])" 2>$null
    if ($version -and [version]$version -ge [version]"3.11") { $python = $candidate; break }
}
if (-not $python) { throw "Python 3.11 or newer was not found. Install it from python.org." }
Write-Host "Using Python $version"

# 2. Create the virtual environment (.venv) if it does not exist.
if (-not (Test-Path ".venv\Scripts\python.exe")) {
    & $exe @prefix -m venv .venv
}
$venv = ".venv\Scripts\python.exe"
& $venv -m pip install --quiet --upgrade pip

# 3. Install the exact versions we used. They were tested on Python 3.14; if they do not
#    install on another Python version, fall back to the minimum versions in pyproject.toml.
& $venv -m pip install --quiet -r requirements-lock.txt
if ($LASTEXITCODE -ne 0) {
    Write-Warning "Locked versions did not install on Python $version; using pyproject.toml ranges."
    & $venv -m pip install --quiet -e ".[ml,dev,testbed,figures]"
} else {
    & $venv -m pip install --quiet --no-deps -e .
}
if ($LASTEXITCODE -ne 0) { throw "Package installation failed." }

# 4. Run the tests.
& $venv -m pytest -q
if ($LASTEXITCODE -ne 0) { throw "Some tests failed." }

Write-Host ""
Write-Host "Setup complete. Activate with:  .venv\Scripts\Activate.ps1"
Write-Host "Then, from monitoring\src, rerun a result on the sample data, e.g.:"
Write-Host "    python -m work.detection_table --runs ..\samples\testbed_runs --reports ..\samples\reports"
