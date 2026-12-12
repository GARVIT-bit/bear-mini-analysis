# Runs the mini BEAR analysis for one PyPI package.
# Example:  .\run_bear.ps1 -Package requests -Project github.com/psf/requests
param(
    [Parameter(Mandatory = $true)][string]$Package,
    [string]$Project = ""
)

$ErrorActionPreference = "Stop"
$root = $PSScriptRoot
$syft = Join-Path $root "tools\syft\syft.exe"
$env_dir = Join-Path $root "envs\$Package"
New-Item -ItemType Directory -Force -Path (Join-Path $root "sboms"), (Join-Path $root "results") | Out-Null

Write-Host "1/3  Installing $Package into its own virtual environment..."
if (-not (Test-Path $env_dir)) { python -m venv $env_dir }
& (Join-Path $env_dir "Scripts\python.exe") -m pip install --quiet --disable-pip-version-check $Package

Write-Host "2/3  Listing installed packages (SBOM)..."
$sbom = Join-Path $root "sboms\$Package.json"
$usedSyft = $false
$sitePkgs = (Resolve-Path (Join-Path $env_dir "Lib\site-packages")).Path
$sbomDir = (Resolve-Path (Join-Path $root "sboms")).Path

# Option 1: real Syft inside Docker (not affected by Windows Application Control)
$dockerOk = $false
try { docker info *> $null; if ($LASTEXITCODE -eq 0) { $dockerOk = $true } } catch { }
if ($dockerOk) {
    Write-Host "     Running Syft in Docker (first run downloads the Syft image)..."
    try {
        docker run --rm -v "${sitePkgs}:/scan:ro" -v "${sbomDir}:/out" anchore/syft:latest dir:/scan -o "syft-json=/out/$Package.json" -q
        if ($LASTEXITCODE -eq 0 -and (Test-Path $sbom)) { $usedSyft = $true; Write-Host "     SBOM made with Syft (Docker)." }
    } catch { }
} else {
    Write-Host "     Docker isn't running. Start Docker Desktop to use real Syft."
}

# Option 2: Syft for Windows (blocked on some PCs)
if (-not $usedSyft) {
    try {
        & $syft "dir:$sitePkgs" -o "syft-json=$sbom" -q
        if ($LASTEXITCODE -eq 0) { $usedSyft = $true; Write-Host "     SBOM made with Syft (Windows)." }
    } catch {
        Write-Host "     Syft is blocked on this PC (Windows Application Control)."
    }
}

# Option 3: fall back to pip's package list
if (-not $usedSyft) { Write-Host "     Using pip's package list instead of Syft." }
if (-not $usedSyft) {
    $sbom = Join-Path $root "sboms\$Package-pip.json"
    $json = & (Join-Path $env_dir "Scripts\python.exe") -m pip list --format=json --disable-pip-version-check
    [System.IO.File]::WriteAllText($sbom, ($json -join ""))
}

Write-Host "     Working out which packages are real dependencies of $Package..."
$depsFile = Join-Path $root "sboms\$Package-deps.json"
$depsJson = & (Join-Path $env_dir "Scripts\python.exe") (Join-Path $root "compute_deps.py") $Package
[System.IO.File]::WriteAllText($depsFile, ($depsJson -join ""))

Write-Host "3/3  Looking up Scorecard scores and known vulnerabilities..."
$out = Join-Path $root "results\$Package.csv"
$cmd = @((Join-Path $root "bear_analysis.py"), $sbom, "--deps", $depsFile, "--out", $out)
if ($Project -ne "") { $cmd += @("--project", $Project) }
python @cmd
