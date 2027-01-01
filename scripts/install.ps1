<#
.SYNOPSIS
    One-command Windows installer for codex-agy-bridge.

.DESCRIPTION
    Works both from a local git clone and standalone (auto-downloading the specified
    GitHub Release archive and verifying its SHA-256 checksum). Checks prerequisites
    (Python 3.12+, mcp package, standalone AGY/Codex CLI binaries and pinned SHA-256
    fingerprints), optionally installs mcp, deploys via scripts\deploy.py, and
    optionally starts the resident daemon.

.EXAMPLE
    .\scripts\install.ps1 -AuthorizedRoot "D:\YourWorkspace" -DryRun

.EXAMPLE
    .\scripts\install.ps1 -AuthorizedRoot "D:\YourWorkspace" -InstallDeps -StartDaemon

.EXAMPLE
    .\install.ps1 -Version "v0.2.0" -AuthorizedRoot "D:\YourWorkspace" -InstallDeps
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$AuthorizedRoot,

    [string]$Version = 'latest',
    [string]$Repo = 'W67oo/codex-agy-bridge',

    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'CodexAgyBridge'),
    [string]$ControlDir = (Join-Path $env:LOCALAPPDATA 'CodexAgyBridgeControl'),
    [string]$Python,

    [ValidateSet('all', 'agy', 'codex')]
    [string]$HostTarget = 'all',

    [switch]$InstallDeps,
    [switch]$SkipConfig,
    [switch]$StartDaemon,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Write-Step([string]$Message) {
    Write-Host "[codex-agy-bridge] $Message" -ForegroundColor Cyan
}

function Write-WarnLine([string]$Message) {
    Write-Host "[WARN] $Message" -ForegroundColor Yellow
}

function Write-Ok([string]$Message) {
    Write-Host "[OK]   $Message" -ForegroundColor Green
}

function Resolve-PythonExecutable([string]$Requested) {
    if ($Requested) {
        if (Test-Path -LiteralPath $Requested) {
            return (Resolve-Path -LiteralPath $Requested).Path
        }
        $cmd = Get-Command $Requested -ErrorAction SilentlyContinue
        if ($cmd) { return $cmd.Source }
        throw "Requested Python executable not found: $Requested"
    }

    $candidates = @('python', 'python3')
    foreach ($name in $candidates) {
        $cmd = Get-Command $name -ErrorAction SilentlyContinue
        if ($cmd) {
            $verOut = & $cmd.Source -c "import sys; print(sys.executable); print(f'{sys.version_info[0]}.{sys.version_info[1]}')" 2>$null
            if ($LASTEXITCODE -eq 0 -and $verOut) {
                $lines = @($verOut)
                return $lines[0].Trim()
            }
        }
    }

    $pyLauncher = Get-Command 'py' -ErrorAction SilentlyContinue
    if ($pyLauncher) {
        $verOut = & $pyLauncher.Source -3 -c "import sys; print(sys.executable)" 2>$null
        if ($LASTEXITCODE -eq 0 -and $verOut) {
            return ($verOut | Select-Object -First 1).Trim()
        }
    }

    throw "Python 3.12+ was not found in PATH. Install Python 3.12+ or pass -Python <path>."
}

function Get-ReleaseBundle([string]$RepoSlug, [string]$Tag, [string]$DestDir) {
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    } catch { }
    $headers = @{ 'User-Agent' = 'codex-agy-bridge-installer' }
    if (-not $Tag -or $Tag -eq 'latest') {
        $apiUrl = "https://api.github.com/repos/$RepoSlug/releases/latest"
        Write-Step "Resolving latest release from $apiUrl ..."
        $rel = Invoke-RestMethod -Uri $apiUrl -Headers $headers
        $Tag = $rel.tag_name
        if (-not $Tag) {
            throw "Could not resolve latest release tag from $RepoSlug."
        }
    }

    $assetName = "codex-agy-bridge-$Tag.zip"
    $baseUrl = "https://github.com/$RepoSlug/releases/download/$Tag"
    $zipPath = Join-Path $DestDir $assetName
    $shaPath = "$zipPath.sha256"

    Write-Step "Downloading $assetName ($Tag)..."
    Invoke-WebRequest -Uri "$baseUrl/$assetName" -OutFile $zipPath -Headers $headers -UseBasicParsing
    Invoke-WebRequest -Uri "$baseUrl/$assetName.sha256" -OutFile $shaPath -Headers $headers -UseBasicParsing

    $expectedLine = (Get-Content -LiteralPath $shaPath -Raw).Trim()
    $expectedHash = ($expectedLine -split '\s+')[0].ToLowerInvariant()
    if ($expectedHash -notmatch '^[0-9a-f]{64}$') {
        throw "Invalid SHA-256 file downloaded from $baseUrl/$assetName.sha256"
    }
    $actualHash = (Get-FileHash -LiteralPath $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne $expectedHash) {
        throw "SHA-256 mismatch for $assetName (expected $expectedHash, got $actualHash)"
    }
    Write-Ok "Verified $assetName SHA-256 ($($actualHash.Substring(0, 12)))"

    $extractDir = Join-Path $DestDir 'bundle'
    Expand-Archive -LiteralPath $zipPath -DestinationPath $extractDir -Force
    $deployPath = Join-Path $extractDir 'scripts\deploy.py'
    if (-not (Test-Path -LiteralPath $deployPath)) {
        throw "Release archive is missing scripts\deploy.py"
    }
    return $extractDir
}

$TempBundleDir = $null
$RepoRoot = $null
$LocalScriptDir = $PSScriptRoot
if ($LocalScriptDir) {
    $CandidateDeploy = Join-Path $LocalScriptDir 'deploy.py'
    if (Test-Path -LiteralPath $CandidateDeploy) {
        $RepoRoot = (Resolve-Path (Join-Path $LocalScriptDir '..')).Path
    }
}

try {
if (-not $RepoRoot) {
    $TempBundleDir = Join-Path ([System.IO.Path]::GetTempPath()) ("codex-agy-bridge-install-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $TempBundleDir -Force | Out-Null
    $RepoRoot = Get-ReleaseBundle -RepoSlug $Repo -Tag $Version -DestDir $TempBundleDir
}
$DeployPy = Join-Path $RepoRoot 'scripts\deploy.py'
if (-not (Test-Path -LiteralPath $DeployPy)) {
    throw "Missing deploy helper: $DeployPy"
}

if (-not $AuthorizedRoot) {
    $AuthorizedRoot = Read-Host "Enter authorized workspace root directory (e.g. D:\YourWorkspace)"
}
if (-not $AuthorizedRoot) {
    throw "AuthorizedRoot is required."
}
if (-not (Test-Path -LiteralPath $AuthorizedRoot -PathType Container)) {
    throw "AuthorizedRoot does not exist or is not a directory: $AuthorizedRoot"
}

Write-Step "Checking Python environment..."
$PyExe = Resolve-PythonExecutable $Python
$VerCheck = & $PyExe -c "import sys; print(f'{sys.version_info[0]}.{sys.version_info[1]}.{sys.version_info[2]}'); raise SystemExit(0 if sys.version_info >= (3, 12) else 1)"
if ($LASTEXITCODE -ne 0) {
    throw "Python 3.12+ is required, found: $VerCheck ($PyExe)"
}
Write-Ok "Python $VerCheck ($PyExe)"

Write-Step "Checking required Python dependency (mcp>=1.20.0)..."
& $PyExe -c "import mcp" 2>$null
if ($LASTEXITCODE -ne 0) {
    if ($DryRun) {
        Write-WarnLine "mcp package is missing. Run with -InstallDeps or execute: `"$PyExe`" -m pip install `"mcp>=1.20.0`""
    } elseif ($InstallDeps) {
        Write-Step "Installing mcp>=1.20.0..."
        & $PyExe -m pip install "mcp>=1.20.0"
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to install mcp>=1.20.0"
        }
        Write-Ok "Installed mcp>=1.20.0"
    } else {
        throw "Missing Python package 'mcp'. Re-run with -InstallDeps or run: `"$PyExe`" -m pip install `"mcp>=1.20.0`""
    }
} else {
    Write-Ok "Python package 'mcp' is available"
}

Write-Step "Checking standalone CLI binaries and SHA-256 pins..."
$BinCheckScript = @'
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from security import PINNED_BINARIES, file_sha256
import os

local = Path(os.environ.get('LOCALAPPDATA', ''))
for name, spec in PINNED_BINARIES.items():
    path = local.joinpath(*spec['rel'])
    if not path.is_file():
        print(f'MISSING|{name}|{path}|')
        continue
    actual = file_sha256(path)
    expected = spec['sha256'].lower()
    if actual == expected:
        print(f'OK|{name}|{path}|{actual[:12]}')
    else:
        print(f'MISMATCH|{name}|{path}|{actual[:12]}!={expected[:12]}')
'@
$BinReport = $BinCheckScript | & $PyExe - (Join-Path $RepoRoot 'src')
foreach ($line in @($BinReport)) {
    $parts = $line -split '\|', 4
    if ($parts.Count -lt 4) { continue }
    $status, $name, $path, $detail = $parts
    switch ($status) {
        'OK'       { Write-Ok "$name CLI verified ($detail): $path" }
        'MISSING'  { Write-WarnLine "$name CLI not found at $path (required at runtime)" }
        'MISMATCH' { Write-WarnLine "$name CLI SHA-256 mismatch ($detail): $path. Update PINNED_BINARIES in src/security.py after verifying the binary." }
    }
}

Write-Step ("Running deploy.py apply ({0})..." -f ($(if ($DryRun) { 'DRY-RUN' } else { 'APPLY' })))
$DeployArgs = @(
    $DeployPy, 'apply',
    '--authorized-root', $AuthorizedRoot,
    '--install-dir', $InstallDir,
    '--control-dir', $ControlDir,
    '--python', $PyExe,
    '--host', $HostTarget
)
if ($SkipConfig) { $DeployArgs += '--skip-config' }
if ($DryRun) { $DeployArgs += '--dry-run' }

& $PyExe @DeployArgs
if ($LASTEXITCODE -ne 0) {
    throw "Deployment failed with exit code $LASTEXITCODE"
}

if ($DryRun) {
    Write-Ok "Dry-run complete. No files were modified."
    exit 0
}

$CliPy = Join-Path $InstallDir 'cli.py'
if ($StartDaemon) {
    Write-Step "Starting resident daemon..."
    & $PyExe -I -B -X utf8 $CliPy daemon start --control-dir $ControlDir
    if ($LASTEXITCODE -ne 0) {
        Write-WarnLine "Daemon did not report healthy startup; inspect with: `"$PyExe`" -I -B -X utf8 `"$CliPy`" daemon status"
    } else {
        Write-Ok "Resident daemon is running"
    }
}

Write-Host ""
Write-Ok "Installation complete."
Write-Host "  Install dir : $InstallDir"
Write-Host "  Control dir : $ControlDir"
Write-Host "  Auth root   : $AuthorizedRoot"
Write-Host ""
Write-Host "Next steps:"
Write-Host "  1. Restart AGY and/or Codex so the updated MCP config is loaded."
Write-Host "  2. Start daemon : `"$PyExe`" -I -B -X utf8 `"$CliPy`" daemon start"
Write-Host "  3. Open GUI     : `"$PyExe`" -I -B -X utf8 `"$CliPy`" gui"
if ($TempBundleDir) {
    Write-Host "  4. Roll back    : python scripts\deploy.py rollback <backup-deploy-timestamp-dir> (from repo/release zip)"
} else {
    Write-Host "  4. Roll back    : `"$PyExe`" `"$DeployPy`" rollback <backup-deploy-timestamp-dir>"
}
} finally {
    if ($TempBundleDir -and (Test-Path -LiteralPath $TempBundleDir)) {
        Remove-Item -LiteralPath $TempBundleDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
