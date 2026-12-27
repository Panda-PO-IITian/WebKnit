<#
.SYNOPSIS
    Starts WebKnit (FastAPI backend + React/Vite frontend) safely on Windows.

.DESCRIPTION
    Primary startup controller for WebKnit (Block 11).
    Compatible with Windows PowerShell 5.1. Never requires administrator rights,
    Docker, WSL, Git, or internet access to launch an already-installed workspace.

.PARAMETER Mode
    Frontend run mode: "Development" (default, Vite dev server) or "Production"
    (serves the pre-built frontend/dist via Vite preview without rebuilding).

.PARAMETER BackendPort
    Loopback port for FastAPI / Uvicorn (default: 8000).

.PARAMETER FrontendPort
    Loopback port for Vite frontend (default: 5173).

.PARAMETER NoBrowser
    Do not automatically open the WebKnit Scanner in the default browser.

.PARAMETER BackendTimeoutSec
    Maximum seconds to wait for backend /api/v1/health and /api/v1/ready (default: 45).

.PARAMETER FrontendTimeoutSec
    Maximum seconds to wait for frontend HTTP readiness (default: 30).

.PARAMETER BackendAppTarget
    ASGI target passed to Uvicorn (default: "backend.app.main:app").

.PARAMETER FrontendArgsOverride
    Optional extra arguments appended to the Vite command (primarily for diagnostics/testing).

.EXAMPLE
    .\start.ps1

.EXAMPLE
    .\start.ps1 -Mode Production -NoBrowser
#>
[CmdletBinding()]
param(
    [ValidateSet("Development", "Production")]
    [string]$Mode = "Development",

    [ValidateRange(1024, 65535)]
    [int]$BackendPort = 8000,

    [ValidateRange(1024, 65535)]
    [int]$FrontendPort = 5173,

    [switch]$NoBrowser,

    [ValidateRange(3, 180)]
    [int]$BackendTimeoutSec = 45,

    [ValidateRange(3, 120)]
    [int]$FrontendTimeoutSec = 30,

    [string]$BackendAppTarget = "backend.app.main:app",

    [string[]]$FrontendArgsOverride = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# 1. Locate project root reliably via $PSScriptRoot
$ProjectRoot = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($ProjectRoot)) {
    $ProjectRoot = (Get-Location).Path
}

$CommonScript = Join-Path (Join-Path $ProjectRoot "scripts") "launcher_common.ps1"
if (-not (Test-Path -LiteralPath $CommonScript)) {
    Write-Host "[ERROR] Could not locate required launcher helper: $CommonScript" -ForegroundColor Red
    Write-Host "        Ensure start.ps1 is located in the WebKnit project root." -ForegroundColor Red
    exit 1
}
. $CommonScript

$Paths = Get-WebKnitPaths -ProjectRoot $ProjectRoot
Initialize-WebKnitDirectories -Paths $Paths
Invoke-WebKnitAllLogRotations -Paths $Paths

$BackendHost = "127.0.0.1"
$FrontendHost = "127.0.0.1"
$HealthUrl = "http://${BackendHost}:${BackendPort}/api/v1/health"
$ReadyUrl = "http://${BackendHost}:${BackendPort}/api/v1/ready"
$ApiDocsUrl = "http://${BackendHost}:${BackendPort}/docs"
$ScannerUrl = "http://${FrontendHost}:${FrontendPort}/"
$ResearchUrl = "http://${FrontendHost}:${FrontendPort}/research"

function Show-WebKnitReadyBanner {
    param(
        [string]$RunMode,
        [string]$BackendDetail,
        [string]$ScannerLink,
        [string]$ResearchLink,
        [string]$DocsLink,
        [string]$LogsPath,
        [switch]$AlreadyRunning
    )

    Write-Host ""
    Write-Host "========================================" -ForegroundColor Cyan
    Write-Host "             WEBKNIT" -ForegroundColor Cyan
    Write-Host "========================================" -ForegroundColor Cyan
    Write-Host ""
    Write-Host ("Mode    : {0}" -f $RunMode) -ForegroundColor White
    Write-Host ("Backend : RUNNING ({0})" -f $BackendDetail) -ForegroundColor Green
    Write-Host "Frontend: RUNNING" -ForegroundColor Green
    Write-Host ""
    Write-Host ("Scanner : {0}" -f $ScannerLink) -ForegroundColor White
    Write-Host ("Research: {0}" -f $ResearchLink) -ForegroundColor White
    Write-Host ("API Docs: {0}" -f $DocsLink) -ForegroundColor White
    Write-Host ("Logs    : {0}" -f $LogsPath) -ForegroundColor Gray
    Write-Host ""
    if ($AlreadyRunning) {
        Write-Host "WebKnit is already running and healthy." -ForegroundColor Green
    }
    else {
        Write-Host "WebKnit is ready." -ForegroundColor Green
    }
    Write-Host "Use STOP_WEBKNIT.bat when finished." -ForegroundColor Cyan
    Write-Host "========================================" -ForegroundColor Cyan
    Write-Host ""
}

function Open-WebKnitBrowser {
    param(
        [string]$Url,
        [string]$LogFilePath
    )

    try {
        Start-Process -FilePath $Url -ErrorAction Stop | Out-Null
        Write-WebKnitStep -Level "OK" -Message "Opened WebKnit in your default browser: $Url" -LogFilePath $LogFilePath
    }
    catch {
        Write-WebKnitStep -Level "WARN" -Message "Could not launch the default browser automatically. WebKnit is still running -- open this URL manually: $Url" -LogFilePath $LogFilePath
    }
}

function Test-ServiceRecordLive {
    param(
        [string]$PidFilePath
    )

    if (-not (Test-Path -LiteralPath $PidFilePath)) {
        return [PSCustomObject]@{ State = "None"; Meta = $null; Detail = "" }
    }

    $meta = Read-WebKnitJsonFile -Path $PidFilePath
    if ($null -eq $meta) {
        return [PSCustomObject]@{ State = "Stale"; Meta = $null; Detail = "Unreadable PID metadata file." }
    }

    $rootCheck = Test-WebKnitProcessOwnership -Record $meta
    if ($rootCheck.Status -eq "VerifiedOwned") {
        return [PSCustomObject]@{ State = "Running"; Meta = $meta; Detail = $rootCheck.Reason }
    }

    # Check recorded child processes (e.g., real Python uvicorn child if venv shim exited)
    if ($meta.PSObject.Properties.Match("child_processes").Count -gt 0 -and $null -ne $meta.child_processes) {
        foreach ($child in @($meta.child_processes)) {
            if ($null -ne $child -and $null -ne $child.pid) {
                $childCheck = Test-WebKnitProcessOwnership -Record $child
                if ($childCheck.Status -eq "VerifiedOwned") {
                    return [PSCustomObject]@{ State = "Running"; Meta = $meta; Detail = $childCheck.Reason }
                }
            }
        }
    }

    if ($rootCheck.Status -eq "OwnershipMismatch") {
        return [PSCustomObject]@{ State = "StaleReused"; Meta = $meta; Detail = $rootCheck.Reason }
    }

    return [PSCustomObject]@{ State = "Stale"; Meta = $meta; Detail = $rootCheck.Reason }
}

function Resolve-WebKnitPython {
    param(
        [string]$RootPath
    )

    # 1. Prefer project-local virtual environment
    $venvPython = Join-Path (Join-Path (Join-Path $RootPath ".venv") "Scripts") "python.exe"
    if (Test-Path -LiteralPath $venvPython) {
        return [PSCustomObject]@{
            Found     = $true
            Path      = $venvPython
            IsVenv    = $true
            ErrorText = ""
        }
    }

    # 2. Fall back to system python on PATH (skipping Microsoft Store redirect stubs)
    $cmds = @(Get-Command -Name "python.exe" -CommandType Application -ErrorAction SilentlyContinue)
    foreach ($cmd in $cmds) {
        $candidate = [string]$cmd.Source
        if ([string]::IsNullOrWhiteSpace($candidate)) {
            continue
        }
        if ($candidate.IndexOf("\WindowsApps\", [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            continue
        }
        if (Test-Path -LiteralPath $candidate) {
            return [PSCustomObject]@{
                Found     = $true
                Path      = $candidate
                IsVenv    = $false
                ErrorText = ""
            }
        }
    }

    return [PSCustomObject]@{
        Found     = $false
        Path      = ""
        IsVenv    = $false
        ErrorText = "Python executable not found. Expected project virtual environment at '$venvPython' or Python >= 3.11 on PATH."
    }
}

$StartedBackendThisAttempt = $false
$StartedFrontendThisAttempt = $false
$LockAcquired = $false

function Invoke-StartupRollback {
    param([string]$Reason)

    Write-WebKnitStep -Level "WARN" -Message "Rolling back processes started during this startup attempt ($Reason)..." -LogFilePath $Paths.LauncherLog

    if ($StartedFrontendThisAttempt) {
        $feStop = Stop-WebKnitManagedService -ServiceName "Frontend" -PidFilePath $Paths.FrontendPidFile -LogFilePath $Paths.LauncherLog
        Write-WebKnitStep -Level "INFO" -Message ("Rollback: {0}" -f $feStop.Message) -LogFilePath $Paths.LauncherLog
    }
    if ($StartedBackendThisAttempt) {
        $beStop = Stop-WebKnitManagedService -ServiceName "Backend" -PidFilePath $Paths.BackendPidFile -LogFilePath $Paths.LauncherLog
        Write-WebKnitStep -Level "INFO" -Message ("Rollback: {0}" -f $beStop.Message) -LogFilePath $Paths.LauncherLog
    }

    if ($StartedBackendThisAttempt -or $StartedFrontendThisAttempt) {
        if (Test-Path -LiteralPath $Paths.StatusFile) {
            Remove-Item -LiteralPath $Paths.StatusFile -Force -ErrorAction SilentlyContinue
        }
    }
}

Write-Host ""
Write-Host "Starting WebKnit..." -ForegroundColor Cyan
Write-WebKnitLog -LogFilePath $Paths.LauncherLog -Level "INFO" -Message ("Startup requested (mode={0}, backend_port={1}, frontend_port={2}, no_browser={3})" -f $Mode, $BackendPort, $FrontendPort, $NoBrowser.IsPresent)

try {
    # Acquire startup lock (prevents concurrent double-click race)
    $lockResult = Acquire-WebKnitStartupLock -Paths $Paths
    if (-not $lockResult.Acquired) {
        Write-WebKnitStep -Level "WARN" -Message $lockResult.Message -LogFilePath $Paths.LauncherLog
        exit 1
    }
    $LockAcquired = $true

    # --------------------------------------------------------------------------
    # STEP 1: Verify project root & required files/directories
    # --------------------------------------------------------------------------
    $requiredProjectFiles = @(
        "pyproject.toml",
        "backend\app\main.py",
        "frontend\package.json",
        "artifacts\model_metadata\model_registry.json",
        "data\registry\verified_brands.json",
        "data\registry\shared_hosting_providers.json",
        "data\manifests\dataset_catalog.json",
        "research\metrics\model_comparison_v1.json",
        "research\regression_lab\regression_results_v1.json"
    )
    $missingProjectFiles = @()
    foreach ($rel in $requiredProjectFiles) {
        $full = Join-Path $ProjectRoot $rel
        if (-not (Test-Path -LiteralPath $full)) {
            $missingProjectFiles += $rel
        }
    }
    if ($missingProjectFiles.Count -gt 0) {
        $missingList = ($missingProjectFiles -join ", ")
        Write-WebKnitStep -Level "ERROR" -Message "Invalid or incomplete WebKnit project directory. Missing: $missingList" -LogFilePath $Paths.LauncherLog
        exit 1
    }
    Write-WebKnitStep -Level "OK" -Message "WebKnit project root and required directories verified." -LogFilePath $Paths.LauncherLog

    # --------------------------------------------------------------------------
    # STEP 2: Duplicate startup protection & stale PID cleanup
    # --------------------------------------------------------------------------
    $beState = Test-ServiceRecordLive -PidFilePath $Paths.BackendPidFile
    $feState = Test-ServiceRecordLive -PidFilePath $Paths.FrontendPidFile

    if ($beState.State -eq "Stale" -or $beState.State -eq "StaleReused") {
        Write-WebKnitStep -Level "WARN" -Message ("Cleaning stale backend PID metadata ({0})" -f $beState.Detail) -LogFilePath $Paths.LauncherLog
        Remove-Item -LiteralPath $Paths.BackendPidFile -Force -ErrorAction SilentlyContinue
        $beState = [PSCustomObject]@{ State = "None"; Meta = $null; Detail = "" }
    }
    if ($feState.State -eq "Stale" -or $feState.State -eq "StaleReused") {
        Write-WebKnitStep -Level "WARN" -Message ("Cleaning stale frontend PID metadata ({0})" -f $feState.Detail) -LogFilePath $Paths.LauncherLog
        Remove-Item -LiteralPath $Paths.FrontendPidFile -Force -ErrorAction SilentlyContinue
        $feState = [PSCustomObject]@{ State = "None"; Meta = $null; Detail = "" }
    }

    if ($beState.State -eq "Running" -and $feState.State -eq "Running") {
        $existingBePort = if ($null -ne $beState.Meta.port) { [int]$beState.Meta.port } else { $BackendPort }
        $existingFePort = if ($null -ne $feState.Meta.port) { [int]$feState.Meta.port } else { $FrontendPort }
        $existingReadyUrl = "http://127.0.0.1:${existingBePort}/api/v1/ready"
        $existingScannerUrl = "http://127.0.0.1:${existingFePort}/"
        $existingResearchUrl = "http://127.0.0.1:${existingFePort}/research"
        $existingDocsUrl = "http://127.0.0.1:${existingBePort}/docs"
        $existingMode = if ($beState.Meta.PSObject.Properties.Match("mode").Count -gt 0 -and $beState.Meta.mode) { [string]$beState.Meta.mode } else { $Mode }

        $readyProbe = Invoke-WebKnitHttpProbe -Url $existingReadyUrl -TimeoutSec 4
        $feProbe = Invoke-WebKnitHttpProbe -Url $existingScannerUrl -TimeoutSec 4

        if ($readyProbe.Reachable -and $readyProbe.StatusCode -eq 200 -and $feProbe.Reachable -and $feProbe.StatusCode -eq 200) {
            Write-WebKnitStep -Level "OK" -Message "Existing WebKnit instance detected and verified healthy; skipping duplicate startup." -LogFilePath $Paths.LauncherLog
            Show-WebKnitReadyBanner `
                -RunMode $existingMode `
                -BackendDetail "Ready" `
                -ScannerLink $existingScannerUrl `
                -ResearchLink $existingResearchUrl `
                -DocsLink $existingDocsUrl `
                -LogsPath $Paths.LogsDir `
                -AlreadyRunning
            if (-not $NoBrowser) {
                Open-WebKnitBrowser -Url $existingScannerUrl -LogFilePath $Paths.LauncherLog
            }
            exit 0
        }
        else {
            Write-WebKnitStep -Level "ERROR" -Message "An existing WebKnit instance is recorded as running, but health/readiness probes failed. Existing processes were NOT modified. Run STOP_WEBKNIT.bat first, then inspect logs\ and restart." -LogFilePath $Paths.LauncherLog
            exit 1
        }
    }
    elseif ($beState.State -eq "Running" -or $feState.State -eq "Running") {
        $runningWhich = if ($beState.State -eq "Running") { "Backend (PID $($beState.Meta.pid))" } else { "Frontend (PID $($feState.Meta.pid))" }
        Write-WebKnitStep -Level "ERROR" -Message "A partial WebKnit instance is already running: $runningWhich. Existing processes were left untouched. Run STOP_WEBKNIT.bat first, then start WebKnit again." -LogFilePath $Paths.LauncherLog
        exit 1
    }

    # --------------------------------------------------------------------------
    # STEP 3: Python environment, dependencies, and model/research artifact checks
    # --------------------------------------------------------------------------
    $pyInfo = Resolve-WebKnitPython -RootPath $ProjectRoot
    if (-not $pyInfo.Found) {
        Write-WebKnitStep -Level "ERROR" -Message $pyInfo.ErrorText -LogFilePath $Paths.LauncherLog
        Write-Host "        Setup guide: see docs\WINDOWS_SETUP_GUIDE.md" -ForegroundColor Yellow
        Write-Host "        Quick fix : py -3 -m venv .venv; .\.venv\Scripts\python.exe -m pip install -r requirements.txt" -ForegroundColor Yellow
        exit 1
    }
    $PythonExe = $pyInfo.Path

    $pyCheckScript = @'
import hashlib, json, sys
from pathlib import Path

ver = sys.version_info
if ver < (3, 11):
    print(f"ERR:UNSUPPORTED_PYTHON:Python {ver.major}.{ver.minor}.{ver.micro} detected; WebKnit requires Python >= 3.11.")
    sys.exit(2)

required_modules = [
    "fastapi", "uvicorn", "pydantic", "pydantic_settings",
    "sklearn", "joblib", "pandas", "numpy", "tldextract", "dns", "httpx"
]
missing = []
for mod in required_modules:
    try:
        __import__(mod)
    except Exception:
        missing.append(mod)

if missing:
    print("ERR:MISSING_DEPS:" + ",".join(missing))
    sys.exit(3)

root = Path.cwd()
model_path = root / "artifacts" / "models" / "random_forest" / "model.joblib"
reg_path = root / "artifacts" / "model_metadata" / "model_registry.json"
if not model_path.is_file():
    print("ERR:MISSING_MODEL:artifacts/models/random_forest/model.joblib not found.")
    sys.exit(4)

registry = json.loads(reg_path.read_text(encoding="utf-8"))
expected_sha = None
if isinstance(registry, dict):
    models_map = registry.get("models")
    if isinstance(models_map, dict) and isinstance(models_map.get("random_forest"), dict):
        expected_sha = models_map["random_forest"].get("artifact_sha256")
    elif isinstance(models_map, list):
        for item in models_map:
            if isinstance(item, dict) and item.get("model_name") == "random_forest":
                expected_sha = item.get("artifact_sha256")
                break
if expected_sha:
    h = hashlib.sha256()
    with model_path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    actual_sha = h.hexdigest()
    if actual_sha.lower() != str(expected_sha).lower():
        print(f"ERR:MODEL_CHECKSUM:Model SHA-256 mismatch (expected {expected_sha[:12]}..., got {actual_sha[:12]}...).")
        sys.exit(5)

try:
    import backend.app.main  # noqa: F401
except Exception as exc:
    print(f"ERR:BACKEND_IMPORT:{type(exc).__name__}: {exc}")
    sys.exit(6)

print(f"OK:Python {ver.major}.{ver.minor}.{ver.micro}")
'@

    $origLocation = Get-Location
    $prevEap = $ErrorActionPreference
    try {
        Set-Location -LiteralPath $ProjectRoot
        $ErrorActionPreference = "Continue"
        $pyCheckOut = $pyCheckScript | & $PythonExe - 2>&1
        $pyExit = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevEap
        Set-Location -LiteralPath $origLocation
    }

    $pyOutText = (($pyCheckOut | ForEach-Object { [string]$_ }) -join " ").Trim()
    if ($pyExit -ne 0) {
        if ($pyOutText -match "ERR:MISSING_DEPS:(.+)$") {
            $missingMods = $Matches[1].Trim()
            Write-WebKnitStep -Level "ERROR" -Message "Missing Python backend dependencies ($missingMods) in '$PythonExe'." -LogFilePath $Paths.LauncherLog
            Write-Host "        Install with: .\.venv\Scripts\python.exe -m pip install -r requirements.txt" -ForegroundColor Yellow
        }
        elseif ($pyOutText -match "ERR:UNSUPPORTED_PYTHON:(.+)$") {
            Write-WebKnitStep -Level "ERROR" -Message $Matches[1].Trim() -LogFilePath $Paths.LauncherLog
        }
        elseif ($pyOutText -match "ERR:MODEL_CHECKSUM:(.+)$") {
            Write-WebKnitStep -Level "ERROR" -Message $Matches[1].Trim() -LogFilePath $Paths.LauncherLog
            Write-Host "        Do not alter trained artifacts. See docs\TROUBLESHOOTING.md." -ForegroundColor Yellow
        }
        else {
            Write-WebKnitStep -Level "ERROR" -Message "Backend environment check failed: $pyOutText" -LogFilePath $Paths.LauncherLog
        }
        exit 1
    }

    $pyVerLabel = ($pyOutText -replace "^OK:", "").Trim()
    $envTag = if ($pyInfo.IsVenv) { ".venv" } else { "system PATH" }
    Write-WebKnitStep -Level "OK" -Message "Python environment, backend packages, model SHA-256, and research artifacts verified ($pyVerLabel via $envTag)." -LogFilePath $Paths.LauncherLog

    # --------------------------------------------------------------------------
    # STEP 4: Node.js, npm, and frontend dependency checks
    # --------------------------------------------------------------------------
    $nodeCmd = Get-Command -Name "node.exe" -CommandType Application -ErrorAction SilentlyContinue
    if ($null -eq $nodeCmd) {
        Write-WebKnitStep -Level "ERROR" -Message "Node.js (node.exe) was not found on PATH. Install Node.js LTS (v20 or v22+)." -LogFilePath $Paths.LauncherLog
        Write-Host "        See docs\WINDOWS_SETUP_GUIDE.md for installation instructions." -ForegroundColor Yellow
        exit 1
    }
    $NodeExe = [string]$nodeCmd.Source

    $npmCmd = Get-Command -Name "npm.cmd" -CommandType Application -ErrorAction SilentlyContinue
    if ($null -eq $npmCmd) {
        Write-WebKnitStep -Level "ERROR" -Message "npm (npm.cmd) was not found on PATH. Reinstall Node.js LTS with npm included." -LogFilePath $Paths.LauncherLog
        exit 1
    }

    $prevEapNode = $ErrorActionPreference
    try {
        $ErrorActionPreference = "Continue"
        $nodeVersionRaw = (& $NodeExe --version 2>&1 | Select-Object -First 1).ToString().Trim()
        $npmVersionRaw = (& $npmCmd.Source --version 2>&1 | Select-Object -First 1).ToString().Trim()
    }
    finally {
        $ErrorActionPreference = $prevEapNode
    }
    if ($nodeVersionRaw -match "^v(\d+)\.(\d+)\.(\d+)") {
        $nodeMajor = [int]$Matches[1]
        # Matches verified frontend/node_modules/vite/package.json engines.node: ^18.0.0 || ^20.0.0 || >=22.0.0
        $nodeSupported = ($nodeMajor -eq 18) -or ($nodeMajor -eq 20) -or ($nodeMajor -ge 22)
        if (-not $nodeSupported) {
            Write-WebKnitStep -Level "ERROR" -Message "Unsupported Node.js version $nodeVersionRaw. Vite 6 requires Node.js 18.x, 20.x, or >= 22.0.0." -LogFilePath $Paths.LauncherLog
            exit 1
        }
    }
    else {
        Write-WebKnitStep -Level "ERROR" -Message "Unable to determine Node.js version from output: $nodeVersionRaw" -LogFilePath $Paths.LauncherLog
        exit 1
    }

    $FrontendDir = Join-Path $ProjectRoot "frontend"
    $NodeModulesDir = Join-Path $FrontendDir "node_modules"
    $ViteBinRel = "node_modules\vite\bin\vite.js"
    $ViteBinFull = Join-Path $FrontendDir $ViteBinRel

    if (-not (Test-Path -LiteralPath $NodeModulesDir) -or -not (Test-Path -LiteralPath $ViteBinFull)) {
        Write-WebKnitStep -Level "ERROR" -Message "Frontend dependencies are missing (frontend\node_modules or Vite not found)." -LogFilePath $Paths.LauncherLog
        Write-Host "        Install once with: Set-Location frontend; npm install" -ForegroundColor Yellow
        exit 1
    }

    $pkgJson = Read-WebKnitJsonFile -Path (Join-Path $FrontendDir "package.json")
    if ($null -eq $pkgJson -or $null -eq $pkgJson.scripts -or [string]::IsNullOrWhiteSpace([string]$pkgJson.scripts.dev)) {
        Write-WebKnitStep -Level "ERROR" -Message "frontend\package.json is missing a valid 'dev' script." -LogFilePath $Paths.LauncherLog
        exit 1
    }

    if ($Mode -eq "Production") {
        $distIndex = Join-Path (Join-Path $FrontendDir "dist") "index.html"
        if (-not (Test-Path -LiteralPath $distIndex)) {
            Write-WebKnitStep -Level "ERROR" -Message "Production preview mode requires an existing frontend build, but 'frontend\dist\index.html' was not found." -LogFilePath $Paths.LauncherLog
            Write-Host "        Build once with: Set-Location frontend; npm run build" -ForegroundColor Yellow
            exit 1
        }
        if ([string]::IsNullOrWhiteSpace([string]$pkgJson.scripts.preview)) {
            Write-WebKnitStep -Level "ERROR" -Message "frontend\package.json is missing a valid 'preview' script." -LogFilePath $Paths.LauncherLog
            exit 1
        }
    }

    Write-WebKnitStep -Level "OK" -Message "Node.js ($nodeVersionRaw), npm ($npmVersionRaw), and frontend dependencies verified." -LogFilePath $Paths.LauncherLog

    # --------------------------------------------------------------------------
    # STEP 5: Port availability checks (read-only; NEVER kill unknown apps)
    # --------------------------------------------------------------------------
    $bePortCheck = Test-WebKnitPortAvailable -Port $BackendPort -HostAddress $BackendHost
    if (-not $bePortCheck.Available) {
        $holder = if ($bePortCheck.ConflictingPid) { "PID $($bePortCheck.ConflictingPid) ($($bePortCheck.ConflictingProcessName))" } else { "another local application" }
        Write-WebKnitStep -Level "ERROR" -Message "Backend port $BackendPort on 127.0.0.1 is already in use by $holder. WebKnit will NOT terminate unrelated processes." -LogFilePath $Paths.LauncherLog
        Write-Host "        Close the conflicting application or start with -BackendPort <port>. See docs\TROUBLESHOOTING.md." -ForegroundColor Yellow
        exit 1
    }

    $fePortCheck = Test-WebKnitPortAvailable -Port $FrontendPort -HostAddress $FrontendHost
    if (-not $fePortCheck.Available) {
        $holder = if ($fePortCheck.ConflictingPid) { "PID $($fePortCheck.ConflictingPid) ($($fePortCheck.ConflictingProcessName))" } else { "another local application" }
        Write-WebKnitStep -Level "ERROR" -Message "Frontend port $FrontendPort on 127.0.0.1 is already in use by $holder. WebKnit will NOT terminate unrelated processes." -LogFilePath $Paths.LauncherLog
        Write-Host "        Close the conflicting application or inspect docs\TROUBLESHOOTING.md." -ForegroundColor Yellow
        exit 1
    }

    Write-WebKnitStep -Level "OK" -Message "Local loopback ports $BackendPort (backend) and $FrontendPort (frontend) are available." -LogFilePath $Paths.LauncherLog

    # Rotate service logs if oversized (>5 MB) before launching fresh processes
    Invoke-WebKnitAllLogRotations -Paths $Paths -IncludeServiceLogs

    # --------------------------------------------------------------------------
    # STEP 6: Start FastAPI backend on 127.0.0.1:$BackendPort
    # --------------------------------------------------------------------------
    Write-WebKnitStep -Level "INFO" -Message "Starting FastAPI backend on http://${BackendHost}:${BackendPort} ..." -LogFilePath $Paths.LauncherLog

    $beArgs = @("-m", "uvicorn", $BackendAppTarget, "--host", $BackendHost, "--port", "$BackendPort")
    $beProc = Start-WebKnitBackgroundProcess `
        -FilePath $PythonExe `
        -ArgumentList $beArgs `
        -WorkingDirectory $ProjectRoot `
        -StdOutPath $Paths.BackendLog `
        -StdErrPath $Paths.BackendErrorLog `
        -RuntimeDir $Paths.RuntimeDir

    $StartedBackendThisAttempt = $true
    Start-Sleep -Milliseconds 300

    $beSnap = Get-WebKnitProcessSnapshot -ProcessId $beProc.Id
    $beChildren = Get-WebKnitAllChildSnapshots -RootPid $beProc.Id
    $beChildRecords = @()
    foreach ($c in $beChildren) {
        $beChildRecords += [PSCustomObject]@{
            pid               = $c.pid
            process_name      = $c.process_name
            executable_path   = $c.executable_path
            start_time_utc    = $c.start_time_utc
            command_signature = $BackendAppTarget
        }
    }

    $beMeta = [PSCustomObject]@{
        schema_version    = "1.0"
        service           = "backend"
        mode              = $Mode
        pid               = [int]$beProc.Id
        process_name      = if ($null -ne $beSnap) { $beSnap.process_name } else { "python.exe" }
        executable_path   = if ($null -ne $beSnap) { $beSnap.executable_path } else { $PythonExe }
        start_time_utc    = if ($null -ne $beSnap) { $beSnap.start_time_utc } else { (Get-Date).ToUniversalTime().ToString("o") }
        command_signature = $BackendAppTarget
        child_processes   = $beChildRecords
        host              = $BackendHost
        port              = $BackendPort
        health_url        = $HealthUrl
        ready_url         = $ReadyUrl
        docs_url          = $ApiDocsUrl
        stdout_log        = $Paths.BackendLog
        stderr_log        = $Paths.BackendErrorLog
        project_root      = $ProjectRoot
        started_at_utc    = (Get-Date).ToUniversalTime().ToString("o")
    }
    Write-WebKnitJsonFile -Path $Paths.BackendPidFile -Data $beMeta
    Write-WebKnitStep -Level "OK" -Message "Backend process started (PID $($beProc.Id)). Waiting for health and readiness..." -LogFilePath $Paths.LauncherLog

    # --------------------------------------------------------------------------
    # STEP 7: Wait for Backend Liveness (/api/v1/health) & Readiness (/api/v1/ready)
    # --------------------------------------------------------------------------
    $beDeadline = (Get-Date).AddSeconds($BackendTimeoutSec)
    $beHealthPassed = $false
    $beReadyPassed = $false
    $beReadySummary = "Ready"
    $lastReadyDetail = ""

    while ((Get-Date) -lt $beDeadline) {
        try { $beProc.Refresh() } catch {}
        if ($beProc.HasExited) {
            Write-WebKnitStep -Level "ERROR" -Message "Backend process exited unexpectedly (exit code $($beProc.ExitCode)). See logs\backend-error.log." -LogFilePath $Paths.LauncherLog
            $tail = @(Get-WebKnitLogTail -Path $Paths.BackendErrorLog -Lines 8)
            if ($tail.Count -gt 0) {
                Write-Host "        Recent backend error log lines:" -ForegroundColor Yellow
                foreach ($line in $tail) { Write-Host ("          " + $line) -ForegroundColor DarkYellow }
            }
            Invoke-StartupRollback -Reason "backend exited early"
            exit 1
        }

        if (-not $beHealthPassed) {
            $hp = Invoke-WebKnitHttpProbe -Url $HealthUrl -TimeoutSec 2
            if ($hp.Reachable -and $hp.StatusCode -eq 200) {
                $beHealthPassed = $true
                Write-WebKnitStep -Level "OK" -Message "Backend application responding ($HealthUrl)." -LogFilePath $Paths.LauncherLog
            }
        }

        if ($beHealthPassed) {
            $rp = Invoke-WebKnitHttpProbe -Url $ReadyUrl -TimeoutSec 3
            if ($rp.Reachable -and $rp.StatusCode -eq 200) {
                $parsedReady = $null
                try { $parsedReady = $rp.Body | ConvertFrom-Json -ErrorAction Stop } catch {}
                if ($null -ne $parsedReady -and $parsedReady.ready -eq $true) {
                    $beReadyPassed = $true
                    $mlVer = ""
                    if ($null -ne $parsedReady.components -and $null -ne $parsedReady.components.ml_model) {
                        $mlVer = [string]$parsedReady.components.ml_model.version
                    }
                    $beReadySummary = if ($mlVer) { "Ready - model $mlVer" } else { "Ready" }
                    break
                }
            }
            elseif ($rp.Reachable -and $rp.StatusCode -eq 503) {
                $lastReadyDetail = $rp.Body
            }
        }

        Start-Sleep -Milliseconds 500
    }

    if (-not $beReadyPassed) {
        if (-not $beHealthPassed) {
            Write-WebKnitStep -Level "ERROR" -Message "Backend did not respond to $HealthUrl within ${BackendTimeoutSec}s. Check logs\backend-error.log." -LogFilePath $Paths.LauncherLog
        }
        else {
            Write-WebKnitStep -Level "ERROR" -Message "Backend responded to /health, but /api/v1/ready did not report ready within ${BackendTimeoutSec}s (model/registry/research artifact error). Check logs\backend-error.log." -LogFilePath $Paths.LauncherLog
            if ($lastReadyDetail) {
                Write-Host "        Readiness detail: $lastReadyDetail" -ForegroundColor Yellow
            }
        }
        $tail = @(Get-WebKnitLogTail -Path $Paths.BackendErrorLog -Lines 8)
        if ($tail.Count -gt 0) {
            Write-Host "        Recent backend error log lines:" -ForegroundColor Yellow
            foreach ($line in $tail) { Write-Host ("          " + $line) -ForegroundColor DarkYellow }
        }
        Invoke-StartupRollback -Reason "backend readiness timeout"
        exit 1
    }

    # Refresh backend child metadata now that Uvicorn worker is fully initialized
    $beChildrenReady = Get-WebKnitAllChildSnapshots -RootPid $beProc.Id
    $beChildRecordsReady = @()
    foreach ($c in $beChildrenReady) {
        $beChildRecordsReady += [PSCustomObject]@{
            pid               = $c.pid
            process_name      = $c.process_name
            executable_path   = $c.executable_path
            start_time_utc    = $c.start_time_utc
            command_signature = $BackendAppTarget
        }
    }
    $beMeta.child_processes = $beChildRecordsReady
    Write-WebKnitJsonFile -Path $Paths.BackendPidFile -Data $beMeta

    Write-WebKnitStep -Level "OK" -Message "Backend readiness verified ($beReadySummary)." -LogFilePath $Paths.LauncherLog

    # --------------------------------------------------------------------------
    # STEP 8: Start React/Vite frontend on 127.0.0.1:$FrontendPort
    # --------------------------------------------------------------------------
    $feModeLabel = if ($Mode -eq "Production") { "Production Preview" } else { "Development" }
    Write-WebKnitStep -Level "INFO" -Message "Starting React/Vite frontend ($feModeLabel) on http://${FrontendHost}:${FrontendPort} ..." -LogFilePath $Paths.LauncherLog

    if ($Mode -eq "Production") {
        $feArgs = @($ViteBinRel, "preview", "--host", $FrontendHost, "--port", "$FrontendPort", "--strictPort")
    }
    else {
        $feArgs = @($ViteBinRel, "--host", $FrontendHost, "--port", "$FrontendPort", "--strictPort")
    }
    if ($FrontendArgsOverride.Count -gt 0) {
        $feArgs = $feArgs + $FrontendArgsOverride
    }

    $feProc = Start-WebKnitBackgroundProcess `
        -FilePath $NodeExe `
        -ArgumentList $feArgs `
        -WorkingDirectory $FrontendDir `
        -StdOutPath $Paths.FrontendLog `
        -StdErrPath $Paths.FrontendErrorLog `
        -RuntimeDir $Paths.RuntimeDir

    $StartedFrontendThisAttempt = $true
    Start-Sleep -Milliseconds 300

    $feSnap = Get-WebKnitProcessSnapshot -ProcessId $feProc.Id
    $feChildren = Get-WebKnitAllChildSnapshots -RootPid $feProc.Id
    $feChildRecords = @()
    foreach ($c in $feChildren) {
        $feChildRecords += [PSCustomObject]@{
            pid               = $c.pid
            process_name      = $c.process_name
            executable_path   = $c.executable_path
            start_time_utc    = $c.start_time_utc
            command_signature = $ProjectRoot
        }
    }

    $feMeta = [PSCustomObject]@{
        schema_version    = "1.0"
        service           = "frontend"
        mode              = $Mode
        pid               = [int]$feProc.Id
        process_name      = if ($null -ne $feSnap) { $feSnap.process_name } else { "node.exe" }
        executable_path   = if ($null -ne $feSnap) { $feSnap.executable_path } else { $NodeExe }
        start_time_utc    = if ($null -ne $feSnap) { $feSnap.start_time_utc } else { (Get-Date).ToUniversalTime().ToString("o") }
        command_signature = "vite.js"
        child_processes   = $feChildRecords
        host              = $FrontendHost
        port              = $FrontendPort
        scanner_url       = $ScannerUrl
        research_url      = $ResearchUrl
        stdout_log        = $Paths.FrontendLog
        stderr_log        = $Paths.FrontendErrorLog
        project_root      = $ProjectRoot
        started_at_utc    = (Get-Date).ToUniversalTime().ToString("o")
    }
    Write-WebKnitJsonFile -Path $Paths.FrontendPidFile -Data $feMeta
    Write-WebKnitStep -Level "OK" -Message "Frontend process started (PID $($feProc.Id)). Waiting for readiness..." -LogFilePath $Paths.LauncherLog

    # --------------------------------------------------------------------------
    # STEP 9: Wait for Frontend readiness (/ and /research)
    # --------------------------------------------------------------------------
    $feDeadline = (Get-Date).AddSeconds($FrontendTimeoutSec)
    $feReadyPassed = $false

    while ((Get-Date) -lt $feDeadline) {
        try { $feProc.Refresh() } catch {}
        if ($feProc.HasExited) {
            Write-WebKnitStep -Level "ERROR" -Message "Frontend process exited unexpectedly (exit code $($feProc.ExitCode)). See logs\frontend-error.log." -LogFilePath $Paths.LauncherLog
            $tailErr = @(Get-WebKnitLogTail -Path $Paths.FrontendErrorLog -Lines 8)
            $tailOut = @(Get-WebKnitLogTail -Path $Paths.FrontendLog -Lines 6)
            if ($tailErr.Count -gt 0) {
                Write-Host "        Recent frontend error log lines:" -ForegroundColor Yellow
                foreach ($line in $tailErr) { Write-Host ("          " + $line) -ForegroundColor DarkYellow }
            }
            elseif ($tailOut.Count -gt 0) {
                Write-Host "        Recent frontend log lines:" -ForegroundColor Yellow
                foreach ($line in $tailOut) { Write-Host ("          " + $line) -ForegroundColor DarkYellow }
            }
            Invoke-StartupRollback -Reason "frontend exited early"
            exit 1
        }

        $rootProbe = Invoke-WebKnitHttpProbe -Url $ScannerUrl -TimeoutSec 2
        if ($rootProbe.Reachable -and $rootProbe.StatusCode -eq 200) {
            $resProbe = Invoke-WebKnitHttpProbe -Url $ResearchUrl -TimeoutSec 2
            if ($resProbe.Reachable -and $resProbe.StatusCode -eq 200) {
                $feReadyPassed = $true
                break
            }
        }

        Start-Sleep -Milliseconds 400
    }

    if (-not $feReadyPassed) {
        Write-WebKnitStep -Level "ERROR" -Message "Frontend did not respond on $ScannerUrl within ${FrontendTimeoutSec}s. Check logs\frontend-error.log." -LogFilePath $Paths.LauncherLog
        $tail = @(Get-WebKnitLogTail -Path $Paths.FrontendErrorLog -Lines 8)
        if ($tail.Count -gt 0) {
            Write-Host "        Recent frontend error log lines:" -ForegroundColor Yellow
            foreach ($line in $tail) { Write-Host ("          " + $line) -ForegroundColor DarkYellow }
        }
        Invoke-StartupRollback -Reason "frontend readiness timeout"
        exit 1
    }

    # Refresh frontend child metadata (e.g., esbuild helper spawned by Vite)
    $feChildrenReady = Get-WebKnitAllChildSnapshots -RootPid $feProc.Id
    $feChildRecordsReady = @()
    foreach ($c in $feChildrenReady) {
        $feChildRecordsReady += [PSCustomObject]@{
            pid               = $c.pid
            process_name      = $c.process_name
            executable_path   = $c.executable_path
            start_time_utc    = $c.start_time_utc
            command_signature = $ProjectRoot
        }
    }
    $feMeta.child_processes = $feChildRecordsReady
    Write-WebKnitJsonFile -Path $Paths.FrontendPidFile -Data $feMeta

    Write-WebKnitStep -Level "OK" -Message "Frontend readiness verified ($ScannerUrl and $ResearchUrl)." -LogFilePath $Paths.LauncherLog

    # --------------------------------------------------------------------------
    # STEP 10: Write runtime status, print summary, and open browser
    # --------------------------------------------------------------------------
    $statusObj = [PSCustomObject]@{
        schema_version  = "1.0"
        status          = "running"
        mode            = $Mode
        project_root    = $ProjectRoot
        started_at_utc  = (Get-Date).ToUniversalTime().ToString("o")
        backend_pid     = [int]$beProc.Id
        frontend_pid    = [int]$feProc.Id
        backend_url     = "http://${BackendHost}:${BackendPort}"
        scanner_url     = $ScannerUrl
        research_url    = $ResearchUrl
        api_docs_url    = $ApiDocsUrl
        logs_directory  = $Paths.LogsDir
    }
    Write-WebKnitJsonFile -Path $Paths.StatusFile -Data $statusObj

    Show-WebKnitReadyBanner `
        -RunMode $feModeLabel `
        -BackendDetail $beReadySummary `
        -ScannerLink $ScannerUrl `
        -ResearchLink $ResearchUrl `
        -DocsLink $ApiDocsUrl `
        -LogsPath $Paths.LogsDir

    if (-not $NoBrowser) {
        Open-WebKnitBrowser -Url $ScannerUrl -LogFilePath $Paths.LauncherLog
    }

    Write-WebKnitLog -LogFilePath $Paths.LauncherLog -Level "OK" -Message "WebKnit startup completed successfully."
    exit 0
}
catch {
    $errMsg = $_.Exception.Message
    Write-WebKnitStep -Level "ERROR" -Message "Unexpected startup error: $errMsg" -LogFilePath $Paths.LauncherLog
    if ($StartedBackendThisAttempt -or $StartedFrontendThisAttempt) {
        Invoke-StartupRollback -Reason "unhandled startup exception"
    }
    exit 1
}
finally {
    if ($LockAcquired) {
        Release-WebKnitStartupLock -Paths $Paths
    }
}
