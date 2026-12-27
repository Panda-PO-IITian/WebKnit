<#
.SYNOPSIS
    Stops WebKnit (only verified WebKnit-owned backend and frontend processes).

.DESCRIPTION
    Primary shutdown controller for WebKnit (Block 11).
    Compatible with Windows PowerShell 5.1.
    Validates recorded process IDs, start times, executable paths, and command
    signatures before stopping any process tree. Never terminates unrelated
    Python, Node.js, PowerShell, browser, or port-sharing applications.
    Safe to run multiple times; preserves logs under logs\ for troubleshooting.

.EXAMPLE
    .\stop.ps1
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ProjectRoot = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($ProjectRoot)) {
    $ProjectRoot = (Get-Location).Path
}

$CommonScript = Join-Path (Join-Path $ProjectRoot "scripts") "launcher_common.ps1"
if (-not (Test-Path -LiteralPath $CommonScript)) {
    Write-Host "[ERROR] Could not locate required launcher helper: $CommonScript" -ForegroundColor Red
    exit 1
}
. $CommonScript

$Paths = Get-WebKnitPaths -ProjectRoot $ProjectRoot
Initialize-WebKnitDirectories -Paths $Paths
Invoke-WebKnitAllLogRotations -Paths $Paths

Write-Host ""
Write-Host "Stopping WebKnit..." -ForegroundColor Cyan
Write-WebKnitLog -LogFilePath $Paths.LauncherLog -Level "INFO" -Message "Shutdown requested."

$hadAnyTrackedFile = (Test-Path -LiteralPath $Paths.FrontendPidFile) -or (Test-Path -LiteralPath $Paths.BackendPidFile) -or (Test-Path -LiteralPath $Paths.StatusFile)

if (-not $hadAnyTrackedFile) {
    Write-WebKnitStep -Level "INFO" -Message "WebKnit is already stopped (no active runtime PID files found)." -LogFilePath $Paths.LauncherLog
    Write-Host ""
    Write-Host "========================================" -ForegroundColor Cyan
    Write-Host "         WEBKNIT SHUTDOWN" -ForegroundColor Cyan
    Write-Host "========================================" -ForegroundColor Cyan
    Write-Host "Status  : ALREADY STOPPED" -ForegroundColor Green
    Write-Host ("Logs    : {0} (preserved)" -f $Paths.LogsDir) -ForegroundColor Gray
    Write-Host "========================================" -ForegroundColor Cyan
    Write-Host ""
    exit 0
}

# Stop Frontend first, then Backend
$feResult = Stop-WebKnitManagedService -ServiceName "Frontend" -PidFilePath $Paths.FrontendPidFile -LogFilePath $Paths.LauncherLog
$beResult = Stop-WebKnitManagedService -ServiceName "Backend" -PidFilePath $Paths.BackendPidFile -LogFilePath $Paths.LauncherLog

foreach ($res in @($feResult, $beResult)) {
    switch ($res.Outcome) {
        "Stopped" {
            Write-WebKnitStep -Level "OK" -Message $res.Message -LogFilePath $Paths.LauncherLog
        }
        "NotTracked" {
            Write-WebKnitStep -Level "INFO" -Message $res.Message -LogFilePath $Paths.LauncherLog
        }
        "StaleCleaned" {
            Write-WebKnitStep -Level "WARN" -Message $res.Message -LogFilePath $Paths.LauncherLog
        }
        "OwnershipMismatch" {
            Write-WebKnitStep -Level "WARN" -Message $res.Message -LogFilePath $Paths.LauncherLog
        }
        "StopFailed" {
            Write-WebKnitStep -Level "ERROR" -Message $res.Message -LogFilePath $Paths.LauncherLog
        }
    }
}

$hasFailure = ($feResult.Outcome -eq "StopFailed") -or ($beResult.Outcome -eq "StopFailed")
$hasMismatch = ($feResult.Outcome -eq "OwnershipMismatch") -or ($beResult.Outcome -eq "OwnershipMismatch")

if (-not $hasFailure) {
    if (Test-Path -LiteralPath $Paths.StatusFile) {
        Remove-Item -LiteralPath $Paths.StatusFile -Force -ErrorAction SilentlyContinue
    }
    # Clean stale lock file only if its owner is no longer running
    if (Test-Path -LiteralPath $Paths.LockFile) {
        $lockMeta = Read-WebKnitJsonFile -Path $Paths.LockFile
        $lockAlive = $false
        if ($null -ne $lockMeta -and $null -ne $lockMeta.pid) {
            $lc = Test-WebKnitProcessOwnership -Record $lockMeta
            if ($lc.Status -eq "VerifiedOwned") {
                $lockAlive = $true
            }
        }
        if (-not $lockAlive) {
            Remove-Item -LiteralPath $Paths.LockFile -Force -ErrorAction SilentlyContinue
        }
    }
}

function Format-StopOutcome {
    param([string]$Outcome)
    switch ($Outcome) {
        "Stopped"           { return "STOPPED" }
        "NotTracked"        { return "ALREADY STOPPED" }
        "StaleCleaned"      { return "ALREADY STOPPED (stale metadata cleaned)" }
        "OwnershipMismatch" { return "UNVERIFIED PID LEFT UNTOUCHED (stale metadata cleaned)" }
        "StopFailed"        { return "FAILED TO STOP" }
        default             { return $Outcome }
    }
}

Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "         WEBKNIT SHUTDOWN" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ("Frontend: {0}" -f (Format-StopOutcome -Outcome $feResult.Outcome)) -ForegroundColor $(if ($feResult.Outcome -eq "StopFailed") { "Red" } elseif ($feResult.Outcome -eq "OwnershipMismatch") { "Yellow" } else { "Green" })
Write-Host ("Backend : {0}" -f (Format-StopOutcome -Outcome $beResult.Outcome)) -ForegroundColor $(if ($beResult.Outcome -eq "StopFailed") { "Red" } elseif ($beResult.Outcome -eq "OwnershipMismatch") { "Yellow" } else { "Green" })
Write-Host ("Logs    : {0} (preserved)" -f $Paths.LogsDir) -ForegroundColor Gray
if ($hasMismatch) {
    Write-Host ""
    Write-Host "Note: One or more recorded PIDs could not be verified as WebKnit-owned" -ForegroundColor Yellow
    Write-Host "and were deliberately left untouched for safety." -ForegroundColor Yellow
}
Write-Host "========================================" -ForegroundColor Cyan
Write-Host ""

if ($hasFailure) {
    Write-WebKnitLog -LogFilePath $Paths.LauncherLog -Level "ERROR" -Message "Shutdown completed with errors."
    exit 1
}

Write-WebKnitLog -LogFilePath $Paths.LauncherLog -Level "OK" -Message "Shutdown completed cleanly."
exit 0
