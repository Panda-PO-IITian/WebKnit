# ==============================================================================
# WebKnit -- Shared Windows PowerShell 5.1 Launcher Helpers (Block 11)
# ==============================================================================
# Dot-sourced by root start.ps1 and stop.ps1.
# Strictly compatible with Windows PowerShell 5.1 (no PS7-only syntax).
# Never logs secrets, API keys, tokens, or raw scanned URLs.
# ==============================================================================

Set-StrictMode -Version Latest

$script:WEBKNIT_MAX_LOG_BYTES = 5242880  # 5 MB safe single-backup rotation threshold

function Get-WebKnitPaths {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ProjectRoot
    )

    $resolvedRoot = (Resolve-Path -LiteralPath $ProjectRoot).Path
    $runtimeDir = Join-Path (Join-Path $resolvedRoot ".webknit") "runtime"
    $logsDir = Join-Path $resolvedRoot "logs"

    return [PSCustomObject]@{
        ProjectRoot     = $resolvedRoot
        RuntimeDir      = $runtimeDir
        LogsDir         = $logsDir
        BackendPidFile  = Join-Path $runtimeDir "backend.pid.json"
        FrontendPidFile = Join-Path $runtimeDir "frontend.pid.json"
        StatusFile      = Join-Path $runtimeDir "status.json"
        LockFile        = Join-Path $runtimeDir "startup.lock"
        BackendLog      = Join-Path $logsDir "backend.log"
        BackendErrorLog = Join-Path $logsDir "backend-error.log"
        FrontendLog     = Join-Path $logsDir "frontend.log"
        FrontendErrorLog = Join-Path $logsDir "frontend-error.log"
        LauncherLog     = Join-Path $logsDir "launcher.log"
    }
}

function Initialize-WebKnitDirectories {
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$Paths
    )

    if (-not (Test-Path -LiteralPath $Paths.RuntimeDir)) {
        New-Item -ItemType Directory -Force -Path $Paths.RuntimeDir | Out-Null
    }
    if (-not (Test-Path -LiteralPath $Paths.LogsDir)) {
        New-Item -ItemType Directory -Force -Path $Paths.LogsDir | Out-Null
    }
}

function Invoke-WebKnitLogRotation {
    param(
        [Parameter(Mandatory = $true)]
        [string]$LogFilePath,
        [int64]$MaxBytes = $script:WEBKNIT_MAX_LOG_BYTES
    )

    if (-not (Test-Path -LiteralPath $LogFilePath)) {
        return
    }

    try {
        $info = Get-Item -LiteralPath $LogFilePath -ErrorAction Stop
        if ($info.Length -lt $MaxBytes) {
            return
        }
        $backupPath = "$LogFilePath.1"
        if (Test-Path -LiteralPath $backupPath) {
            Remove-Item -LiteralPath $backupPath -Force -ErrorAction SilentlyContinue
        }
        Move-Item -LiteralPath $LogFilePath -Destination $backupPath -Force -ErrorAction Stop
    }
    catch {
        # If the log file is currently held open by another handle, leave it untouched.
    }
}

function Invoke-WebKnitAllLogRotations {
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$Paths,
        [switch]$IncludeServiceLogs
    )

    Invoke-WebKnitLogRotation -LogFilePath $Paths.LauncherLog
    if ($IncludeServiceLogs) {
        Invoke-WebKnitLogRotation -LogFilePath $Paths.BackendLog
        Invoke-WebKnitLogRotation -LogFilePath $Paths.BackendErrorLog
        Invoke-WebKnitLogRotation -LogFilePath $Paths.FrontendLog
        Invoke-WebKnitLogRotation -LogFilePath $Paths.FrontendErrorLog
    }
}

function Write-WebKnitLog {
    param(
        [Parameter(Mandatory = $true)]
        [string]$LogFilePath,
        [ValidateSet("INFO", "OK", "WARN", "ERROR")]
        [string]$Level = "INFO",
        [Parameter(Mandatory = $true)]
        [string]$Message
    )

    $timestamp = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    $safeMessage = ($Message -replace "[\r\n]+", " ").Trim()
    $line = "$timestamp | $Level | $safeMessage"

    try {
        $parent = Split-Path -Path $LogFilePath -Parent
        if ($parent -and -not (Test-Path -LiteralPath $parent)) {
            New-Item -ItemType Directory -Force -Path $parent | Out-Null
        }
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        $writer = New-Object System.IO.StreamWriter($LogFilePath, $true, $utf8NoBom)
        try {
            $writer.WriteLine($line)
        }
        finally {
            $writer.Dispose()
        }
    }
    catch {
        # Logging errors must never crash startup/shutdown flow.
    }
}

function Write-WebKnitStep {
    param(
        [ValidateSet("INFO", "OK", "WARN", "ERROR")]
        [string]$Level = "INFO",
        [Parameter(Mandatory = $true)]
        [string]$Message,
        [string]$LogFilePath = ""
    )

    $prefix = "[$Level]"
    $color = "Gray"
    switch ($Level) {
        "INFO"  { $color = "Cyan" }
        "OK"    { $color = "Green" }
        "WARN"  { $color = "Yellow" }
        "ERROR" { $color = "Red" }
    }

    Write-Host ("{0,-7} {1}" -f $prefix, $Message) -ForegroundColor $color
    if ($LogFilePath) {
        Write-WebKnitLog -LogFilePath $LogFilePath -Level $Level -Message $Message
    }
}

function Write-WebKnitJsonFile {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,
        [Parameter(Mandatory = $true)]
        [object]$Data
    )

    $parent = Split-Path -Path $Path -Parent
    if ($parent -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
    }

    $json = $Data | ConvertTo-Json -Depth 8
    $tempPath = "$Path.tmp.$PID"
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($tempPath, $json, $utf8NoBom)
    Move-Item -LiteralPath $tempPath -Destination $Path -Force
}

function Read-WebKnitJsonFile {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        return $null
    }

    try {
        $raw = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 -ErrorAction Stop
        if ([string]::IsNullOrWhiteSpace($raw)) {
            return $null
        }
        return ($raw | ConvertFrom-Json -ErrorAction Stop)
    }
    catch {
        return $null
    }
}

function Get-WebKnitProcessSnapshot {
    param(
        [Parameter(Mandatory = $true)]
        [int]$ProcessId
    )

    if ($ProcessId -le 0) {
        return $null
    }

    $cim = $null
    try {
        $cim = Get-CimInstance -ClassName Win32_Process -Filter ("ProcessId = {0}" -f $ProcessId) -ErrorAction Stop
    }
    catch {
        $cim = $null
    }

    if ($null -eq $cim) {
        return $null
    }

    $startUtc = ""
    if ($null -ne $cim.CreationDate) {
        try {
            $startUtc = ([datetime]$cim.CreationDate).ToUniversalTime().ToString("o")
        }
        catch {
            $startUtc = ""
        }
    }
    if (-not $startUtc) {
        try {
            $procObj = Get-Process -Id $ProcessId -ErrorAction Stop
            $startUtc = $procObj.StartTime.ToUniversalTime().ToString("o")
        }
        catch {
            $startUtc = ""
        }
    }

    $exePath = ""
    if ($null -ne $cim.ExecutablePath) {
        $exePath = [string]$cim.ExecutablePath
    }
    $cmdLine = ""
    if ($null -ne $cim.CommandLine) {
        $cmdLine = [string]$cim.CommandLine
    }

    return [PSCustomObject]@{
        pid             = [int]$cim.ProcessId
        parent_pid      = [int]$cim.ParentProcessId
        process_name    = [string]$cim.Name
        executable_path = $exePath
        command_line    = $cmdLine
        start_time_utc  = $startUtc
    }
}

function Get-WebKnitAllChildSnapshots {
    param(
        [Parameter(Mandatory = $true)]
        [int]$RootPid
    )

    $results = @()
    $allProcs = @()
    try {
        $allProcs = @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)
    }
    catch {
        return @()
    }

    $queue = New-Object System.Collections.Queue
    $visited = New-Object "System.Collections.Generic.HashSet[int]"
    [void]$visited.Add($RootPid)
    $queue.Enqueue($RootPid)

    while ($queue.Count -gt 0) {
        $current = [int]$queue.Dequeue()
        foreach ($p in $allProcs) {
            if ([int]$p.ParentProcessId -eq $current) {
                $childPid = [int]$p.ProcessId
                if ($visited.Add($childPid)) {
                    $snap = Get-WebKnitProcessSnapshot -ProcessId $childPid
                    if ($null -ne $snap -and (-not $snap.process_name.Equals("conhost.exe", [System.StringComparison]::OrdinalIgnoreCase))) {
                        $results += $snap
                    }
                    $queue.Enqueue($childPid)
                }
            }
        }
    }

    return $results
}

function Get-WebKnitDescendantPidsBottomUp {
    param(
        [Parameter(Mandatory = $true)]
        [int]$RootPid
    )

    $allProcs = @()
    try {
        $allProcs = @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)
    }
    catch {
        return @($RootPid)
    }

    $childrenByParent = @{}
    foreach ($p in $allProcs) {
        if ([string]$p.Name -and ([string]$p.Name).Equals("conhost.exe", [System.StringComparison]::OrdinalIgnoreCase)) {
            continue
        }
        $ppid = [int]$p.ParentProcessId
        if (-not $childrenByParent.ContainsKey($ppid)) {
            $childrenByParent[$ppid] = New-Object System.Collections.ArrayList
        }
        [void]$childrenByParent[$ppid].Add([int]$p.ProcessId)
    }

    $ordered = New-Object System.Collections.ArrayList
    $visited = New-Object "System.Collections.Generic.HashSet[int]"

    function Visit-Tree {
        param([int]$NodePid)
        if (-not $visited.Add($NodePid)) {
            return
        }
        if ($childrenByParent.ContainsKey($NodePid)) {
            foreach ($child in $childrenByParent[$NodePid]) {
                Visit-Tree -NodePid ([int]$child)
            }
        }
        [void]$ordered.Add($NodePid)
    }

    Visit-Tree -NodePid $RootPid
    return @($ordered.ToArray())
}

function Test-WebKnitProcessOwnership {
    param(
        [Parameter(Mandatory = $true)]
        [object]$Record
    )

    if ($null -eq $Record -or $null -eq $Record.pid) {
        return [PSCustomObject]@{
            Status = "InvalidMetadata"
            Pid    = 0
            Reason = "Recorded process metadata is missing a valid PID."
            Live   = $null
        }
    }

    $targetPid = [int]$Record.pid
    $live = Get-WebKnitProcessSnapshot -ProcessId $targetPid
    if ($null -eq $live) {
        return [PSCustomObject]@{
            Status = "NotRunning"
            Pid    = $targetPid
            Reason = "Process PID $targetPid is not currently running (stale metadata)."
            Live   = $null
        }
    }

    # 1. Start-time verification (protects against Windows PID reuse)
    $recStartStr = [string]$Record.start_time_utc
    if ([string]::IsNullOrWhiteSpace($recStartStr) -or [string]::IsNullOrWhiteSpace($live.start_time_utc)) {
        return [PSCustomObject]@{
            Status = "OwnershipMismatch"
            Pid    = $targetPid
            Reason = "Cannot verify process start time for PID $targetPid; leaving untouched."
            Live   = $live
        }
    }

    try {
        $recTime = [datetime]::Parse($recStartStr).ToUniversalTime()
        $liveTime = [datetime]::Parse($live.start_time_utc).ToUniversalTime()
        $diffSec = [Math]::Abs(($liveTime - $recTime).TotalSeconds)
        if ($diffSec -gt 3.0) {
            return [PSCustomObject]@{
                Status = "OwnershipMismatch"
                Pid    = $targetPid
                Reason = ("PID {0} start time mismatch ({1:F1}s delta) -- likely Windows PID reuse; leaving untouched." -f $targetPid, $diffSec)
                Live   = $live
            }
        }
    }
    catch {
        return [PSCustomObject]@{
            Status = "OwnershipMismatch"
            Pid    = $targetPid
            Reason = "Invalid start time timestamp in metadata for PID $targetPid; leaving untouched."
            Live   = $live
        }
    }

    # 2. Executable identity verification
    $recExe = [string]$Record.executable_path
    $recName = [string]$Record.process_name
    if (-not [string]::IsNullOrWhiteSpace($recExe) -and -not [string]::IsNullOrWhiteSpace($live.executable_path)) {
        $exactExeMatch = $live.executable_path.Equals($recExe, [System.StringComparison]::OrdinalIgnoreCase)
        $nameMatch = $live.process_name.Equals($recName, [System.StringComparison]::OrdinalIgnoreCase)
        if (-not $exactExeMatch -and -not $nameMatch) {
            return [PSCustomObject]@{
                Status = "OwnershipMismatch"
                Pid    = $targetPid
                Reason = ("PID {0} executable mismatch (expected '{1}', found '{2}'); leaving untouched." -f $targetPid, $recExe, $live.executable_path)
                Live   = $live
            }
        }
    }
    elseif (-not [string]::IsNullOrWhiteSpace($recName)) {
        if (-not $live.process_name.Equals($recName, [System.StringComparison]::OrdinalIgnoreCase)) {
            return [PSCustomObject]@{
                Status = "OwnershipMismatch"
                Pid    = $targetPid
                Reason = ("PID {0} process name mismatch (expected '{1}', found '{2}'); leaving untouched." -f $targetPid, $recName, $live.process_name)
                Live   = $live
            }
        }
    }

    # 3. Command-line signature verification
    $recSig = ""
    if ($Record.PSObject.Properties.Match("command_signature").Count -gt 0 -and $null -ne $Record.command_signature) {
        $recSig = [string]$Record.command_signature
    }
    if (-not [string]::IsNullOrWhiteSpace($recSig)) {
        if ([string]::IsNullOrWhiteSpace($live.command_line)) {
            return [PSCustomObject]@{
                Status = "OwnershipMismatch"
                Pid    = $targetPid
                Reason = "Cannot inspect command line for PID $targetPid; refusing to assume ownership."
                Live   = $live
            }
        }
        if ($live.command_line.IndexOf($recSig, [System.StringComparison]::OrdinalIgnoreCase) -lt 0) {
            return [PSCustomObject]@{
                Status = "OwnershipMismatch"
                Pid    = $targetPid
                Reason = ("PID {0} command line does not contain expected WebKnit signature '{1}'; leaving untouched." -f $targetPid, $recSig)
                Live   = $live
            }
        }
    }

    return [PSCustomObject]@{
        Status = "VerifiedOwned"
        Pid    = $targetPid
        Reason = "Ownership verified (PID, start time, executable, and command signature match)."
        Live   = $live
    }
}

function Stop-WebKnitVerifiedPidList {
    param(
        [Parameter(Mandatory = $true)]
        [int[]]$Pids,
        [int]$GracefulWaitMs = 1500,
        [int]$ForceWaitMs = 5000
    )

    $stopped = @()
    $alreadyGone = @()
    $failed = @()

    # Step 1: Attempt graceful CloseMainWindow on any process with a main window handle
    foreach ($p in $Pids) {
        $proc = Get-Process -Id $p -ErrorAction SilentlyContinue
        if ($null -eq $proc) {
            continue
        }
        try {
            if ($proc.MainWindowHandle -ne [IntPtr]::Zero) {
                [void]$proc.CloseMainWindow()
            }
        }
        catch {
            # Ignore graceful window-close errors for hidden console apps.
        }
    }

    $deadlineGrace = (Get-Date).AddMilliseconds($GracefulWaitMs)
    while ((Get-Date) -lt $deadlineGrace) {
        $stillAlive = $false
        foreach ($p in $Pids) {
            if ($null -ne (Get-Process -Id $p -ErrorAction SilentlyContinue)) {
                $stillAlive = $true
                break
            }
        }
        if (-not $stillAlive) {
            break
        }
        Start-Sleep -Milliseconds 150
    }

    # Step 2: Terminate remaining verified WebKnit-owned processes (children-first order)
    foreach ($p in $Pids) {
        $proc = Get-Process -Id $p -ErrorAction SilentlyContinue
        if ($null -eq $proc) {
            $alreadyGone += $p
            continue
        }
        try {
            Stop-Process -Id $p -Force -ErrorAction Stop
        }
        catch {
            # May have exited concurrently between check and Stop-Process.
        }
    }

    $deadlineForce = (Get-Date).AddMilliseconds($ForceWaitMs)
    while ((Get-Date) -lt $deadlineForce) {
        $anyAlive = $false
        foreach ($p in $Pids) {
            if ($null -ne (Get-Process -Id $p -ErrorAction SilentlyContinue)) {
                $anyAlive = $true
                break
            }
        }
        if (-not $anyAlive) {
            break
        }
        Start-Sleep -Milliseconds 150
    }

    foreach ($p in $Pids) {
        if ($null -ne (Get-Process -Id $p -ErrorAction SilentlyContinue)) {
            $failed += $p
        }
        elseif ($alreadyGone -notcontains $p) {
            $stopped += $p
        }
    }

    return [PSCustomObject]@{
        Stopped     = $stopped
        AlreadyGone = $alreadyGone
        Failed      = $failed
    }
}

function Stop-WebKnitManagedService {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ServiceName,
        [Parameter(Mandatory = $true)]
        [string]$PidFilePath,
        [string]$LogFilePath = ""
    )

    if (-not (Test-Path -LiteralPath $PidFilePath)) {
        return [PSCustomObject]@{
            ServiceName       = $ServiceName
            Outcome           = "NotTracked"
            Message           = "$ServiceName is not running (no runtime PID metadata found)."
            StoppedPids       = @()
            UntouchedPids     = @()
            RemovedStaleFile  = $false
        }
    }

    $meta = Read-WebKnitJsonFile -Path $PidFilePath
    if ($null -eq $meta) {
        Remove-Item -LiteralPath $PidFilePath -Force -ErrorAction SilentlyContinue
        return [PSCustomObject]@{
            ServiceName      = $ServiceName
            Outcome          = "StaleCleaned"
            Message          = "$ServiceName PID metadata file was unreadable/corrupt and has been safely removed."
            StoppedPids      = @()
            UntouchedPids    = @()
            RemovedStaleFile = $true
        }
    }

    $verifiedSet = New-Object "System.Collections.Generic.List[int]"
    $seen = New-Object "System.Collections.Generic.HashSet[int]"
    $untouched = @()
    $mismatchNotes = @()

    # Check root process ownership
    $rootCheck = Test-WebKnitProcessOwnership -Record $meta
    if ($rootCheck.Status -eq "VerifiedOwned") {
        $treePids = Get-WebKnitDescendantPidsBottomUp -RootPid ([int]$meta.pid)
        foreach ($tp in $treePids) {
            if ($seen.Add([int]$tp)) {
                [void]$verifiedSet.Add([int]$tp)
            }
        }
    }
    elseif ($rootCheck.Status -eq "OwnershipMismatch") {
        $untouched += [int]$meta.pid
        $mismatchNotes += $rootCheck.Reason
    }

    # Check any recorded child processes (protects against orphaned uvicorn/esbuild child when shim exited)
    if ($meta.PSObject.Properties.Match("child_processes").Count -gt 0 -and $null -ne $meta.child_processes) {
        foreach ($childRec in @($meta.child_processes)) {
            if ($null -eq $childRec -or $null -eq $childRec.pid) {
                continue
            }
            $childPid = [int]$childRec.pid
            if ($seen.Contains($childPid)) {
                continue
            }
            $childCheck = Test-WebKnitProcessOwnership -Record $childRec
            if ($childCheck.Status -eq "VerifiedOwned") {
                $childTree = Get-WebKnitDescendantPidsBottomUp -RootPid $childPid
                foreach ($ctp in $childTree) {
                    if ($seen.Add([int]$ctp)) {
                        [void]$verifiedSet.Add([int]$ctp)
                    }
                }
            }
            elseif ($childCheck.Status -eq "OwnershipMismatch") {
                $untouched += $childPid
                $mismatchNotes += $childCheck.Reason
            }
        }
    }

    if ($verifiedSet.Count -eq 0) {
        # No live WebKnit-owned process exists; clean up stale PID file safely.
        Remove-Item -LiteralPath $PidFilePath -Force -ErrorAction SilentlyContinue
        if ($untouched.Count -gt 0) {
            $detail = ($mismatchNotes -join " ")
            if ($LogFilePath) {
                Write-WebKnitLog -LogFilePath $LogFilePath -Level "WARN" -Message "$ServiceName ownership mismatch: $detail"
            }
            return [PSCustomObject]@{
                ServiceName      = $ServiceName
                Outcome          = "OwnershipMismatch"
                Message          = "$ServiceName PID metadata referenced an unverified or reused process (left untouched). Stale metadata file was cleared. Detail: $detail"
                StoppedPids      = @()
                UntouchedPids    = $untouched
                RemovedStaleFile = $true
            }
        }
        return [PSCustomObject]@{
            ServiceName      = $ServiceName
            Outcome          = "StaleCleaned"
            Message          = "$ServiceName was already stopped (stale PID $($meta.pid) cleaned up)."
            StoppedPids      = @()
            UntouchedPids    = @()
            RemovedStaleFile = $true
        }
    }

    $stopResult = Stop-WebKnitVerifiedPidList -Pids $verifiedSet.ToArray()
    if ($stopResult.Failed.Count -gt 0) {
        $failedStr = ($stopResult.Failed -join ", ")
        if ($LogFilePath) {
            Write-WebKnitLog -LogFilePath $LogFilePath -Level "ERROR" -Message "$ServiceName failed to stop verified PID(s): $failedStr"
        }
        return [PSCustomObject]@{
            ServiceName      = $ServiceName
            Outcome          = "StopFailed"
            Message          = "$ServiceName could not stop verified PID(s): $failedStr."
            StoppedPids      = @($stopResult.Stopped)
            UntouchedPids    = $untouched
            RemovedStaleFile = $false
        }
    }

    Remove-Item -LiteralPath $PidFilePath -Force -ErrorAction SilentlyContinue
    $allStopped = @($stopResult.Stopped) + @($stopResult.AlreadyGone)
    $pidSummary = ($allStopped -join ", ")
    if ($LogFilePath) {
        Write-WebKnitLog -LogFilePath $LogFilePath -Level "OK" -Message "$ServiceName stopped cleanly (verified PID tree: $pidSummary)"
    }
    return [PSCustomObject]@{
        ServiceName      = $ServiceName
        Outcome          = "Stopped"
        Message          = "$ServiceName stopped cleanly (PID tree: $pidSummary)."
        StoppedPids      = $allStopped
        UntouchedPids    = $untouched
        RemovedStaleFile = $true
    }
}

function Test-WebKnitPortAvailable {
    param(
        [Parameter(Mandatory = $true)]
        [int]$Port,
        [string]$HostAddress = "127.0.0.1"
    )

    $conflictPid = $null
    $conflictName = ""

    # Read-only inspection of any active TCP listener on this port (IPv4 loopback, 0.0.0.0, or IPv6)
    try {
        $conns = @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)
        if ($conns.Count -gt 0) {
            $first = $conns[0]
            $conflictPid = [int]$first.OwningProcess
            $pObj = Get-Process -Id $conflictPid -ErrorAction SilentlyContinue
            if ($null -ne $pObj) {
                $conflictName = [string]$pObj.ProcessName
            }
            return [PSCustomObject]@{
                Available              = $false
                Port                   = $Port
                ConflictingPid         = $conflictPid
                ConflictingProcessName = $conflictName
            }
        }
    }
    catch {
        # Fall back to socket bind check below.
    }

    # Direct bind test on 127.0.0.1
    $listener = $null
    try {
        $ip = [System.Net.IPAddress]::Parse($HostAddress)
        $listener = New-Object System.Net.Sockets.TcpListener($ip, $Port)
        $listener.Start()
        return [PSCustomObject]@{
            Available              = $true
            Port                   = $Port
            ConflictingPid         = $null
            ConflictingProcessName = ""
        }
    }
    catch {
        return [PSCustomObject]@{
            Available              = $false
            Port                   = $Port
            ConflictingPid         = $conflictPid
            ConflictingProcessName = $conflictName
        }
    }
    finally {
        if ($null -ne $listener) {
            try { $listener.Stop() } catch {}
        }
    }
}

function Invoke-WebKnitHttpProbe {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Url,
        [int]$TimeoutSec = 3
    )

    $response = $null
    try {
        $req = [System.Net.HttpWebRequest]::Create($Url)
        $req.Method = "GET"
        $req.Timeout = $TimeoutSec * 1000
        $req.ReadWriteTimeout = $TimeoutSec * 1000
        $req.AllowAutoRedirect = $true
        $req.Proxy = $null
        $req.UserAgent = "WebKnit-Launcher/1.0"

        $response = [System.Net.HttpWebResponse]$req.GetResponse()
        $statusCode = [int]$response.StatusCode
        $bodyText = ""
        $stream = $response.GetResponseStream()
        if ($null -ne $stream) {
            $reader = New-Object System.IO.StreamReader($stream)
            try {
                $bodyText = $reader.ReadToEnd()
            }
            finally {
                $reader.Dispose()
            }
        }
        return [PSCustomObject]@{
            Reachable  = $true
            StatusCode = $statusCode
            Body       = $bodyText
            Error      = ""
        }
    }
    catch [System.Net.WebException] {
        $ex = $_.Exception
        if ($null -ne $ex.Response) {
            $httpResp = $ex.Response
            $code = 0
            try { $code = [int]$httpResp.StatusCode } catch {}
            $bodyText = ""
            try {
                $stream = $httpResp.GetResponseStream()
                if ($null -ne $stream) {
                    $reader = New-Object System.IO.StreamReader($stream)
                    try {
                        $bodyText = $reader.ReadToEnd()
                    }
                    finally {
                        $reader.Dispose()
                    }
                }
            }
            catch {}
            try { $httpResp.Close() } catch {}
            return [PSCustomObject]@{
                Reachable  = $true
                StatusCode = $code
                Body       = $bodyText
                Error      = $ex.Message
            }
        }
        return [PSCustomObject]@{
            Reachable  = $false
            StatusCode = 0
            Body       = ""
            Error      = $ex.Message
        }
    }
    catch {
        return [PSCustomObject]@{
            Reachable  = $false
            StatusCode = 0
            Body       = ""
            Error      = $_.Exception.Message
        }
    }
    finally {
        if ($null -ne $response) {
            try { $response.Close() } catch {}
        }
    }
}

function Get-WebKnitLogTail {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,
        [int]$Lines = 10
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        return @()
    }
    try {
        $content = @(Get-Content -LiteralPath $Path -Tail $Lines -ErrorAction Stop)
        return @($content | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
    }
    catch {
        return @()
    }
}

function Acquire-WebKnitStartupLock {
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$Paths
    )

    if (Test-Path -LiteralPath $Paths.LockFile) {
        $lockMeta = Read-WebKnitJsonFile -Path $Paths.LockFile
        if ($null -ne $lockMeta -and $null -ne $lockMeta.pid) {
            $check = Test-WebKnitProcessOwnership -Record $lockMeta
            if ($check.Status -eq "VerifiedOwned") {
                return [PSCustomObject]@{
                    Acquired = $false
                    Message  = "Another WebKnit startup (PID $($lockMeta.pid)) is currently in progress. Wait a few seconds and check the browser or retry."
                }
            }
        }
        # Stale startup lock -- safe to remove.
        Remove-Item -LiteralPath $Paths.LockFile -Force -ErrorAction SilentlyContinue
    }

    $selfSnap = Get-WebKnitProcessSnapshot -ProcessId $PID
    $lockData = [PSCustomObject]@{
        pid               = $PID
        process_name      = if ($null -ne $selfSnap) { $selfSnap.process_name } else { "powershell.exe" }
        executable_path   = if ($null -ne $selfSnap) { $selfSnap.executable_path } else { "" }
        start_time_utc    = if ($null -ne $selfSnap) { $selfSnap.start_time_utc } else { (Get-Date).ToUniversalTime().ToString("o") }
        command_signature = "start.ps1"
        acquired_at_utc   = (Get-Date).ToUniversalTime().ToString("o")
    }
    Write-WebKnitJsonFile -Path $Paths.LockFile -Data $lockData
    return [PSCustomObject]@{
        Acquired = $true
        Message  = "Startup lock acquired."
    }
}

function Release-WebKnitStartupLock {
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$Paths
    )

    if (-not (Test-Path -LiteralPath $Paths.LockFile)) {
        return
    }
    $lockMeta = Read-WebKnitJsonFile -Path $Paths.LockFile
    if ($null -eq $lockMeta -or [int]$lockMeta.pid -eq $PID) {
        Remove-Item -LiteralPath $Paths.LockFile -Force -ErrorAction SilentlyContinue
    }
}

# Win32 CreateProcessW helper using PROC_THREAD_ATTRIBUTE_HANDLE_LIST + CREATE_NO_WINDOW
# so background services inherit ONLY their own log/stdin file handles and NEVER inherit
# stdout/stderr pipe handles from any calling PowerShell, batch file, or automation tool.
if (-not ("WebKnit.DetachedLauncher" -as [type])) {
    Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace WebKnit {
    public static class DetachedLauncher {
        private const uint CREATE_NO_WINDOW = 0x08000000;
        private const uint EXTENDED_STARTUPINFO_PRESENT = 0x00080000;
        private const uint STARTF_USESTDHANDLES = 0x00000100;
        private const uint HANDLE_FLAG_INHERIT = 0x00000001;
        private const int  PROC_THREAD_ATTRIBUTE_HANDLE_LIST = 0x00020002;

        private const uint GENERIC_READ  = 0x80000000;
        private const uint GENERIC_WRITE = 0x40000000;
        private const uint FILE_SHARE_READ  = 0x00000001;
        private const uint FILE_SHARE_WRITE = 0x00000002;
        private const uint FILE_SHARE_DELETE = 0x00000004;
        private const uint OPEN_EXISTING = 3;
        private const uint CREATE_ALWAYS = 2;
        private const uint FILE_ATTRIBUTE_NORMAL = 0x80;

        [StructLayout(LayoutKind.Sequential)]
        private struct SECURITY_ATTRIBUTES {
            public int nLength;
            public IntPtr lpSecurityDescriptor;
            public int bInheritHandle;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct STARTUPINFO {
            public int cb;
            public string lpReserved;
            public string lpDesktop;
            public string lpTitle;
            public int dwX;
            public int dwY;
            public int dwXSize;
            public int dwYSize;
            public int dwXCountChars;
            public int dwYCountChars;
            public int dwFillAttribute;
            public uint dwFlags;
            public short wShowWindow;
            public short cbReserved2;
            public IntPtr lpReserved2;
            public IntPtr hStdInput;
            public IntPtr hStdOutput;
            public IntPtr hStdError;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct STARTUPINFOEX {
            public STARTUPINFO StartupInfo;
            public IntPtr lpAttributeList;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct PROCESS_INFORMATION {
            public IntPtr hProcess;
            public IntPtr hThread;
            public int dwProcessId;
            public int dwThreadId;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateFileW(
            string lpFileName, uint dwDesiredAccess, uint dwShareMode,
            ref SECURITY_ATTRIBUTES lpSecurityAttributes, uint dwCreationDisposition,
            uint dwFlagsAndAttributes, IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr hObject);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool InitializeProcThreadAttributeList(
            IntPtr lpAttributeList, int dwAttributeCount, int dwFlags, ref IntPtr lpSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool UpdateProcThreadAttribute(
            IntPtr lpAttributeList, uint dwFlags, IntPtr Attribute,
            IntPtr lpValue, IntPtr cbSize, IntPtr lpPreviousValue, IntPtr lpReturnSize);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern void DeleteProcThreadAttributeList(IntPtr lpAttributeList);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CreateProcessW(
            string lpApplicationName, StringBuilder lpCommandLine,
            IntPtr lpProcessAttributes, IntPtr lpThreadAttributes,
            bool bInheritHandles, uint dwCreationFlags,
            IntPtr lpEnvironment, string lpCurrentDirectory,
            ref STARTUPINFOEX lpStartupInfo, out PROCESS_INFORMATION lpProcessInformation);

        private static string QuoteArg(string arg) {
            if (string.IsNullOrEmpty(arg)) return "\"\"";
            if (arg.IndexOfAny(new char[] { ' ', '\t', '"' }) < 0) return arg;
            StringBuilder sb = new StringBuilder();
            sb.Append('"');
            int backslashes = 0;
            for (int i = 0; i < arg.Length; i++) {
                char c = arg[i];
                if (c == '\\') {
                    backslashes++;
                } else if (c == '"') {
                    sb.Append('\\', backslashes * 2 + 1);
                    sb.Append('"');
                    backslashes = 0;
                } else {
                    if (backslashes > 0) {
                        sb.Append('\\', backslashes);
                        backslashes = 0;
                    }
                    sb.Append(c);
                }
            }
            if (backslashes > 0) sb.Append('\\', backslashes * 2);
            sb.Append('"');
            return sb.ToString();
        }

        public static int Launch(
            string exePath, string[] args, string workingDir,
            string stdinPath, string stdoutPath, string stderrPath) {

            SECURITY_ATTRIBUTES sa = new SECURITY_ATTRIBUTES();
            sa.nLength = Marshal.SizeOf(typeof(SECURITY_ATTRIBUTES));
            sa.lpSecurityDescriptor = IntPtr.Zero;
            sa.bInheritHandle = 1;

            IntPtr hIn  = CreateFileW(stdinPath,  GENERIC_READ,  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, ref sa, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, IntPtr.Zero);
            IntPtr hOut = CreateFileW(stdoutPath, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, ref sa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, IntPtr.Zero);
            IntPtr hErr = CreateFileW(stderrPath, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, ref sa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, IntPtr.Zero);

            IntPtr INVALID = new IntPtr(-1);
            if (hIn == INVALID || hOut == INVALID || hErr == INVALID) {
                int err = Marshal.GetLastWin32Error();
                if (hIn  != INVALID) CloseHandle(hIn);
                if (hOut != INVALID) CloseHandle(hOut);
                if (hErr != INVALID) CloseHandle(hErr);
                throw new InvalidOperationException("CreateFileW failed for redirected log/stdin handles (Win32 error " + err + ").");
            }

            IntPtr attrList = IntPtr.Zero;
            IntPtr handleArrayPtr = IntPtr.Zero;
            bool attrInitialized = false;
            try {
                IntPtr lpSize = IntPtr.Zero;
                InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref lpSize);
                attrList = Marshal.AllocHGlobal(lpSize);
                if (!InitializeProcThreadAttributeList(attrList, 1, 0, ref lpSize)) {
                    throw new InvalidOperationException("InitializeProcThreadAttributeList failed (Win32 error " + Marshal.GetLastWin32Error() + ").");
                }
                attrInitialized = true;

                IntPtr[] handles = new IntPtr[] { hIn, hOut, hErr };
                int arrayBytes = handles.Length * IntPtr.Size;
                handleArrayPtr = Marshal.AllocHGlobal(arrayBytes);
                Marshal.Copy(handles, 0, handleArrayPtr, handles.Length);

                if (!UpdateProcThreadAttribute(
                    attrList, 0, (IntPtr)PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                    handleArrayPtr, (IntPtr)arrayBytes, IntPtr.Zero, IntPtr.Zero)) {
                    throw new InvalidOperationException("UpdateProcThreadAttribute failed (Win32 error " + Marshal.GetLastWin32Error() + ").");
                }

                STARTUPINFOEX siEx = new STARTUPINFOEX();
                siEx.StartupInfo.cb = Marshal.SizeOf(typeof(STARTUPINFOEX));
                siEx.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
                siEx.StartupInfo.hStdInput  = hIn;
                siEx.StartupInfo.hStdOutput = hOut;
                siEx.StartupInfo.hStdError  = hErr;
                siEx.lpAttributeList = attrList;

                StringBuilder cmd = new StringBuilder();
                cmd.Append(QuoteArg(exePath));
                if (args != null) {
                    for (int i = 0; i < args.Length; i++) {
                        cmd.Append(' ');
                        cmd.Append(QuoteArg(args[i]));
                    }
                }

                PROCESS_INFORMATION pi;
                uint flags = CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT;
                if (!CreateProcessW(null, cmd, IntPtr.Zero, IntPtr.Zero, true, flags, IntPtr.Zero, workingDir, ref siEx, out pi)) {
                    throw new InvalidOperationException("CreateProcessW failed for '" + exePath + "' (Win32 error " + Marshal.GetLastWin32Error() + ").");
                }

                int pid = pi.dwProcessId;
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                return pid;
            }
            finally {
                if (attrInitialized) DeleteProcThreadAttributeList(attrList);
                if (attrList != IntPtr.Zero) Marshal.FreeHGlobal(attrList);
                if (handleArrayPtr != IntPtr.Zero) Marshal.FreeHGlobal(handleArrayPtr);
                CloseHandle(hIn);
                CloseHandle(hOut);
                CloseHandle(hErr);
            }
        }
    }
}
"@ -ErrorAction Stop
}

function Start-WebKnitBackgroundProcess {
    param(
        [Parameter(Mandatory = $true)]
        [string]$FilePath,
        [Parameter(Mandatory = $true)]
        [string[]]$ArgumentList,
        [Parameter(Mandatory = $true)]
        [string]$WorkingDirectory,
        [Parameter(Mandatory = $true)]
        [string]$StdOutPath,
        [Parameter(Mandatory = $true)]
        [string]$StdErrPath,
        [Parameter(Mandatory = $true)]
        [string]$RuntimeDir
    )

    $emptyInput = Join-Path $RuntimeDir "stdin.empty"
    if (-not (Test-Path -LiteralPath $emptyInput)) {
        [System.IO.File]::WriteAllBytes($emptyInput, @())
    }

    $launchedPid = [WebKnit.DetachedLauncher]::Launch(
        $FilePath,
        $ArgumentList,
        $WorkingDirectory,
        $emptyInput,
        $StdOutPath,
        $StdErrPath
    )

    $procObj = $null
    try {
        $procObj = Get-Process -Id $launchedPid -ErrorAction Stop
        $null = $procObj.Handle
    }
    catch {
        # Process may have exited immediately (e.g., invalid arguments in failure test)
        $procObj = [PSCustomObject]@{
            Id        = $launchedPid
            HasExited = $true
            ExitCode  = 1
        }
    }
    return $procObj
}
