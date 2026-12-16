<#
.SYNOPSIS
    kothmon.ps1 — KotH dashboard and hill holder for a Windows target.

.DESCRIPTION
    Two jobs, one file:

      monitor   live view of king.txt, sessions, established connections,
                shells/LOLBAS processes, new local admins, scheduled tasks,
                autoruns, and recent 4624/4625/4672 events.

      hold      write the team tag to the scored file and keep it:
                - allow-list ACL: explicit FullControl for SYSTEM,
                  Administrators and the operator, then strip inheritance so
                  low-priv shells lose their write ACE. NO deny rules — a deny
                  ACE on Everyone/Users/Authenticated Users also blocks SYSTEM
                  and silently breaks the scoring agent for all three teams;
                - read-only attribute as a second layer (only if the scoring
                  service does not itself write the file);
                - an open read handle so a delete/overwrite fails;
                - a scheduled task re-applying the tag every minute.

    Nothing here stops services, blocks the firewall, or shuts the box down
    (rules 3.3/3.9). Everything is reversible with -Undo.

.EXAMPLE
    .\kothmon.ps1 -Mode monitor -Tag mohyla
    .\kothmon.ps1 -Mode hold -Tag mohyla -Path C:\king.txt
    .\kothmon.ps1 -Mode hold -Undo -Path C:\king.txt
#>
[CmdletBinding()]
param(
    [ValidateSet('monitor','hold','holdHandle')] [string]$Mode = 'monitor',
    [string]$Tag = '',
    [string]$Path = '',
    [int]$Interval = 3,
    [switch]$Undo,
    [switch]$Once,
    [switch]$NoTask,
    [switch]$Fast
)

$ErrorActionPreference = 'Continue'

# ---------- discovery ----------

function Find-King {
    param([string]$Hint)
    if ($Hint -and (Test-Path -LiteralPath $Hint)) { return (Resolve-Path -LiteralPath $Hint).Path }
    $candidates = @(
        'C:\king.txt','C:\Windows\king.txt','C:\ProgramData\king.txt',
        (Join-Path $env:USERPROFILE 'king.txt'),
        (Join-Path $env:SystemRoot 'System32\king.txt'),
        'C:\inetpub\wwwroot\king.txt','C:\temp\king.txt','C:\Users\Public\king.txt'
    )
    foreach ($c in $candidates) { if (Test-Path -LiteralPath $c) { return $c } }
    # narrow search: skip the huge trees, still much cheaper than a full recurse
    $roots = @('C:\ProgramData','C:\inetpub','C:\Users','C:\Temp','C:\Windows\Temp','C:\Windows\System32\config')
    foreach ($r in $roots) {
        if (-not (Test-Path -LiteralPath $r)) { continue }
        $hit = Get-ChildItem -LiteralPath $r -Filter 'king.txt' -Recurse -File -ErrorAction SilentlyContinue |
               Select-Object -First 1
        if ($hit) { return $hit.FullName }
    }
    return $null
}

# ---------- monitor sections ----------

function Show-King {
    param([string]$K)
    if (-not $K -or -not (Test-Path -LiteralPath $K)) { Write-Host 'king.txt: NOT FOUND' -ForegroundColor Red; return }
    $content = (Get-Content -LiteralPath $K -Raw -ErrorAction SilentlyContinue)
    $acl = (Get-Acl -LiteralPath $K).Access | ForEach-Object {
        '{0}:{1}' -f $_.IdentityReference, $_.FileSystemRights
    } | Select-Object -First 6
    $ours = if ($Tag) { $content.Trim() -eq $Tag } else { $null }
    $verdict = if ($null -eq $ours) { '' } elseif ($ours) { 'ok' } else { 'NOT OURS' }
    Write-Host ("path    : {0}" -f $K)
    Write-Host ("content : [{0}] {1}" -f $verdict, ($content -replace "`r?`n",' '))
    Write-Host ("attrs   : {0}" -f (Get-Item -LiteralPath $K).Attributes)
    Write-Host ("owner   : {0}" -f (Get-Acl -LiteralPath $K).Owner)
    Write-Host  'acl     :'
    $acl | ForEach-Object { Write-Host "  $_" }
}

function Show-Sessions {
    Write-Host '--- sessions (quser)'
    (quser 2>$null) | ForEach-Object { Write-Host "  $_" }
    Write-Host '--- logon sessions (own)'
    (quser /server:$env:COMPUTERNAME 2>$null) | Select-Object -First 8 | ForEach-Object { Write-Host "  $_" }
}

function Show-Net {
    Write-Host '--- established TCP'
    Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue |
        Select-Object -First 20 LocalAddress,LocalPort,RemoteAddress,RemotePort,
            @{n='proc';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}},OwningProcess |
        Format-Table -AutoSize | Out-String -Width 200 | ForEach-Object { $_.TrimEnd() }
    Write-Host '--- listeners'
    Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
        Select-Object -First 20 LocalAddress,LocalPort,
            @{n='proc';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).ProcessName}},OwningProcess |
        Format-Table -AutoSize | Out-String -Width 200 | ForEach-Object { $_.TrimEnd() }
}

function Show-Procs {
    Write-Host '--- shell / transfer / LOLBAS processes'
    $pat = 'nc|ncat|socat|chisel|plink|pscp|mshta|certutil|bitsadmin|rundll32|regsvr32|wmic|powershell|pwsh|putty|mimikatz|winpeas'
    Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match $pat -or $_.CommandLine -match 'FromBase64String|DownloadString|Invoke-WebRequest|http://|https://' } |
        Select-Object -First 20 ProcessId,ParentProcessId,Name,
            @{n='cmd';e={ if ($_.CommandLine) { $_.CommandLine.Substring(0,[Math]::Min(110,$_.CommandLine.Length)) } }} |
        Format-Table -AutoSize | Out-String -Width 220 | ForEach-Object { $_.TrimEnd() }
    if ($Fast) { return }
    Write-Host '--- processes without a signature (possible implants)'
    Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path } | ForEach-Object {
        $s = Get-AuthenticodeSignature -LiteralPath $_.Path -ErrorAction SilentlyContinue
        if ($s -and $s.Status -ne 'Valid' -and $_.Path -notmatch '\\Windows\\') {
            '  {0,-28} {1}' -f $_.ProcessName, $_.Path
        }
    } | Select-Object -First 12
}

function Show-Accounts {
    Write-Host '--- local admins'
    (Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue |
        Select-Object -ExpandProperty Name) | ForEach-Object { Write-Host "  $_" }
    Write-Host '--- accounts created in the last 3 days'
    Get-LocalUser -ErrorAction SilentlyContinue | Where-Object { $_.PasswordLastSet -gt (Get-Date).AddDays(-3) } |
        Select-Object Name,Enabled,PasswordLastSet | Format-Table -AutoSize |
        Out-String | ForEach-Object { $_.TrimEnd() }
    Write-Host '--- cached credentials in this session'
    (cmdkey /list 2>$null) | Select-String 'Target:' | Select-Object -First 8 | ForEach-Object { Write-Host "  $_" }
}

function Show-Persist {
    Write-Host '--- scheduled tasks (non-Microsoft, ready)'
    Get-ScheduledTask -ErrorAction SilentlyContinue |
        Where-Object { $_.TaskPath -notlike '\Microsoft\*' } |
        Select-Object -First 15 TaskName,State,
            @{n='action';e={ ($_.Actions | ForEach-Object { $_.Execute }) -join ';' }} |
        Format-Table -AutoSize | Out-String -Width 200 | ForEach-Object { $_.TrimEnd() }
    Write-Host '--- Run keys'
    foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
                   'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run',
                   'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce') {
        $p = Get-ItemProperty -Path $k -ErrorAction SilentlyContinue
        if (-not $p) { continue }
        $p.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } |
            ForEach-Object { '  {0} = {1}' -f $_.Name, $_.Value }
    }
    Write-Host '--- services with a non-standard binary path'
    Get-CimInstance Win32_Service -ErrorAction SilentlyContinue |
        Where-Object { $_.PathName -and $_.PathName -notmatch '^"?C:\\Windows\\' } |
        Select-Object -First 10 Name,State,PathName |
        Format-Table -AutoSize | Out-String -Width 200 | ForEach-Object { $_.TrimEnd() }
}

function Show-Events {
    Write-Host '--- security events (last 10, needs admin)'
    $ids = 4624,4625,4672,4720,4732
    try {
        Get-WinEvent -FilterHashtable @{LogName='Security'; Id=$ids; StartTime=(Get-Date).AddHours(-1)} -MaxEvents 10 -ErrorAction Stop |
            ForEach-Object { '  {0:HH:mm:ss} {1,-5} {2}' -f $_.TimeCreated, $_.Id, ($_.Message -split "`n")[0] }
    } catch { Write-Host '  (no access to the Security log)' }
    Write-Host '--- PowerShell operational (last 5)'
    try {
        Get-WinEvent -LogName 'Microsoft-Windows-PowerShell/Operational' -MaxEvents 5 -ErrorAction Stop |
            ForEach-Object { '  {0:HH:mm:ss} {1}' -f $_.TimeCreated, $_.Id }
    } catch { Write-Host '  (log unavailable)' }
}

function Invoke-Snapshot {
    param([string]$K)
    Write-Host ("===== {0}  {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $env:COMPUTERNAME) -ForegroundColor Cyan
    Write-Host "`n## king";     Show-King -K $K
    Write-Host "`n## sessions"; Show-Sessions
    Write-Host "`n## net";      Show-Net
    Write-Host "`n## procs";    Show-Procs
    Write-Host "`n## accounts"; Show-Accounts
    Write-Host "`n## persist";  Show-Persist
    Write-Host "`n## events";   Show-Events
}

# ---------- hold ----------

function Set-KingAcl {
    <#
      Allow-list only. NO deny rules: "Everyone", "Users", "Authenticated Users"
      and "INTERACTIVE" all contain NT AUTHORITY\SYSTEM, and a deny ACE beats an
      allow ACE, so /deny on any of them silences the scoring service and the
      whole group loses points. Removing inheritance + granting full control to
      SYSTEM, Administrators and the operator is enough: low-priv shells lose the
      inherited (M)/(W) ACEs and simply cannot open the file for writing.

      Order matters: add the explicit grants FIRST, then strip inheritance, so
      the file is never left with zero ACEs for even a moment.
    #>
    param([string]$K, [switch]$Remove)

    if ($Remove) {
        icacls $K /reset 2>$null | Out-Null
        icacls $K /grant:r "*S-1-5-18:(F)" "*S-1-5-32-544:(F)" 2>$null | Out-Null
        Write-Host 'acl: reset to inherited defaults'
        return
    }

    $acct = "$env:USERDOMAIN\$env:USERNAME"
    # One atomic call: icacls applies /inheritance:r and /grant:r together via a
    # single SetNamedSecurityInfo, so the file is never left with zero ACEs for
    # even a moment. Two separate calls leave exactly that window on a box three
    # teams are writing to. SID form because string names do not resolve on
    # localised builds.
    icacls $K /inheritance:r /grant:r "*S-1-5-18:(F)" "*S-1-5-32-544:(F)" 2>$null | Out-Null
    try { icacls $K /grant:r "${acct}:(F)" 2>$null | Out-Null } catch { }
    # verify SYSTEM still has F, otherwise roll back immediately
    $acl = icacls $K 2>$null | Out-String
    if ($acl -notmatch 'NT AUTHORITY\\SYSTEM.*\(F\)|S-1-5-18') {
        Write-Host 'acl: SYSTEM grant missing -> rolling back' -ForegroundColor Red
        icacls $K /reset 2>$null | Out-Null
    } else {
        Write-Host 'acl: inheritance removed, SYSTEM+Administrators keep FullControl'
    }
}

function Hold-King {
    param([string]$K, [string]$T, [switch]$Remove)
    if (-not $K) { throw 'hold: king.txt not found; pass -Path' }
    if (-not $Remove -and -not $T) { throw 'hold: -Tag required' }

    if ($Remove) {
        Write-Host 'undo: restoring inherited ACL, attributes, handle and task'
        # The holder is only identifiable by its command line: no registry (that
        # needs admin and can differ between the hold and undo contexts).
        $stopped = 0
        Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
            Where-Object { $_.CommandLine -match 'holdHandle' -and $_.CommandLine -match [regex]::Escape($K) } |
            ForEach-Object {
                Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
                $stopped++
            }
        Start-Sleep -Milliseconds 300
        if ($stopped) { Write-Host "handle: released ($stopped holder process(es) stopped)" }
        else { Write-Host 'handle: no holder running' }
        Set-KingAcl -K $K -Remove
        (Get-Item -LiteralPath $K).Attributes = 'Normal'
        Unregister-ScheduledTask -TaskName 'KothKingHold' -Confirm:$false -ErrorAction SilentlyContinue
        return
    }

    # 1. content
    (Get-Item -LiteralPath $K).Attributes = 'Normal'
    Set-Content -LiteralPath $K -Value $T -NoNewline -Encoding ascii
    Write-Host ("content -> {0}" -f (Get-Content -LiteralPath $K -Raw))

    # 2. ACL first (cheap, survives attribute resets by others)
    Set-KingAcl -K $K

    # 3. read-only attribute
    (Get-Item -LiteralPath $K).Attributes = 'ReadOnly'
    Write-Host 'attrs: ReadOnly'

    # 4. deletion lock: a separate long-lived process keeps a read handle open.
    #    It must not be this process — the operator closes their shell, the
    #    handle goes away, and the "lock" silently disappears. The holder pid is
    #    stored in the registry so -Undo can stop exactly that process.
    # kill any previous holder first: match on the command line, which works
    # even when the pid record was lost (different user, rebooted shell, etc.)
    Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
        Where-Object { $_.CommandLine -match 'holdHandle' -and $_.CommandLine -match [regex]::Escape($K) } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Milliseconds 200
    $self = $PSCommandPath
    # Readiness marker: Start-Process returns before the child has even opened
    # the file, and a competitor writing in that ~1s window wins. Wait for the
    # child to confirm the handle is actual before claiming the lock is up.
    $ready = "$K.holdready"
    Remove-Item -LiteralPath $ready -Force -ErrorAction SilentlyContinue
    $holder = Start-Process -FilePath 'powershell.exe' -WindowStyle Hidden -PassThru -ArgumentList @(
        '-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass',
        '-File',"`"$self`"",'-Mode','holdHandle','-Path',"`"$K`"",'-Tag',"`"$ready`""
    )
    $waited = 0
    while (-not (Test-Path -LiteralPath $ready) -and $waited -lt 50) {
        Start-Sleep -Milliseconds 100
        $waited++
    }
    if (Test-Path -LiteralPath $ready) {
        Remove-Item -LiteralPath $ready -Force -ErrorAction SilentlyContinue
        Write-Host ("handle: pid {0} holds a read lock on {1} (ready in {2}ms)" -f $holder.Id, $K, ($waited * 100))
    } else {
        Write-Host "handle: holder did not confirm within 5s; delete protection may be absent" -ForegroundColor Yellow
    }

    # 5. watchdog task: runs the same tag re-apply every minute
    if ($NoTask) { Write-Host 'task: skipped (-NoTask)'; return }
    $taskName = 'KothKingHold'
    $cmd = "`$k='$K'; `$t='$T'; " +
           "try { (Get-Item -LiteralPath `$k).Attributes='Normal'; Set-Content -LiteralPath `$k -Value `$t -NoNewline -Encoding ascii; (Get-Item -LiteralPath `$k).Attributes='ReadOnly' } catch {}"
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' `
        -Argument ('-NoProfile -NonInteractive -WindowStyle Hidden -Command "{0}"' -f $cmd.Replace('"','\"'))
    $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) `
        -RepetitionInterval (New-TimeSpan -Minutes 1)
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    try {
        Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger `
            -Principal $principal -Force -ErrorAction Stop | Out-Null
        Write-Host ("task: {0} re-applies the tag every minute (SYSTEM)" -f $taskName)
    } catch { Write-Host "task: registration failed: $_" -ForegroundColor Yellow }

    Write-Host 'hold active. keep this process alive; ctrl-c detaches but leaves task+ACL.'
}

# ---------- detached deletion lock ----------

function Invoke-HoldHandle {
    param([string]$K, [string]$Ready)
    # Holding a read handle stops DeleteFile/rename of the scored file while the
    # scoring service can still read it. Nothing is written here.
    $fs = [System.IO.File]::Open($K, 'Open', 'Read', 'ReadWrite')
    [void]$fs.Lock(0, 0)
    if ($Ready) { Set-Content -LiteralPath $Ready -Value 'ok' -Encoding ascii }
    try {
        while ($true) { Start-Sleep -Seconds 30 }
    } finally {
        try { [void]$fs.Unlock(0, 0) } catch {}
        $fs.Dispose()
    }
}

# ---------- main ----------

$king = Find-King -Hint $Path
if ($Mode -eq 'holdHandle') {
    if (-not $king) { exit 1 }
    Invoke-HoldHandle -K $king -Ready $Tag
    return
}
if ($Mode -eq 'hold') { Hold-King -K $king -T $Tag -Remove:$Undo; return }

if ($Once) { Invoke-Snapshot -K $king; return }

Write-Host 'ctrl-c to stop' -ForegroundColor DarkGray
while ($true) {
    Clear-Host
    Invoke-Snapshot -K $king
    Write-Host ("`nkothmon  refresh {0}s  ·  ctrl-c to stop" -f $Interval) -ForegroundColor DarkCyan
    Start-Sleep -Seconds $Interval
    $king = Find-King -Hint $Path
}
