<#
.SYNOPSIS
    Audits non-Microsoft scheduled tasks: who they run as, what they run, when they last ran and whether it worked.

.DESCRIPTION
    Read-only. Lists scheduled tasks outside the \Microsoft\ folder (or all with -IncludeMicrosoft) and flags:
      CRITICAL  task runs as SYSTEM or a highest-privilege account and its program sits in a folder ordinary
                users can usually write to (C:\Users, C:\ProgramData, C:\Temp, %TEMP%, a share)
      WARN      a stored password (LogonType Password: breaks when the password changes and is a
                credential on disk), last result not 0, program file missing, or never ran
      OK        anything else
    Tasks are a common place for forgotten jobs, broken backups and attacker persistence.

.PARAMETER ComputerName
    Servers to check. Default: this computer. Remote servers use PowerShell remoting (WinRM).

.PARAMETER IncludeMicrosoft
    Include tasks under \Microsoft\ (many of them, mostly noise).

.PARAMETER CsvPath
    Optional path for a CSV copy of the results.

.PARAMETER HtmlReport
    Optional path for a simple HTML report.

.EXAMPLE
    .\Get-ScheduledTaskAudit.ps1 | Where-Object Status -ne 'OK' | Format-List

.EXAMPLE
    .\Get-ScheduledTaskAudit.ps1 -ComputerName APP01, APP02 -HtmlReport .\tasks.html

.NOTES
    Rights: local administrator to see every task and its principal. Uses Get-ScheduledTask and
    Get-ScheduledTaskInfo (ScheduledTasks module, Windows Server 2012 and later).
    LastTaskResult 267011 (0x41303) means the task has not run yet, 267009 (0x41301) means it is running;
    these two are not treated as failures.
    Tested: parsed and linted on macOS and tested with stubbed cmdlets. Not tested on Windows yet.
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string[]]$ComputerName = @('localhost'),
    [switch]$IncludeMicrosoft,
    [string]$CsvPath,
    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$probe = {
    param([bool]$IncludeMicrosoft)
    Get-ScheduledTask | Where-Object { $IncludeMicrosoft -or $_.TaskPath -notlike '\Microsoft\*' } | ForEach-Object {
        $task = $_
        $info = $null
        try { $info = $task | Get-ScheduledTaskInfo -ErrorAction Stop } catch { $info = $null }
        $actions = @($task.Actions | Where-Object { $_.PSObject.Properties['Execute'] -and $_.Execute })
        $exe = if ($actions.Count) { [Environment]::ExpandEnvironmentVariables(($actions[0].Execute).Trim('"')) } else { '' }
        $exists = if ($exe -and [IO.Path]::IsPathRooted($exe)) { Test-Path -LiteralPath $exe } else { $null }
        [pscustomobject]@{
            TaskPath   = $task.TaskPath
            TaskName   = $task.TaskName
            State      = [string]$task.State
            RunAs      = [string]$task.Principal.UserId
            LogonType  = [string]$task.Principal.LogonType
            RunLevel   = [string]$task.Principal.RunLevel
            Action     = (($actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join ' | ')
            Program    = $exe
            ProgramExists = $exists
            LastRun    = if ($info) { $info.LastRunTime } else { $null }
            LastResult = if ($info) { [int64]$info.LastTaskResult } else { $null }
            NextRun    = if ($info) { $info.NextRunTime } else { $null }
        }
    }
}

$writablePattern = '^(?i)(\\\\|[a-z]:\\users\\|[a-z]:\\programdata\\|[a-z]:\\temp\\|[a-z]:\\windows\\temp\\|.*\\appdata\\)'
$privilegedPattern = '^(?i)(system|nt authority\\system|s-1-5-18|localsystem)$'

$results = foreach ($computer in $ComputerName) {
    $isLocal = $computer -in @('localhost', '.', $env:COMPUTERNAME)
    try {
        $tasks = @(if ($isLocal) { & $probe ([bool]$IncludeMicrosoft) } else { Invoke-Command -ComputerName $computer -ScriptBlock $probe -ArgumentList ([bool]$IncludeMicrosoft) -ErrorAction Stop })
    } catch {
        [pscustomobject]@{ Computer = $computer; Task = 'Reachable'; State = ''; RunAs = ''; LogonType = ''; Action = ''; LastRun = $null; LastResult = ''; Status = 'UNKNOWN'; Fix = $_.Exception.Message }
        continue
    }
    foreach ($task in $tasks) {
        $issues = @(); $fixes = @(); $status = 'OK'
        $privileged = ($task.RunAs -match $privilegedPattern) -or ($task.RunLevel -eq 'Highest')
        if ($privileged -and $task.Program -match $writablePattern) {
            $status = 'CRITICAL'; $issues += 'privileged task runs a program from a user-writable folder'
            $fixes += 'Move the program to a folder only administrators can write (for example C:\Program Files) or run the task as a low-privilege account.'
        }
        if ($task.LogonType -eq 'Password') {
            if ($status -eq 'OK') { $status = 'WARN' }
            $issues += 'stored password'; $fixes += 'Use a gMSA or S4U logon instead of a stored password.'
        }
        if ($task.State -ne 'Disabled' -and $null -ne $task.LastResult -and $task.LastResult -notin 0, 267011, 267009) {
            if ($status -eq 'OK') { $status = 'WARN' }
            $issues += ('last result 0x{0:X}' -f $task.LastResult); $fixes += 'Run the action by hand as the task account and read the History tab.'
        }
        if ($task.ProgramExists -eq $false) {
            if ($status -eq 'OK') { $status = 'WARN' }
            $issues += 'program file not found'; $fixes += 'Delete or fix the task if the program was removed.'
        }
        if ($task.State -ne 'Disabled' -and $null -ne $task.LastResult -and $task.LastResult -eq 267011 -and -not $task.NextRun) {
            if ($status -eq 'OK') { $status = 'WARN' }
            $issues += 'enabled but never ran and nothing scheduled'; $fixes += 'Check the trigger.'
        }
        [pscustomobject]@{
            Computer   = $computer
            Task       = "$($task.TaskPath)$($task.TaskName)"
            State      = $task.State
            RunAs      = $task.RunAs
            LogonType  = $task.LogonType
            Action     = $task.Action
            LastRun    = $task.LastRun
            LastResult = if ($null -ne $task.LastResult) { '0x{0:X}' -f $task.LastResult } else { '' }
            Status     = $status
            Fix        = (@($issues) + @($fixes)) -join '. '
        }
    }
}

$results = @($results)
if ($CsvPath) { $results | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 }
if ($HtmlReport) {
    $results | ConvertTo-Html -Title 'Scheduled task audit' -PreContent "<h1>Scheduled task audit</h1><p>Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p>" |
        Set-Content -LiteralPath $HtmlReport -Encoding UTF8
}
$results
