<#
.SYNOPSIS
    Health check for a Windows Server failover cluster: nodes, quorum, roles, resources, Cluster Shared Volumes and networks.

.DESCRIPTION
    Read-only. Connects to one node (or the cluster name) and reports:
      - each node's state (Up, Down, Paused)
      - quorum type and witness resource state
      - each clustered role (group): state and owner node
      - every resource that is not Online
      - each Cluster Shared Volume: state, free space and whether I/O is redirected
      - each cluster network: state and role
      - recent cluster errors in the System log (FailoverClustering events 1069, 1135, 1146, 1177, 1205)
    Verdicts:
      CRITICAL  a node Down, a role or resource Failed, a CSV not Online, quorum witness offline, a network down,
                lost quorum (1177) in the last -Hours
      WARN      a node Paused, a role Offline or Partially Online, CSV free space below 15 percent or I/O redirected,
                node removed from membership (1135) in the last -Hours
      OK        anything else

.PARAMETER ComputerName
    A cluster node or the cluster name to connect to. Default: this computer. Uses PowerShell remoting (WinRM).

.PARAMETER Hours
    How far back to read cluster events. Default 24.

.PARAMETER CsvPath
    Optional path for a CSV copy of the results.

.PARAMETER HtmlReport
    Optional path for a simple HTML report.

.EXAMPLE
    .\Get-FailoverClusterHealth.ps1 -ComputerName HVCLUSTER01

.EXAMPLE
    .\Get-FailoverClusterHealth.ps1 -ComputerName SQLNODE1 -Hours 72 -HtmlReport .\cluster.html

.NOTES
    Rights: cluster administrator (full or read-only cluster access) and WinRM to the node. Needs the
    FailoverClusters module on the node (installed with the Failover Clustering feature).
    Event ID meanings: 1069 resource failed, 1135 node removed from active membership, 1146 resource host
    subsystem (RHS) process terminated, 1177 cluster service shut down because quorum was lost, 1205 role
    could not be brought fully online. These are widely documented but were not re-verified on Microsoft Learn
    for this release (unverified).
    For a deeper check run Test-Cluster (it can be disruptive for storage tests; read its help first).
    Tested: parsed and linted on macOS. Not tested on Windows yet.
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string]$ComputerName = 'localhost',
    [ValidateRange(1, 8760)]
    [int]$Hours = 24,
    [string]$CsvPath,
    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$probe = {
    param([int]$Hours)
    Import-Module FailoverClusters
    $cluster = Get-Cluster
    $quorum = Get-ClusterQuorum
    $events = @()
    try {
        $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-FailoverClustering'; Id = 1069, 1135, 1146, 1177, 1205; StartTime = (Get-Date).AddHours(-$Hours) } -ErrorAction Stop |
                Group-Object Id | ForEach-Object { [pscustomobject]@{ Id = [int]$_.Name; Count = $_.Count; Last = ($_.Group | Sort-Object TimeCreated -Descending | Select-Object -First 1).TimeCreated } })
    } catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } }
    [pscustomobject]@{
        Name      = $cluster.Name
        Nodes     = @(Get-ClusterNode | ForEach-Object { [pscustomobject]@{ Name = $_.Name; State = [string]$_.State } })
        Quorum    = [pscustomobject]@{ Type = [string]$quorum.QuorumType; Witness = if ($quorum.QuorumResource) { $quorum.QuorumResource.Name } else { '' }; WitnessState = if ($quorum.QuorumResource) { [string]$quorum.QuorumResource.State } else { '' } }
        Groups    = @(Get-ClusterGroup | Where-Object { $_.GroupType -ne 'Cluster' -and $_.GroupType -ne 'AvailableStorage' } | ForEach-Object { [pscustomobject]@{ Name = $_.Name; State = [string]$_.State; Owner = [string]$_.OwnerNode } })
        Resources = @(Get-ClusterResource | Where-Object { [string]$_.State -ne 'Online' } | ForEach-Object { [pscustomobject]@{ Name = $_.Name; State = [string]$_.State; Group = [string]$_.OwnerGroup; Type = [string]$_.ResourceType } })
        Csv       = @(Get-ClusterSharedVolume -ErrorAction SilentlyContinue | ForEach-Object {
                $csv = $_
                $info = $csv.SharedVolumeInfo | Select-Object -First 1
                $redirect = $null
                try { $redirect = @(Get-ClusterSharedVolumeState -Name $csv.Name -ErrorAction Stop | Where-Object { [string]$_.StateInfo -ne 'Direct' } | ForEach-Object { "$($_.Node): $($_.StateInfo)" }) } catch { $redirect = @() }
                [pscustomobject]@{ Name = $csv.Name; State = [string]$csv.State; Owner = [string]$csv.OwnerNode
                    FreePct = if ($info) { [math]::Round($info.Partition.PercentFree, 1) } else { $null }; Redirected = ($redirect -join '; ') }
            })
        Networks  = @(Get-ClusterNetwork | ForEach-Object { [pscustomobject]@{ Name = $_.Name; State = [string]$_.State; Role = [string]$_.Role } })
        Events    = $events
    }
}

function ConvertTo-ResultRow {
    param($Area, $Name, $Value, $Status, $Fix)
    [pscustomobject]@{ Cluster = $script:clusterName; Area = $Area; Name = $Name; Value = $Value; Status = $Status; Fix = $Fix }
}

$script:clusterName = $ComputerName
$isLocal = $ComputerName -in @('localhost', '.', $env:COMPUTERNAME)
try {
    $d = if ($isLocal) { & $probe $Hours } else { Invoke-Command -ComputerName $ComputerName -ScriptBlock $probe -ArgumentList $Hours -ErrorAction Stop }
    $script:clusterName = $d.Name
    $results = @(
        foreach ($n in $d.Nodes) {
            $status = switch ($n.State) { 'Up' { 'OK' } 'Paused' { 'WARN' } default { 'CRITICAL' } }
            ConvertTo-ResultRow 'Node' $n.Name $n.State $status $(switch ($status) { 'WARN' { 'Node is paused (drained). Resume it when maintenance is done: Resume-ClusterNode.' } 'CRITICAL' { 'Node is down: check the server, the Cluster service and network connectivity between nodes.' } default { '' } })
        }
        $q = $d.Quorum
        $wStatus = if ($q.Witness -and $q.WitnessState -ne 'Online') { 'CRITICAL' } else { 'OK' }
        ConvertTo-ResultRow 'Quorum' $q.Type $(if ($q.Witness) { "witness $($q.Witness): $($q.WitnessState)" } else { 'no witness' }) $wStatus $(if ($wStatus -ne 'OK') { 'Witness is offline: one more node failure may stop the cluster. Fix the disk, share or cloud witness.' } elseif (-not $q.Witness) { 'Consider a witness (cloud, file share or disk) unless this is a deliberate design.' } else { '' })
        foreach ($g in $d.Groups) {
            $status = switch ($g.State) { 'Online' { 'OK' } 'Failed' { 'CRITICAL' } default { 'WARN' } }
            ConvertTo-ResultRow 'Role' $g.Name "$($g.State) on $($g.Owner)" $status $(if ($status -ne 'OK') { 'Open Failover Cluster Manager, check the failed resource in this role and its cluster log (Get-ClusterLog).' } else { '' })
        }
        foreach ($r in $d.Resources) {
            $status = if ($r.State -eq 'Failed') { 'CRITICAL' } else { 'WARN' }
            ConvertTo-ResultRow 'Resource' $r.Name "$($r.State) ($($r.Type) in $($r.Group))" $status 'Bring it online or find out why it failed (event 1069 and the cluster log).'
        }
        foreach ($c in $d.Csv) {
            $status = 'OK'; $fix = ''
            if ($c.State -ne 'Online') { $status = 'CRITICAL'; $fix = 'CSV is not online: VMs or data on it are unavailable.' }
            elseif ($c.Redirected) { $status = 'WARN'; $fix = "I/O is redirected ($($c.Redirected)): check storage paths from those nodes and that no backup left it redirected." }
            elseif ($null -ne $c.FreePct -and $c.FreePct -lt 15) { $status = 'WARN'; $fix = 'Less than 15% free: VMs pause when a CSV fills up.' }
            ConvertTo-ResultRow 'Cluster Shared Volume' $c.Name "$($c.State) on $($c.Owner), $($c.FreePct)% free" $status $fix
        }
        foreach ($n in $d.Networks) {
            $status = if ($n.State -eq 'Up') { 'OK' } elseif ($n.Role -eq 'None') { 'OK' } else { 'CRITICAL' }
            ConvertTo-ResultRow 'Network' $n.Name "$($n.State), role $($n.Role)" $status $(if ($status -ne 'OK') { 'Cluster network not up: check NICs, VLANs and switches on every node.' } else { '' })
        }
        $meaning = @{ 1069 = 'resource failed'; 1135 = 'node removed from active membership'; 1146 = 'resource host process (RHS) crashed'; 1177 = 'quorum lost, cluster service stopped'; 1205 = 'role not fully online' }
        foreach ($e in $d.Events) {
            $status = if ($e.Id -in 1177, 1146, 1069) { 'CRITICAL' } else { 'WARN' }
            ConvertTo-ResultRow 'Recent events' "Event $($e.Id)" "$($e.Count) x $($meaning[$e.Id]), last $($e.Last)" $status 'Generate the cluster log for that time: Get-ClusterLog -TimeSpan <minutes> -Destination <folder>.'
        }
        if (-not @($d.Events).Count) { ConvertTo-ResultRow 'Recent events' 'FailoverClustering' "No key errors in $Hours hours" 'OK' '' }
    )
} catch {
    $results = @(ConvertTo-ResultRow 'Reachable' $ComputerName $_.Exception.Message 'UNKNOWN' 'Check WinRM to the node and that the FailoverClusters module is installed.')
}

if ($CsvPath) { $results | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 }
if ($HtmlReport) {
    $results | ConvertTo-Html -Title 'Failover cluster health' -PreContent "<h1>Failover cluster health: $($script:clusterName)</h1><p>Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p>" |
        Set-Content -LiteralPath $HtmlReport -Encoding UTF8
}
$results
