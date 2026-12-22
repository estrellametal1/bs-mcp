#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$PythonPath = '<USER_HOME>\AppData\Local\Programs\Python\Python313\python.exe',
    [string]$ProjectRoot,
    [int]$Port = 18791,
    [ValidateSet('Auto', 'Limited', 'Highest')]
    [string]$RunLevel = 'Auto',
    [switch]$Start,
    [switch]$OwnerReady
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$taskName = 'DEUS_OS_COMMAND_CENTER'
# Resolve the script directory in the body rather than relying on script
# variables during parameter-default evaluation; reject missing paths clearly.
if ([string]::IsNullOrWhiteSpace($ProjectRoot)) {
    if (-not [string]::IsNullOrWhiteSpace($PSCommandPath)) { $ProjectRoot = [IO.Path]::GetDirectoryName($PSCommandPath) }
    elseif (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) { $ProjectRoot = $PSScriptRoot }
    else { throw 'ProjectRoot was not supplied and the executing script directory is unavailable.' }
}
$projectItem = Get-Item -LiteralPath $ProjectRoot -ErrorAction Stop
if (-not $projectItem.PSIsContainer) { throw 'ProjectRoot must be the existing independent gateway directory.' }
$ProjectRoot = $projectItem.FullName
$pythonItem = Get-Item -LiteralPath $PythonPath -ErrorAction Stop
if ($pythonItem.PSIsContainer) { throw 'PythonPath must name the installed Python executable.' }
$PythonPath = $pythonItem.FullName
$gateway = Join-Path $ProjectRoot 'gateway.py'
$configuration = Join-Path $ProjectRoot 'config.json'
$runtime = Join-Path $ProjectRoot 'runtime'
foreach ($required in @($PythonPath, $gateway, $configuration)) {
    if (-not (Test-Path -LiteralPath $required -PathType Leaf)) { throw ('Required installation file missing: ' + $required) }
}
if ($Start -and -not $OwnerReady) { throw 'Starting requires -OwnerReady after source/configuration and local owner controls are ready.' }
if (-not (Test-Path -LiteralPath $runtime -PathType Container)) { throw 'Gateway runtime directory must already exist with owner-restricted ACLs.' }

function Quote-PowerShellLiteral([string]$Value) { return "'" + $Value.Replace("'", "''") + "'" }
function Get-OwnedGateway {
    $gatewayPattern = [regex]::Escape($gateway)
    $configPattern = [regex]::Escape($configuration)
    return @(Get-CimInstance Win32_Process -Filter "Name = 'python.exe'" | Where-Object {
        # A protected/unrelated process may have a blank or unusual path. Do
        # not normalize it or let its metadata abort this isolated installer.
        $_.CommandLine -and $_.CommandLine -match $gatewayPattern -and
        $_.CommandLine -match $configPattern -and $_.ExecutablePath -and
        [string]::Equals([string]$_.ExecutablePath, $PythonPath, [StringComparison]::OrdinalIgnoreCase)
    })
}

$operator = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$isAdministrator = (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($RunLevel -eq 'Auto') { $RunLevel = $(if ($isAdministrator) { 'Highest' } else { 'Limited' }) }
if ($RunLevel -eq 'Highest' -and -not $isAdministrator) { throw 'Highest registration requires an already elevated authorized local process. This script does not self-elevate.' }
$powershell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$command = '& ' + (Quote-PowerShellLiteral $PythonPath) + ' ' + (Quote-PowerShellLiteral $gateway) +
    ' --config ' + (Quote-PowerShellLiteral $configuration)
$taskArguments = '-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -Command "' + $command.Replace('"', '`"') + '"'
$action = New-ScheduledTaskAction -Execute $powershell -Argument $taskArguments -WorkingDirectory $ProjectRoot
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $operator
$principal = New-ScheduledTaskPrincipal -UserId $operator -LogonType Interactive -RunLevel $RunLevel
$settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable
# No repeat interval, restart-on-failure policy, idle requirement, or periodic recovery task.
$definition = New-ScheduledTask -Action $action -Trigger $trigger -Principal $principal -Settings $settings `
    -Description 'Independent Deus OS Command Center. Same-user interactive logon only; persistent gateway Stop remains authoritative.'

$existing = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
if ($existing) {
    $owned = @($existing.Actions | Where-Object { $_.Arguments -and $_.Arguments.Contains($gateway) -and $_.Arguments.Contains($configuration) })
    if ($owned.Count -ne 1 -or @($existing.Actions).Count -ne 1) {
        throw 'The existing task name belongs to another action. Refusing to overwrite it.'
    }
    $backupDirectory = Join-Path $ProjectRoot 'backups\startup'
    [void][IO.Directory]::CreateDirectory($backupDirectory)
    $stamp = [DateTime]::UtcNow.ToString('yyyyMMddTHHmmssfffffffZ')
    Export-ScheduledTask -TaskName $taskName | Set-Content -LiteralPath (Join-Path $backupDirectory ($taskName + '.' + $stamp + '.xml')) -Encoding UTF8
}

try { Register-ScheduledTask -TaskName $taskName -InputObject $definition -Force | Out-Null }
catch {
    throw 'Windows rejected registration of the independent same-user logon task. No alternate startup was silently installed. Use an authorized elevated local registration of this exact script, preserving the intended Peer/Owner user identity; do not alter the existing Deus recovery task.'
}
$registered = Get-ScheduledTask -TaskName $taskName
if (@($registered.Triggers).Count -ne 1 -or @($registered.Actions).Count -ne 1 -or
    -not $registered.Actions[0].Arguments.Contains($gateway)) {
    throw 'Installed task readback did not match the independent gateway definition.'
}
$ownedProcesses = @(Get-OwnedGateway)
if ($ownedProcesses.Count -gt 1) { throw 'Multiple matching shared gateway processes already exist. No process was started or terminated.' }
$listener = @(Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue)
if ($listener.Count -gt 0 -and ($ownedProcesses.Count -ne 1 -or @($listener | Where-Object OwningProcess -ne $ownedProcesses[0].ProcessId).Count -gt 0)) {
    throw 'The configured port is owned by an unverified process. No gateway was started or stopped.'
}
$started = $false
if ($Start -and $ownedProcesses.Count -eq 0) {
    Start-ScheduledTask -TaskName $taskName
    $started = $true
    for ($attempt = 0; $attempt -lt 40; $attempt++) {
        Start-Sleep -Milliseconds 250
        $ownedProcesses = @(Get-OwnedGateway)
        $listener = @(Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue)
        if ($ownedProcesses.Count -eq 1 -and @($listener | Where-Object OwningProcess -eq $ownedProcesses[0].ProcessId).Count -gt 0) { break }
    }
    if ($ownedProcesses.Count -ne 1 -or @($listener | Where-Object OwningProcess -eq $ownedProcesses[0].ProcessId).Count -eq 0) {
        throw 'Independent task was started but exact gateway process/listener acceptance did not complete within ten seconds. Check runtime receipts; do not claim Ready.'
    }
}
$receipt = [ordered]@{
    recorded_utc = [DateTime]::UtcNow.ToString('o'); task_name = $taskName; task_registered = $true
    operator = $operator; startup_type = 'one_user_logon_task'; interactive_user = $true; task_run_level = $RunLevel
    periodic_trigger = $false; restart_policy_added = $false; gateway_path = $gateway
    configuration_path = $configuration; python_path = $PythonPath; port = $Port
    start_requested = [bool]$Start; started_by_this_run = $started
    gateway_process_id = $(if ($ownedProcesses.Count -eq 1) { $ownedProcesses[0].ProcessId } else { $null })
    endpoint_health_verified = $false; original_gateway_changed = $false
}
$receipt | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $runtime 'installation_receipt.json') -Encoding UTF8
$receipt | ConvertTo-Json -Depth 5
