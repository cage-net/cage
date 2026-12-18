# Install, update, or manage the Cage Windows service.
[CmdletBinding()]
param(
    [ValidateSet('Install','Update','Uninstall','Start','Stop','Status')][string]$Action = 'Status',
    [string]$Binary,
    [string]$NetFilterApi,
    [string]$ControlUser = [Security.Principal.WindowsIdentity]::GetCurrent().Name,
    # Leave capture unset to keep configured listeners (explicitly pass netfilter when cage_nf2 is deployed).
    [ValidateSet('','windows','netfilter','listeners')][string]$Backend = '',
    [switch]$AutoStart
)
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$OutputEncoding = [Console]::OutputEncoding
$installRoot = Join-Path $env:ProgramFiles 'Cage Service'
$stateRoot = Join-Path $env:ProgramData 'Cage'
$installedBinary = Join-Path $installRoot 'cage.exe'
$installedApi = Join-Path $installRoot 'nfapi.dll'
$managedApi = Join-Path (Join-Path $stateRoot 'drivers') 'nfapi.dll'
$configPath = Join-Path $stateRoot 'config.json'
$statePath = Join-Path $stateRoot 'state.json'
$endpoint = '\\.\pipe\cage-service'
. (Join-Path $PSScriptRoot 'windows-service-permissions.ps1')

function Invoke-Sc([string[]]$Arguments) {
    & sc.exe @Arguments | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "Service command failed: $($Arguments[0])" }
}
function Stop-Backend([bool]$WaitProcess = $true) {
    $service = Get-Service -Name Cage -ErrorAction SilentlyContinue
    if ($service -and $service.Status -ne 'Stopped') {
        $serviceProcessId = if ($WaitProcess) { (Get-CimInstance Win32_Service -Filter "Name='Cage'").ProcessId }
        $process = if ($serviceProcessId) { Get-Process -Id $serviceProcessId -ErrorAction SilentlyContinue }
        # Stop-Service may enumerate dependents; the delegated account only has
        # QUERY_STATUS / START / STOP on this one service.
        Invoke-Sc -Arguments @('stop','Cage')
        $service.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(40))
        if ($process -and -not $process.WaitForExit(10000)) { throw 'Replacement canceled because the backend is still running' }
    }
}
function Start-Backend {
    Start-Service -Name Cage
    (Get-Service Cage).WaitForStatus('Running', [TimeSpan]::FromSeconds(40))
    $reply = & $installedBinary ctl --endpoint $endpoint status
    if ($LASTEXITCODE -ne 0) { throw 'The background service is not ready' }
    return ($reply | ConvertFrom-Json).status
}

if ($Action -eq 'Status') {
    Get-Service -Name Cage -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $installedBinary) { & $installedBinary ctl --endpoint $endpoint status }
    return
}
switch ($Action) {
    'Stop' { Stop-Backend -WaitProcess $false; return }
    'Start' { Start-Backend; return }
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not ([Security.Principal.WindowsPrincipal]$identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Managing the service requires administrator privileges'
}
switch ($Action) {
    'Uninstall' {
        Stop-Backend
        # Best-effort clear persistent CAGE_KILLSWITCH_PROVIDER WFP rules when supported by CLI.
        if (Test-Path -LiteralPath $installedBinary) {
            try { & $installedBinary kill-switch disarm 2>$null | Out-Null } catch {}
        }
        Invoke-Sc -Arguments @('delete','Cage')
        Write-Output 'Service removed. The executable, configuration, and backups were kept.'
        return
    }
}
if (-not $Binary) { throw 'Specify the backend executable to install' }
if ($Backend -eq 'windows') { throw 'The ALE backend is not supported by the service; choose netfilter or listeners' }
$source = (Resolve-Path -LiteralPath $Binary).Path
if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw 'Invalid backend executable' }
$apiSource = if ($NetFilterApi) { (Resolve-Path -LiteralPath $NetFilterApi).Path }
if ($Backend -eq 'netfilter' -and -not $apiSource -and -not (Test-Path -LiteralPath $installedApi) -and -not (Test-Path -LiteralPath $managedApi)) {
    throw 'NetFilter capture requires an externally supplied C API DLL (via -NetFilterApi or %ProgramData%\Cage\drivers\nfapi.dll)'
}
$version = & $source version --json | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or $version.protocolVersion -ne 1) { throw 'Incompatible backend control protocol' }
$existing = Get-Service -Name Cage -ErrorAction SilentlyContinue
if ($Action -eq 'Update' -and -not $existing) { throw 'The background service is not installed' }
if ($existing -and $Action -eq 'Install') { throw 'The service is already installed. Use Update.' }
New-Item -ItemType Directory -Force -Path $installRoot,$stateRoot | Out-Null
# Only SYSTEM and administrators may write program and configuration files. The control user accesses the service through a restricted pipe.
& icacls.exe $installRoot /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Host
if ($LASTEXITCODE -ne 0) { throw 'Could not set permissions on the program directory' }
& icacls.exe $stateRoot /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Host
if ($LASTEXITCODE -ne 0) { throw 'Could not set permissions on the configuration directory' }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss-ffff'
$backup = Join-Path $stateRoot "backups\$stamp"
New-Item -ItemType Directory -Force -Path $backup | Out-Null
$staged = Join-Path $installRoot "cage-$stamp.exe"
Copy-Item -LiteralPath $source -Destination $staged
if ((Get-FileHash -LiteralPath $source).Hash -ne (Get-FileHash -LiteralPath $staged).Hash) { throw 'The copied backend executable failed verification' }
$wasRunning = $existing -and $existing.Status -eq 'Running'
Stop-Backend
foreach ($path in @($installedBinary,$installedApi,$configPath,$statePath)) {
    if (Test-Path -LiteralPath $path) { Copy-Item -LiteralPath $path -Destination $backup }
}
try {
    if (-not $existing) {
        $sid = ([Security.Principal.NTAccount]$ControlUser).Translate([Security.Principal.SecurityIdentifier]).Value
        # Preserve explicit capture selection in the v1 driver declaration.
        if ($Backend -and -not (Test-Path -LiteralPath $configPath)) {
            $document = @{ capture=@{ netfilter=@{ enabled=($Backend -eq 'netfilter') } } }
            [IO.File]::WriteAllText($configPath, ($document | ConvertTo-Json -Depth 4), [Text.UTF8Encoding]::new($false))
        }
    }
    Move-Item -LiteralPath $staged -Destination $installedBinary -Force
    if ($apiSource) {
        Copy-Item -LiteralPath $apiSource -Destination $installedApi -Force
        if ((Get-FileHash -LiteralPath $apiSource).Hash -ne (Get-FileHash -LiteralPath $installedApi).Hash) { throw 'The copied NetFilter API DLL failed verification' }
    }
    if (-not $existing) {
        $serviceCommand = '"{0}" daemon --service --config "{1}" --state "{2}" --endpoint "{3}" --allowed-sid {4}' -f $installedBinary,$configPath,$statePath,$endpoint,$sid
        Invoke-Sc -Arguments @('create','Cage','binPath=', $serviceCommand, 'start=', $(if($AutoStart){'auto'}else{'demand'}), 'DisplayName=', 'Cage')
        Invoke-Sc -Arguments @('failure','Cage','reset=','86400','actions=','restart/5000/restart/15000/restart/60000')
        Invoke-Sc -Arguments @('failureflag','Cage','1')
        Grant-CageServiceControl -ControlSid $sid
    }
    $status = Start-Backend
    if ($status.backendVersion -ne $version.version) { throw 'Backend version verification failed' }
    if (Test-Path -LiteralPath $statePath) {
        $saved = Get-Content -LiteralPath $statePath -Raw | ConvertFrom-Json
        if ($status.enabled -ne $saved.enabled -or $status.revision -ne $saved.revision) { throw 'Restored backend settings failed verification' }
    }
    Write-Output "Background service is ready. Backup: $backup"
} catch {
    $failure = $_
    Stop-Backend
    if ($existing) {
        foreach ($path in @($installedBinary,$installedApi,$configPath,$statePath)) {
            $old = Join-Path $backup ([IO.Path]::GetFileName($path))
            if (Test-Path -LiteralPath $old) { Copy-Item -LiteralPath $old -Destination $path -Force }
        }
        if ($wasRunning) { Start-Backend | Out-Host }
    } else {
        if (Get-Service Cage -ErrorAction SilentlyContinue) { Invoke-Sc -Arguments @('delete','Cage') }
    }
    throw $failure
}
