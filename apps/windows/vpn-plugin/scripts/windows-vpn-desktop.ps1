# Handle VPN control requests and restore saved VPN state at sign-in.
param([string]$Directory, [string]$Request, [switch]$Restore)
$ErrorActionPreference = 'Stop'
$OutputEncoding = [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
if (!$Directory) { throw 'The state directory is required' }
$stateFile = Join-Path $Directory 'vpn-state.json'
$configFile = Join-Path $Directory 'vpn-config.json'
$mutex = [Threading.Mutex]::new($false, 'Local\CageVpnDesktop')
$locked = $false
function Save-Json($path, $value) {
    $temp = $path + '.tmp'
    [IO.File]::WriteAllText($temp, ($value | ConvertTo-Json -Depth 100 -Compress), [Text.UTF8Encoding]::new($false))
    Move-Item -LiteralPath $temp -Destination $path -Force
}
function Profile {
    $p = Get-VpnConnection -Name 'Cage VPN Dev' -ErrorAction SilentlyContinue
    if ($p -and $p.PlugInApplicationID -ne $package.PackageFamilyName) { throw 'A VPN profile with the same name belongs to another application package' }
    return $p
}
function Connected { $p = Profile; return ($p -and $p.ConnectionStatus -eq 'Connected') }
function Control($action) {
    & (Join-Path $Directory 'windows-vpn.ps1') -Action $action | Out-Null
    $wanted = if ($action -eq 'Connect') { 'Connected' } else { 'Disconnected' }
    for ($i=0; $i -lt 100; $i++) {
        $p = Profile
        if (!$p -or $p.ConnectionStatus -eq $wanted) { return }
        Start-Sleep -Milliseconds 100
    }
    throw 'Timed out waiting for the VPN state to change'
}
function Configure {
    # Select the physical egress on every connection because interface indices may change between sessions.
    $candidates = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' | ForEach-Object {
        $a = Get-NetAdapter -InterfaceIndex $_.InterfaceIndex -ErrorAction SilentlyContinue
        $ip = Get-NetIPInterface -AddressFamily IPv4 -InterfaceIndex $_.InterfaceIndex -ErrorAction SilentlyContinue
        if ($a -and $a.HardwareInterface -and $a.Status -eq 'Up') {
            [pscustomobject]@{Name=$a.Name;Metric=($_.RouteMetric+$ip.InterfaceMetric)}
        }
    } | Sort-Object Metric,Name)
    if (!$candidates) { throw 'No physical egress interface is available' }
    & (Join-Path $Directory 'windows-vpn.ps1') -Action Configure -Config $configFile -BypassInterface $candidates[0].Name -Routes @('0.0.0.0/0') | Out-Null
}
function Startup($enabled) {
    $key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
    $name = 'CageVpnRestore'
    $script = Join-Path $Directory 'windows-vpn-desktop.ps1'
    $value = 'powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "' + $script + '" -Directory "' + $Directory + '" -Restore'
    $existing = (Get-ItemProperty -Path $key -ErrorAction SilentlyContinue).$name
    if ($existing -and $existing -ne $value) { throw 'A sign-in restore entry with the same name already exists' }
    if ($enabled) {
        New-Item -Path $key -Force | Out-Null
        Set-ItemProperty -Path $key -Name $name -Value $value
    } elseif ($existing) { Remove-ItemProperty -Path $key -Name $name }
}
try {
    $locked = $mutex.WaitOne(30000)
    if (!$locked) { throw 'Another VPN control operation is in progress' }
    $package = Get-AppxPackage -Name CageVpnDev
    $state = if (Test-Path $stateFile) { Get-Content $stateFile -Raw -Encoding UTF8 | ConvertFrom-Json } else {
        [pscustomobject]@{revision=0;enabled=$false;instanceId=[Guid]::NewGuid().ToString()}
    }
    if (!(Test-Path $stateFile)) { Save-Json $stateFile $state }
    if ($Restore) {
        if (!$state.enabled) { return }
        if (!$package) { throw 'The VPN component is not installed' }
        if (!(Connected)) {
            # Wait for physical networking at sign-in and preserve the saved setting if startup fails.
            for ($attempt=0; $attempt -lt 12; $attempt++) {
                try { Configure; Control 'Connect'; break } catch { if ($attempt -eq 11) { throw }; Start-Sleep -Seconds 5 }
            }
        }
        return
    }
    $requestData = Get-Content $Request -Raw -Encoding UTF8 | ConvertFrom-Json
    $action = $requestData.action
    if ($action -notin @('Status','Config','Enable','Disable','Apply')) { throw 'Invalid control action' }
    if ($action -notin @('Status','Config')) {
        if (!$package -and $action -ne 'Disable') { throw 'The VPN component is not installed' }
        if ($null -ne $requestData.expectedRevision -and $requestData.expectedRevision -ne $state.revision) { throw 'The configuration changed. Refresh and try again.' }
        if ($requestData.expectedInstance -and $requestData.expectedInstance -ne $state.instanceId) { throw 'The background service changed. Refresh and try again.' }
        $oldConfig = if (Test-Path $configFile) { [IO.File]::ReadAllText($configFile) } else { $null }
        $oldSettings = if ($package) { Join-Path $env:LOCALAPPDATA "Packages/$($package.PackageFamilyName)/LocalState/settings.json" } else { $null }
        $oldSettingsText = if ($oldSettings -and (Test-Path $oldSettings)) { [IO.File]::ReadAllText($oldSettings) } else { $null }
        $wasConnected = $package -and (Connected)
        $oldEnabled = $state.enabled
        try {
            if ($action -eq 'Disable') {
                if ($package -and (Profile) -and (Profile).ConnectionStatus -ne 'Disconnected') { Control 'Disconnect' }
                Startup $false
                $state.enabled = $false
            } else {
                if ($null -ne $requestData.config) { Save-Json $configFile $requestData.config }
                if (!(Test-Path $configFile)) { throw 'Proxy configuration is missing' }
                $connect = $action -eq 'Enable' -or $wasConnected -or $state.enabled
                if ($wasConnected) { Control 'Disconnect' }
                Configure
                if ($connect) { Control 'Connect' }
                Startup $connect
                $state.enabled = $connect
            }
            $state.revision++
            Save-Json $stateFile $state
        } catch {
            $failure = $_
            if ($oldConfig) { [IO.File]::WriteAllText($configFile,$oldConfig,[Text.UTF8Encoding]::new($false)) }
            else { Remove-Item $configFile -ErrorAction SilentlyContinue }
            try {
                if ($package -and (Connected)) { Control 'Disconnect' }
                if ($oldSettingsText) { [IO.File]::WriteAllText($oldSettings,$oldSettingsText,[Text.UTF8Encoding]::new($false)) }
                if ($wasConnected) { Control 'Connect' }
                Startup $oldEnabled
            } catch { throw "Operation failed: $failure. Restore failed: $_" }
            throw $failure
        }
    }
    $connected = $package -and (Connected)
    $phase = if (!$package) { 'unavailable' } elseif ($connected) { 'connected' } else { 'disconnected' }
    $message = if (!$package) { 'The VPN component is not installed' } elseif ($connected) { 'Proxy is on' } else { 'Proxy is off' }
    $status = @{protocolVersion=1;backendVersion=if($package){$package.Version.ToString()}else{''};backend='windows-vpn';instanceId=$state.instanceId;revision=$state.revision;phase=$phase;enabled=[bool]$connected;canToggle=[bool]$package;message=$message;capabilities=@()}
    $config = if ($action -eq 'Config' -and (Test-Path $configFile)) { Get-Content $configFile -Raw -Encoding UTF8 | ConvertFrom-Json } else { $null }
    @{status=$status;config=$config} | ConvertTo-Json -Depth 100 -Compress
} catch {
    if ($Restore) {
        Add-Content -LiteralPath (Join-Path $Directory 'vpn-restore.log') -Value ((Get-Date).ToString('o')+' '+$_.Exception.Message) -Encoding UTF8
    } else { @{error=$_.Exception.Message} | ConvertTo-Json -Compress }
    exit 1
} finally {
    if ($locked) { $mutex.ReleaseMutex() }
    $mutex.Dispose()
}
