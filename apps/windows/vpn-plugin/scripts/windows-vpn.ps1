# Configure and manage the development Windows VPN profile.
param(
    [ValidateSet('Configure','Connect','Disconnect','Status','Remove')][string]$Action = 'Status',
    [string]$Config,
    [string]$BypassInterface,
    [string[]]$Routes,
    [string]$Address = '10.254.254.2',
    [string]$Address6 = 'fdfe:dcba:9876::2'
)
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -ne 'Desktop') { throw 'Use Windows PowerShell 5.1 to manage the VPN package' }
$profileName = 'Cage VPN Dev'
$package = Get-AppxPackage -Name CageVpnDev
if (!$package) { throw 'The Cage VPN package is not installed' }
$local = Join-Path $env:LOCALAPPDATA "Packages/$($package.PackageFamilyName)/LocalState"
function Invoke-VpnControl([string]$command) {
    $profile = Get-VpnConnection -Name $profileName -ErrorAction Stop
    if ($profile.PlugInApplicationID -ne $package.PackageFamilyName) { throw 'A VPN profile with the same name belongs to another application package' }
    $mutex = [Threading.Mutex]::new($false,('Local\CageVpnControl-'+$package.PackageFamilyName))
    $locked = $false
    try {
    $locked = $mutex.WaitOne(0)
    if (!$locked) { throw 'Another VPN control operation is in progress' }
    if (!("CageVpnActivation" -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
[ComImport, Guid("2e941141-7f97-4756-ba1d-9decde894a3d"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
interface IVpnApplicationActivationManager {
    [PreserveSig] int ActivateApplication([MarshalAs(UnmanagedType.LPWStr)] string id, [MarshalAs(UnmanagedType.LPWStr)] string args, uint options, out uint pid);
    [PreserveSig] int ActivateForFile(IntPtr id, IntPtr items, IntPtr verb, out uint pid);
    [PreserveSig] int ActivateForProtocol(IntPtr id, IntPtr items, out uint pid);
}
public static class CageVpnActivation {
    public static uint Launch(string id, string args) {
        var manager = (IVpnApplicationActivationManager)Activator.CreateInstance(Type.GetTypeFromCLSID(new Guid("45BA127D-10A8-46EA-8AB7-56EA9078943C")));
        try {
            uint pid;
            Marshal.ThrowExceptionForHR(manager.ActivateApplication(id, args, 2, out pid));
            return pid;
        } finally { Marshal.FinalReleaseComObject(manager); }
    }
}
'@
    }
    $requestId = [Guid]::NewGuid().ToString()
    $request = @{id=$requestId;action=$command} | ConvertTo-Json
    [IO.File]::WriteAllText((Join-Path $local 'control-request.json'),$request,[Text.UTF8Encoding]::new($false))
    $null = [CageVpnActivation]::Launch(($package.PackageFamilyName+'!App'),'')
    for ($attempt=0; $attempt -lt 300; $attempt++) {
        $result = Get-Content (Join-Path $local 'control-result.json') -Raw -ErrorAction SilentlyContinue | ConvertFrom-Json -ErrorAction SilentlyContinue
        if ($result -and $result.id -eq $requestId) {
            if ($result.status -ne 0) { throw "VPN control operation failed: $($result.status)" }
            return
        }
        Start-Sleep -Milliseconds 100
    }
    throw 'VPN control operation timed out'
    } finally {
        if ($locked) { $mutex.ReleaseMutex() }
        $mutex.Dispose()
    }
}
switch ($Action) {
    Configure {
        if (!$Config -or !$BypassInterface -or !$Routes) { throw 'Specify the configuration, egress adapter, and capture routes' }
        $profile = Get-VpnConnection -Name $profileName -ErrorAction SilentlyContinue
        if ($profile -and $profile.ConnectionStatus -ne 'Disconnected') { throw 'Disconnect the VPN first' }
        if ($profile -and $profile.PlugInApplicationID -ne $package.PackageFamilyName) { throw 'A VPN profile with the same name belongs to another application package' }
        $adapter = Get-NetAdapter -Name $BypassInterface -ErrorAction Stop
        if ($adapter.Status -ne 'Up' -or !$adapter.HardwareInterface) { throw 'Select a connected physical adapter for egress' }
        $proxy = Get-Content -LiteralPath $Config -Raw -Encoding UTF8 | ConvertFrom-Json
        $ip4 = [Net.IPAddress]::Parse($Address)
        $ip6 = [Net.IPAddress]::Parse($Address6)
        if ($ip4.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) { throw 'Invalid IPv4 tunnel address' }
        if ($ip6.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetworkV6 -or $ip6.ScopeId -ne 0 -or $Address6.Contains('%')) { throw 'Invalid IPv6 tunnel address' }
        $parsedRoutes = @($Routes | ForEach-Object {
            $parts = $_.Split('/')
            if ($parts.Count -ne 2) { throw "Invalid route format: $_" }
            $ip = [Net.IPAddress]::Parse($parts[0])
            $prefix = [int]$parts[1]
            $is6 = $ip.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetworkV6
            $maxPrefix = if ($is6) { 128 } else { 32 }
            if ($prefix -lt 0 -or $prefix -gt $maxPrefix -or $parts[0].Contains('%')) { throw "Invalid route: $_" }
            @{address=$ip.ToString();prefix=$prefix}
        })
        New-Item -ItemType Directory -Force $local | Out-Null
        $settings = @{interfaceIndex=$adapter.ifIndex;address=$ip4.ToString();address6=$ip6.ToString();routes=$parsedRoutes;proxyConfig=$proxy} | ConvertTo-Json -Depth 100
        [IO.File]::WriteAllText((Join-Path $local 'settings.json'), $settings, [Text.UTF8Encoding]::new($false))
        if (!$profile) {
            Add-VpnConnection -Name $profileName -ServerAddress '192.0.2.1' -PlugInApplicationID $package.PackageFamilyName -CustomConfiguration '<cage/>' -SplitTunneling -Force | Out-Null
        }
        Write-Output "Configuration saved to: $local/settings.json"
    }
    Connect {
        Invoke-VpnControl 'Connect'
    }
    Disconnect {
        Invoke-VpnControl 'Disconnect'
    }
    Status {
        Get-VpnConnection -Name $profileName | Select-Object Name,ConnectionStatus,PlugInApplicationID
        Get-Content (Join-Path $local 'vpn.log') -Tail 15 -ErrorAction SilentlyContinue
    }
    Remove {
        $profile = Get-VpnConnection -Name $profileName -ErrorAction SilentlyContinue
        if ($profile -and $profile.ConnectionStatus -ne 'Disconnected') { throw 'Disconnect the VPN first' }
        if ($profile -and $profile.PlugInApplicationID -ne $package.PackageFamilyName) { throw 'A VPN profile with the same name belongs to another application package' }
        if ($profile) { Remove-VpnConnection -Name $profileName -Force }
        Remove-AppxPackage -Package $package.PackageFullName
    }
}
