$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class WinInetSettings {
    [DllImport("wininet.dll", SetLastError = true)]
    public static extern bool InternetSetOption(IntPtr handle, int option, IntPtr buffer, int length);
}
'@
$key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Software\Microsoft\Windows\CurrentVersion\Internet Settings', $true)
if (!$key) { throw 'Unable to access system proxy settings' }
function Read-Setting($name) {
    $value = $key.GetValue($name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    if ($null -eq $value) { return @{ value = $null } }
    return @{ value = $value; kind = $key.GetValueKind($name).ToString() }
}
function Restore-Settings($settings) {
    foreach ($setting in $settings) {
        $current = Read-Setting $setting.name
        if ($current.value -ne $setting.applied.value -or $current.kind -ne $setting.applied.kind) { continue }
        if ($null -eq $setting.previous.value) { $key.DeleteValue($setting.name, $false) }
        else { $key.SetValue($setting.name, $setting.previous.value, [Microsoft.Win32.RegistryValueKind]$setting.previous.kind) }
    }
}
function Refresh-Settings {
    foreach ($option in 39,37) { [void][WinInetSettings]::InternetSetOption([IntPtr]::Zero, $option, [IntPtr]::Zero, 0) }
}
try {
    if ($env:CAGE_PROXY_RESTORE) {
        Restore-Settings (ConvertFrom-Json ([IO.File]::ReadAllText($env:CAGE_PROXY_JOURNAL)))
        Refresh-Settings
        [IO.File]::Delete($env:CAGE_PROXY_JOURNAL)
        exit
    }
    $settings = @(
        @{ name = 'ProxyServer'; value = $env:CAGE_PROXY_TARGET; kind = 'String' }
        @{ name = 'ProxyOverride'; value = $env:CAGE_PROXY_EXCLUDE; kind = 'String' }
        @{ name = 'AutoConfigURL'; value = $null; kind = 'String' }
        @{ name = 'ProxyEnable'; value = 1; kind = 'DWord' }
    )
    $saved = @(
        foreach ($setting in $settings) {
            $applied = if ($null -eq $setting.value) { @{ value = $null } }
                else { @{ value = $setting.value; kind = $setting.kind } }
            @{ name = $setting.name; previous = (Read-Setting $setting.name); applied = $applied }
        }
    )
    $temp = $env:CAGE_PROXY_JOURNAL + '.tmp'
    [IO.File]::WriteAllText($temp, (ConvertTo-Json -InputObject $saved -Compress -Depth 5))
    [IO.File]::Move($temp, $env:CAGE_PROXY_JOURNAL)
    try {
        foreach ($setting in $settings) {
            if ($null -eq $setting.value) { $key.DeleteValue($setting.name, $false) }
            else { $key.SetValue($setting.name, $setting.value, [Microsoft.Win32.RegistryValueKind]$setting.kind) }
        }
        Refresh-Settings
    } catch {
        Restore-Settings (ConvertFrom-Json ([IO.File]::ReadAllText($env:CAGE_PROXY_JOURNAL)))
        Refresh-Settings
        [IO.File]::Delete($env:CAGE_PROXY_JOURNAL)
        throw
    }
} finally { $key.Dispose() }
