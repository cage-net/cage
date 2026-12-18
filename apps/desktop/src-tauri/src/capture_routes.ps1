$ErrorActionPreference = 'Stop'
$index = [uint32]$env:CAGE_TUN_INDEX
$prefixes = @($env:CAGE_TUN_ROUTES -split ',' | Where-Object { $_ })
$ipv6Address = 'fd00:6361:6765::1'
function Remove-Route($prefix) {
    $hop = if ($prefix.Contains(':')) { '::' } else { '0.0.0.0' }
    Remove-NetRoute -InterfaceIndex $index -DestinationPrefix $prefix -NextHop $hop -PolicyStore ActiveStore -Confirm:$false
}
if ($env:CAGE_TUN_REMOVE -eq '1') {
    foreach ($prefix in $prefixes) { Remove-Route $prefix }
    if ($prefixes | Where-Object { $_.Contains(':') }) {
        Remove-NetIPAddress -InterfaceIndex $index -IPAddress $ipv6Address -PolicyStore ActiveStore -Confirm:$false
    }
    exit
}
$addedAddress = $false
$added = @()
try {
    if ($prefixes | Where-Object { $_.Contains(':') }) {
        New-NetIPAddress -InterfaceIndex $index -IPAddress $ipv6Address -PrefixLength 128 -PolicyStore ActiveStore | Out-Null
        $addedAddress = $true
    }
    foreach ($prefix in $prefixes) {
        $hop = if ($prefix.Contains(':')) { '::' } else { '0.0.0.0' }
        New-NetRoute -InterfaceIndex $index -DestinationPrefix $prefix -NextHop $hop -RouteMetric 1 -PolicyStore ActiveStore | Out-Null
        $added += $prefix
    }
} catch {
    foreach ($prefix in $added) { try { Remove-Route $prefix } catch {} }
    if ($addedAddress) {
        Remove-NetIPAddress -InterfaceIndex $index -IPAddress $ipv6Address -PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue
    }
    throw
}
