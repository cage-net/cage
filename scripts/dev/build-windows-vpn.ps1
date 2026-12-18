# Build the Windows VPN app package inputs.
param([switch]$Release)
$ErrorActionPreference = 'Stop'
$root = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$source = Join-Path $root 'apps/windows/vpn-plugin'
$output = Join-Path $root 'build/windows-vpn'
$package = Join-Path $output 'package'
New-Item -ItemType Directory -Force $package | Out-Null
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
$vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (!$vs) { throw 'Visual Studio C++ tools were not found' }
$kits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits/10'
$sdk = Get-ChildItem (Join-Path $kits 'Include') -Directory | Where-Object { Test-Path (Join-Path $_.FullName 'cppwinrt/winrt/Windows.Networking.Vpn.h') } | Sort-Object { [version]$_.Name } -Descending | Select-Object -First 1
if (!$sdk) { throw 'Windows SDK was not found' }
$bin = Join-Path $kits "bin/$($sdk.Name)/x64"
$metadata = Join-Path $kits "UnionMetadata/$($sdk.Name)"
$cargoArgs = @('build','--locked','-p','ffi','--no-default-features','--features','tun,connection-history,post-quantum,script')
$profile = 'debug'
if ($Release) { $cargoArgs += '--release'; $profile = 'release' }
Push-Location $root
try { & cargo @cargoArgs; if ($LASTEXITCODE) { throw 'Rust core build failed' } } finally { Pop-Location }
$commands = @"
@echo off
call "$vs\VC\Auxiliary\Build\vcvars64.bat" >nul
if errorlevel 1 exit /b %errorlevel%
cd /d "$output"
"$bin\midlrt.exe" /winrt /nomidl /metadata_dir "$metadata" /I "$kits\Include\$($sdk.Name)\winrt" /I "$kits\Include\$($sdk.Name)\shared" /I "$kits\Include\$($sdk.Name)\um" /winmd "$package\CageVpn.winmd" "$source\CageVpn.idl" > metadata.log 2>&1
if errorlevel 1 exit /b %errorlevel%
cl /LD /nologo /utf-8 /std:c++17 /EHsc /O2 /MD /I "$kits\Include\$($sdk.Name)\cppwinrt" "$source\Host.cpp" /Fo:plugin.obj /link /DEF:"$source\plugin.def" /OUT:"$package\plugin.dll" "$root\target\$profile\ffi.lib" windowsapp.lib advapi32.lib bcrypt.lib crypt32.lib ntdll.lib secur32.lib ws2_32.lib userenv.lib ole32.lib shell32.lib iphlpapi.lib dnsapi.lib user32.lib dbghelp.lib /APPCONTAINER /SUBSYSTEM:WINDOWS
if errorlevel 1 exit /b %errorlevel%
cl /DCAGE_VPN_HOST /nologo /utf-8 /std:c++17 /EHsc /O2 /MD /I "$kits\Include\$($sdk.Name)\cppwinrt" "$source\Host.cpp" /Fo:host.obj /link /OUT:"$package\host.exe" "$root\target\$profile\ffi.lib" windowsapp.lib advapi32.lib bcrypt.lib crypt32.lib ntdll.lib secur32.lib ws2_32.lib userenv.lib ole32.lib shell32.lib iphlpapi.lib dnsapi.lib user32.lib dbghelp.lib /APPCONTAINER /SUBSYSTEM:WINDOWS
if errorlevel 1 exit /b %errorlevel%
cl /nologo /utf-8 /std:c++17 /EHsc /O2 /MD /I "$kits\Include\$($sdk.Name)\cppwinrt" "$source\Control.cpp" /Fo:control.obj /link /OUT:"$package\control.exe" windowsapp.lib /SUBSYSTEM:WINDOWS
exit /b %errorlevel%
"@
$commandFile = Join-Path $output 'compile.cmd'
[IO.File]::WriteAllText($commandFile, $commands, [Text.Encoding]::Default)
& cmd.exe /d /c $commandFile
if ($LASTEXITCODE) { throw 'VPN host build failed' }
Copy-Item -LiteralPath (Join-Path $source 'AppxManifest.xml') -Destination $package
# Reuse the existing application icon.
Copy-Item -LiteralPath (Join-Path $root 'apps/desktop/src-tauri/icons/128x128.png') -Destination (Join-Path $package 'logo.png')
Write-Output "VPN package directory: $package"
