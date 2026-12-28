#Requires -Version 7.3
param(
    [Parameter(Mandatory)][ValidateSet('windows-x86_64', 'windows-aarch64')][string]$Platform,
    [Parameter(Mandatory)][string]$OutputDir,
    [switch]$Dev
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
$arch = if ($Platform -eq 'windows-aarch64') { 'arm64' } else { 'amd64' }
$target = $Platform.Substring(8) + '-pc-windows-msvc'
if ((rustc -vV) -notcontains "host: $target") { throw "Expected native $target Rust toolchain" }

$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio/Installer/vswhere.exe'
$vs = & $vswhere -latest -products '*' -property installationPath
if (!$vs) { throw 'Visual Studio C++ tools required' }
& "$vs/Common7/Tools/Launch-VsDevShell.ps1" -SkipAutomaticLocation -Arch $arch
$out = (New-Item -ItemType Directory -Path $OutputDir).FullName
New-Item -ItemType Directory -Path "$out/include", "$out/lib" | Out-Null
$sdk = 'crates/platform/ffi/sdk'
Copy-Item "$sdk/cage.h" "$out/include/"
Copy-Item "$sdk/cage" "$out/include/" -Recurse
Copy-Item "$sdk/example.c", "$sdk/README.md", 'LICENSE' $out
git rev-parse HEAD | Set-Content "$out/REVISION"

$profile = if ($Dev) { 'dev' } else { 'release' }
$dir = if ($Dev) { 'debug' } else { 'release' }
$targetDir = $env:CARGO_TARGET_DIR ?? 'target'
cargo rustc --locked --profile $profile -p ffi --lib --crate-type staticlib -- "--print=native-static-libs=$out/lib/native.rsp"
Copy-Item "$targetDir/$dir/ffi.lib" "$out/lib/cage_static.lib"
# windows-targets import libraries live in Cargo's registry. Resolve their
# Win32 symbols using the consumer's Windows SDK instead.
$native = (Get-Content "$out/lib/native.rsp" -Raw) -split '\s+' |
    Where-Object { $_ -and $_ -notmatch '^windows\.[0-9.]+\.lib$' }
$native += 'crypt32.lib secur32.lib ole32.lib shell32.lib iphlpapi.lib dnsapi.lib user32.lib psapi.lib'
$native -join ' ' | Set-Content "$out/lib/native.rsp" -Encoding ascii

# Build the DLL from the public C exports so its import library names cage.dll.
$work = [System.IO.Directory]::CreateTempSubdirectory('cage-sdk-')
$originalPath = $env:PATH
Push-Location $work.FullName
try {
    @('LIBRARY cage.dll', 'EXPORTS', 'cage_version', 'cage_abi_version', 'engine_create', 'engine_destroy',
      'engine_decide', 'engine_uses_domain', 'engine_dns_capture_protocols',
      'engine_bypass_cidr_json', 'engine_bypass_ports_json', 'free_string') |
        Set-Content cage.def -Encoding ascii
    New-Item -ItemType Directory -Path "$out/bin" | Out-Null
    $machine = if ($arch -eq 'arm64') { 'ARM64' } else { 'X64' }
    link.exe /nologo /dll "/machine:$machine" /def:cage.def /implib:cage.lib "/out:$out/bin/cage.dll" "$out/lib/cage_static.lib" "@$out/lib/native.rsp"
    Copy-Item cage.lib "$out/lib/"
    cl.exe /nologo /W4 /WX /MD /std:c11 "/I$out/include" /c "$out/example.c"
    link.exe /nologo /out:shared.exe example.obj "$out/lib/cage.lib"
    $env:PATH = "$out/bin;$env:PATH"
    ./shared.exe
    link.exe /nologo /out:static.exe example.obj "$out/lib/cage_static.lib" "@$out/lib/native.rsp"
    ./static.exe
} finally {
    $env:PATH = $originalPath
    Pop-Location
    if ($work.Parent.FullName -eq (Get-Item ([IO.Path]::GetTempPath())).FullName.TrimEnd('\') -and $work.Name.StartsWith('cage-sdk-')) {
        Remove-Item -LiteralPath $work.FullName -Recurse -Force
    }
}
