# Package, sign, and install the development Windows VPN app.
param([Parameter(Mandatory)][string]$CertificateThumbprint, [switch]$Build)
$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -ne 'Desktop') { throw 'Use Windows PowerShell 5.1 to install the application package' }
if ($Build) { & "$PSScriptRoot/build-windows-vpn.ps1" }
$root = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$output = Join-Path $root 'build/windows-vpn'
$package = Join-Path $output 'package'
$certificate = Get-Item "Cert:/CurrentUser/My/$CertificateThumbprint"
if (!$certificate.HasPrivateKey) { throw 'The signing certificate has no private key' }
$manifest = [xml](Get-Content (Join-Path $package 'AppxManifest.xml') -Raw)
$manifest.Package.Identity.Publisher = $certificate.Subject
$installed = Get-AppxPackage -Name CageVpnDev
$revision = if ($installed) { ([version]$installed.Version).Revision + 1 } else { 1 }
$manifest.Package.Identity.Version = "0.1.0.$revision"
$manifest.Save((Join-Path $package 'AppxManifest.xml'))
$kits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits/10/bin'
$sdk = Get-ChildItem $kits -Directory | Where-Object { Test-Path (Join-Path $_.FullName 'x64/makeappx.exe') } | Sort-Object { [version]$_.Name } -Descending | Select-Object -First 1
$appx = Join-Path $output 'CageVpnDev.appx'
& (Join-Path $sdk.FullName 'x64/makeappx.exe') pack /d $package /p $appx /o
if ($LASTEXITCODE) { throw 'Application packaging failed' }
& (Join-Path $sdk.FullName 'x64/signtool.exe') sign /fd SHA256 /sha1 $CertificateThumbprint $appx
if ($LASTEXITCODE) { throw 'Application signing failed' }
Add-AppxPackage -Path $appx -ForceApplicationShutdown
Get-AppxPackage -Name CageVpnDev | Select-Object Name,PackageFamilyName,Version,Status
