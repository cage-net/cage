# Prepare the pinned native toolchain used by the Windows build (Stage 1, zero secrets).
$ErrorActionPreference = 'Stop'

# Exclude CI workspace and Cargo cache from Windows Defender real-time scanning so MSVC/Cargo
# builds do not spend 2x time scanning intermediate .obj/.rlib files on ephemeral runners.
if ($env:GITHUB_ACTIONS -eq 'true') {
  try {
    $exclusions = @($env:GITHUB_WORKSPACE, $env:RUNNER_TEMP, (Join-Path $env:USERPROFILE '.cargo')) | Where-Object { $_ }
    Add-MpPreference -ExclusionPath $exclusions -ErrorAction SilentlyContinue
  } catch {}
}

$root = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$vendor = (Get-Content -LiteralPath (Join-Path $root 'release/vendor-inputs.json') -Raw | ConvertFrom-Json).windowsNasm
$nasmVersion = $vendor.version
$nasmUrl = $vendor.url
$nasmHash = $vendor.sha256.ToLowerInvariant()
if (([Uri]$nasmUrl).Scheme -ne 'https') { throw 'Pinned NASM URL must use HTTPS' }

$nasmArchive = Join-Path $env:RUNNER_TEMP "nasm-$nasmVersion-win64.zip"
Invoke-WebRequest $nasmUrl -OutFile $nasmArchive
$actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $nasmArchive).Hash.ToLowerInvariant()
if ($actual -ne $nasmHash) {
  throw "Pinned NASM archive hash mismatch: expected $nasmHash, got $actual"
}
Expand-Archive -LiteralPath $nasmArchive -DestinationPath $env:RUNNER_TEMP -Force
$nasmDir = Join-Path $env:RUNNER_TEMP "nasm-$nasmVersion"
& (Join-Path $nasmDir 'nasm.exe') -v
if ($LASTEXITCODE -ne 0) { throw 'NASM is not usable' }
"$nasmDir" >> $env:GITHUB_PATH

# The hosted windows-2025 image includes LLVM, which bindgen uses through libclang.
$libclangDir = if ($env:LIBCLANG_PATH) { $env:LIBCLANG_PATH } else { Join-Path $env:ProgramFiles 'LLVM/bin' }
if (-not (Test-Path -LiteralPath (Join-Path $libclangDir 'libclang.dll') -PathType Leaf)) {
  throw "libclang.dll not found in $libclangDir"
}
"LIBCLANG_PATH=$libclangDir" >> $env:GITHUB_ENV
Write-Host "LIBCLANG_PATH=$libclangDir"
cmake --version
if ($LASTEXITCODE -ne 0) { throw 'CMake is not usable' }
