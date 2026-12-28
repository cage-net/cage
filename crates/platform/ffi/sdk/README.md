# Experimental Cage C SDK

The SDK workflow assembles five downloads from nine native build jobs.
Release archives use `libcage-v<version>-<platform>` with `.tar.gz` for
Linux and macOS and `.zip` for Windows, Android and iOS. Verify the archive
against the release checksum inventory before extracting it. CI also keeps
single-target intermediates with flat lib/ and bin/ directories.

Use headers and binaries from the same package. VERSION identifies the SDK
version, REVISION the source commit and ABI the C interface generation.
Compare `cage_abi_version()` with `CAGE_ABI_VERSION` before using a separately
deployed library. `cage_version()` returns a borrowed string. The ABI is
experimental. Increment the ABI number when changing existing call contracts.

The public entry point is `include/cage.h`. It selects mobile declarations
by target. Keep the entire include directory together. Mobile sessions use
callbacks provided by the host. The host owns the VPN service, system network
settings and extension lifecycle. Read the ownership rules in the headers.
See `example.c` for a minimal route lookup using UTF-8 Cage JSON.

| Platform | Shared library | Static library |
| --- | --- | --- |
| Linux, Android | `lib/<arch>/libcage.so` | `lib/<arch>/libcage.a` |
| macOS | `lib/libcage.dylib` | `lib/libcage.a` |
| iOS | — | `lib/Cage.xcframework` |
| Windows | `bin/<arch>/cage.dll` (import library `lib/<arch>/cage.lib`) | `lib/<arch>/cage_static.lib` |

## Linux

Built natively on Ubuntu 24.04 (glibc), x86_64 and aarch64, with default FFI
features. From the extracted directory, choose shared or static linkage.

```sh
arch=$(uname -m)
cc -Iinclude example.c -L"lib/$arch" -lcage -o shared
LD_LIBRARY_PATH="$PWD/lib/$arch" ./shared
cc -Iinclude example.c "lib/$arch/libcage.a" -lresolv -lgcc_s -lutil -lrt -lpthread -lm -ldl -lc -o static
./static
```

## Windows

Use an MSVC Developer PowerShell matching the target. Choose x86_64 or
aarch64. Deploy cage.dll alongside the executable for dynamic loading.
Static linkage uses the Windows SDK libraries listed in native.rsp.
Both examples use the dynamic MSVC CRT.

```powershell
$arch = "x86_64"
cl.exe /MD /std:c11 /Iinclude /c example.c
link.exe "/out:bin/$arch/shared.exe" example.obj "lib/$arch/cage.lib"
& "./bin/$arch/shared.exe"
link.exe /out:static.exe example.obj "lib/$arch/cage_static.lib" "@lib/$arch/native.rsp"
./static.exe
```

## macOS

Universal Intel and Apple silicon binaries use the `ffi-macos` profile.
The dylib install name is `@rpath/libcage.dylib`. Adjust the executable's
runpath to match the deployed location.

```sh
cc -Iinclude example.c -Llib -lcage -Wl,-rpath,@executable_path/lib -o shared
./shared
cc -Iinclude example.c lib/libcage.a @lib/native.rsp -lbsm -lc++ -o static
./static
```

## Mobile

Mobile builds use the repository's `ffi-mobile` feature profile.

- Android API 26+, arm64-v8a and x86_64. Link the C library from native code.
  The shared object does not include application JNI methods. The static archive
  requires libc++, dl, m and log.
- iOS 17+. Add `lib/Cage.xcframework` as a static dependency in Xcode.
  Includes arm64 devices and arm64/x86_64 simulators. Import the C header
  through a bridging header for Swift.

## Local build

From the repository root on a matching Linux host, run
`bash scripts/release/build-lib.sh linux-$(uname -m) /tmp/cage-sdk`.
The output directory must be new. For Android use `android-arm64-v8a` or
`android-x86_64` on Linux x86_64 with `ANDROID_NDK_HOME` set. For iOS
use `ios` on macOS with Xcode. Mobile builds install Rust targets via rustup.

For macOS use the same script with `macos-aarch64` or `macos-x86_64`
on the matching host. On Windows with Visual Studio C++ tools and native
MSVC Rust, run `./scripts/release/build-lib.ps1 -Platform windows-x86_64 -OutputDir build/sdk`
in PowerShell 7.3+ or select `windows-aarch64` on ARM64.
