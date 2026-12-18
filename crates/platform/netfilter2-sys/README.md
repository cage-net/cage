# netfilter2-sys

Standalone Rust FFI crate for the NetFilter2 SDK C API, providing constants, packed struct layouts, callbacks, and function declarations. Targets only the C API `nfapi.dll` (not the C++ virtual-interface build).

The safe wrapper lives in `netfilter2`, which enables `default-features = false, features = ["dynamic"]` and loads the DLL via `dynamic::Api` without linking `nfapi.lib` or copying SDK binaries.

Enable `static-link` explicitly to link against the import library in `NFAPI_LIB_DIR` (defaults to this crate's `lib/` directory; on Windows the build script copies the DLL to the output directory):

```powershell
cargo run -p netfilter2-sys --features static-link --example demo
```

Running the demo requires administrator privileges and a pre-installed compatible driver. ABI layout tests run without loading the driver:

```powershell
cargo test -p netfilter2-sys --no-default-features
```
