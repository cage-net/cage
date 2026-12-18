# netfilter2

Safe Rust wrapper around the NetFilter2 SDK C API, built on `netfilter2-sys`.

- `netfilter2-sys`: raw ABI, constants, structs, callbacks, function declarations, and dynamic DLL symbol loading.
- `netfilter2`: absolute path validation, process path conversion, error types, and driver session lifecycle management.
- `windows-capture::netfilter`: Cage routing, session handling, forwarding, and application filtering.

`Api::load` loads the C API DLL; `Api::attach` returns a `Driver` owning the callback table and library handle. `Driver::set_rules` installs a slice of rules; dropping `Driver` clears rules, calls `nf_free` to drain callback threads, and releases the callback table and DLL. At most one wrapper driver session is allowed per process; initialization failures release the slot.

`attach` is `unsafe`: callbacks must satisfy the SDK threading and ABI contracts, must never unwind, and any external state they reference must outlive `Driver`. Never drop `Driver` from inside a callback, and do not mix raw init/free calls with the wrapper. Packet injection continues to use raw function pointers through `Api::raw()`.

This crate enables only `netfilter2-sys`'s `dynamic` feature and never links an import library or copies DLLs. Driver deployment and policy management belong to the caller.

```powershell
cargo test -p netfilter2
```
