//! Global allocator shared by product entry points; falls back to the system allocator when no feature is enabled.
//! Replaces only Rust allocations; does not override C, Swift, or system framework malloc/free.

#[cfg(all(feature = "mimalloc", feature = "jemalloc"))]
compile_error!("mimalloc and jemalloc cannot be enabled simultaneously");

#[cfg(all(
    feature = "jemalloc",
    not(any(target_os = "linux", target_os = "macos"))
))]
compile_error!("jemalloc is only supported on Linux and macOS; use mimalloc or the system allocator on other platforms");

#[cfg(feature = "mimalloc")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(all(
    feature = "jemalloc",
    not(feature = "mimalloc"),
    any(target_os = "linux", target_os = "macos")
))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub const ALLOCATOR: &str = if cfg!(feature = "mimalloc") {
    "mimalloc"
} else if cfg!(all(
    feature = "jemalloc",
    any(target_os = "linux", target_os = "macos")
)) {
    "jemalloc"
} else {
    "system"
};

