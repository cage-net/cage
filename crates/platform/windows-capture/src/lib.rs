#![cfg(all(target_os = "windows", feature = "netfilter"))]
#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(all(test, feature = "internal-diagnostics"))]
mod fixture;
pub mod netfilter;
mod routing;
mod tcp;

fn error(error: impl std::fmt::Display) -> String {
    error.to_string()
}
