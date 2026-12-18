use profile::{
    FileStore,
    commands::{self, Command},
};
use serde::Deserialize;
use std::ffi::{CString, c_char};

#[derive(Deserialize)]
struct Request {
    directory: std::path::PathBuf,
    command: Command,
}

#[derive(Deserialize)]
struct GistRequest {
    token: String,
    password: String,
    timestamp: String,
    request: profile::sync::SyncRequest,
}

/// The caller provides UTF-8 JSON and owns the returned string until freeing it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mobile_profile_command(
    input: *const u8,
    length: usize,
    error: *mut u8,
    capacity: usize,
) -> *mut c_char {
    unsafe {
        exchange(input, length, error, capacity, |bytes| {
            let request: Request = serde_json::from_slice(bytes).map_err(|_| "Invalid profile request")?;
            commands::run(&FileStore::in_directory(request.directory), request.command)
                .map_err(|error| error.to_string())
        })
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn mobile_profile_sync(
    input: *const u8,
    length: usize,
    error: *mut u8,
    capacity: usize,
) -> *mut c_char {
    unsafe {
        exchange(input, length, error, capacity, |bytes| {
            let request: GistRequest = serde_json::from_slice(bytes).map_err(|_| "Invalid sync request")?;
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| "Failed to start profile sync")?;
            runtime.block_on(profile::cloud_sync::profiles::synchronize(
                request.token,
                request.password,
                request.timestamp,
                request.request,
            ))
        })
    }
}

pub(super) unsafe fn exchange<T: serde::Serialize>(
    input: *const u8,
    length: usize,
    error: *mut u8,
    capacity: usize,
    run: impl FnOnce(&[u8]) -> Result<T, String>,
) -> *mut c_char {
    let result = (|| {
        if input.is_null() || length > 64 * 1024 * 1024 || length > isize::MAX as usize {
            return Err("Failed to read profile request".to_owned());
        }
        let bytes = unsafe { std::slice::from_raw_parts(input, length) };
        let response = run(bytes)?;
        let json = serde_json::to_vec(&response).map_err(|_| "Failed to read profile")?;
        CString::new(json).map_err(|_| "Failed to read profile".to_owned())
    })();
    match result {
        Ok(result) => result.into_raw(),
        Err(message) => {
            if !error.is_null() && capacity > 0 {
                let mut length = message.len().min(capacity - 1);
                while !message.is_char_boundary(length) {
                    length -= 1;
                }
                unsafe {
                    std::ptr::copy_nonoverlapping(message.as_ptr(), error, length);
                    *error.add(length) = 0;
                }
            }
            std::ptr::null_mut()
        }
    }
}
