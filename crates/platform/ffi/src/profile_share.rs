use profile::share;
use serde_json::Value;
use std::ffi::{CString, c_char};

fn input(pointer: *const u8, length: usize, limit: usize) -> Result<String, String> {
    super::utf8_with_limit(pointer, length, limit).ok_or_else(|| "Profile bundle is invalid or too large".into())
}

fn config(text: &str) -> Result<Value, String> {
    serde_json::from_str(text).map_err(|_| "Invalid configuration".into())
}

fn output(result: Result<String, String>, error: *mut u8, capacity: usize) -> *mut c_char {
    match result {
        Ok(text) => CString::new(text).map_or(std::ptr::null_mut(), CString::into_raw),
        Err(message) => {
            super::write_error_buffer(&message, error, capacity);
            std::ptr::null_mut()
        }
    }
}

/// # Safety
/// Input and error buffers must be valid for the given lengths. Free the result with free_string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ios_encode_profile(
    source: *const u8,
    source_len: usize,
    error: *mut u8,
    capacity: usize,
) -> *mut c_char {
    let result = (|| {
        let config = config(&input(source, source_len, share::MAX_CONFIG_SIZE)?)?;
        share::encode(&config)
    })();
    output(result, error, capacity)
}

/// # Safety
/// Input and error buffers must be valid for the given lengths. Free the result with free_string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ios_decode_profile(
    file: *const u8,
    file_len: usize,
    current: *const u8,
    current_len: usize,
    error: *mut u8,
    capacity: usize,
) -> *mut c_char {
    let result = (|| {
        let current = config(&input(
            current,
            current_len,
            share::MAX_CONFIG_SIZE,
        )?)?;
        let merged = share::decode(
            &input(file, file_len, share::MAX_FILE_SIZE)?,
            &current,
        )?;
        Ok(merged.to_string())
    })();
    output(result, error, capacity)
}
