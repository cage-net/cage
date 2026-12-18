use profile::cloud_sync;
use std::ffi::{CStr, CString, c_char};

/// Packs a configuration if timestamp is non-null, otherwise unpacks a Gist envelope.
///
/// # Safety
/// The input and error buffers must be valid for the given lengths.
/// A non-null timestamp must be a NUL-terminated UTF-8 string. Free the result with free_string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cloud_sync(
    source: *const u8,
    source_len: usize,
    password: *const u8,
    password_len: usize,
    timestamp: *const c_char,
    error: *mut u8,
    capacity: usize,
) -> *mut c_char {
    let result = (|| -> Result<String, String> {
        let limit = if timestamp.is_null() {
            cloud_sync::MAX_ENVELOPE_SIZE
        } else {
            cloud_sync::MAX_CONFIG_SIZE
        };
        let source = super::utf8_with_limit(source, source_len, limit)
            .ok_or("Invalid or oversized configuration content")?;
        let password =
            super::utf8_with_limit(password, password_len, 4096).ok_or("Sync password is too long")?;
        if !timestamp.is_null() {
            let timestamp = unsafe { CStr::from_ptr(timestamp) }
                .to_str()
                .map_err(|_| "Invalid sync timestamp")?;
            return cloud_sync::pack(&source, &password, timestamp);
        }
        cloud_sync::unpack(&source, &password)
    })();
    match result {
        Ok(text) => CString::new(text).map_or(std::ptr::null_mut(), CString::into_raw),
        Err(message) => {
            super::write_error_buffer(&message, error, capacity);
            std::ptr::null_mut()
        }
    }
}
