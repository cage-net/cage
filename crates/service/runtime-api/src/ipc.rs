//! Message framing and timeout conventions for the local control channel, shared by client and server.
use crate::Action;
use serde::Serialize;
use std::{io, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_FRAME: usize = 32 * 1024 * 1024;
pub const MAX_REQUEST: usize = 4 * 1024 * 1024;
pub const TIMEOUT: Duration = Duration::from_secs(30);
// An application may need one subscription fetch, both Geo files and backend readiness.
const PROVIDER_CONFIG_TIMEOUT: Duration = Duration::from_secs(300);

pub fn action_timeout(action: &Action) -> Duration {
    match action {
        Action::Apply { .. }
        | Action::Enable { .. }
        | Action::Providers {
            request: crate::providers::Request::Update { .. } | crate::providers::Request::UpdateGeo,
        } => PROVIDER_CONFIG_TIMEOUT,
        _ => TIMEOUT,
    }
}

pub async fn read_frame<S: AsyncRead + Unpin, T: serde::de::DeserializeOwned>(
    socket: &mut S,
    max: usize,
) -> io::Result<T> {
    let length = socket.read_u32().await? as usize;
    if length == 0 || length > max {
        return Err(io::Error::other("Invalid control message length"));
    }
    let mut bytes = vec![0; length];
    socket.read_exact(&mut bytes).await?;
    serde_json::from_slice(&bytes).map_err(io::Error::other)
}
pub async fn write_frame<S: AsyncWrite + Unpin, T: Serialize>(
    socket: &mut S,
    value: &T,
) -> io::Result<()> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > MAX_FRAME {
        return Err(io::Error::other("Control message is too large"));
    }
    socket.write_u32(bytes.len() as u32).await?;
    socket.write_all(&bytes).await?;
    socket.flush().await
}

#[cfg(windows)]
pub fn current_sid() -> io::Result<String> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, LocalFree},
        Security::Authorization::ConvertSidToStringSidW,
        Security::{GetTokenInformation, TOKEN_QUERY, TOKEN_USER, TokenUser},
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };
    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut size = 0;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut size);
        let mut buffer = vec![0usize; (size as usize).div_ceil(std::mem::size_of::<usize>())];
        let success = GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size,
            &mut size,
        );
        CloseHandle(token);
        if success == 0 {
            return Err(io::Error::last_os_error());
        }
        let user = &*buffer.as_ptr().cast::<TOKEN_USER>();
        let mut string = std::ptr::null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut string) == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut length = 0;
        while *string.add(length) != 0 {
            length += 1;
        }
        let value = String::from_utf16_lossy(std::slice::from_raw_parts(string, length));
        LocalFree(string.cast());
        Ok(value)
    }
}
