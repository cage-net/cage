//! One-shot, local-only UI/privileged-worker channel within the same executable.
use super::*;
use serde::{Serialize, de::DeserializeOwned};
use std::{
    fs::File,
    io::{Read, Write},
    os::windows::io::{AsRawHandle, FromRawHandle},
    path::Path,
};
use windows_sys::Win32::{
    Foundation::{ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING, INVALID_HANDLE_VALUE},
    Security::{
        Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW, SECURITY_ATTRIBUTES,
    },
    Storage::FileSystem::{
        CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
        SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
    },
    System::{
        Pipes::*,
        Threading::{GetProcessId, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW},
    },
    UI::{
        Shell::{SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW},
        WindowsAndMessaging::SW_HIDE,
    },
};

pub struct Pipe {
    file: File,
    pending: Vec<u8>,
}
pub struct Worker(ProcessHandle);
impl Worker {
    pub fn id(&self) -> u32 {
        unsafe { GetProcessId(self.0.0) }
    }
    pub fn exited(&self) -> bool {
        unsafe { WaitForSingleObject(self.0.0, 0) == WAIT_OBJECT_0 }
    }
}

fn validate_name(name: &str) -> Result<()> {
    let suffix = name
        .strip_prefix(r"\\.\pipe\cage-maintenance-")
        .ok_or_else(|| reject("invalid maintenance channel"))?;
    uuid::Uuid::parse_str(suffix).map_err(|_| reject("invalid maintenance channel"))?;
    Ok(())
}

pub fn create(name: &str, sid: &str) -> Result<Pipe> {
    validate_name(name)?;
    account_sid(sid)?;
    let sddl = wide(&format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{sid})"));
    let mut descriptor = null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(last_error());
    }
    let descriptor = LocalAllocation(descriptor);
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let handle = unsafe {
        CreateNamedPipeW(
            wide(name).as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_NOWAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            65536,
            65536,
            0,
            &attributes,
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(last_error());
    }
    Ok(Pipe {
        file: unsafe { File::from_raw_handle(handle) },
        pending: Vec::new(),
    })
}

pub fn elevate(executable: &Path, name: &str, host_pid: u32) -> Result<Worker> {
    elevate_with_flag(executable, "--maintenance-worker", name, host_pid)
}

pub fn elevate_with_flag(
    executable: &Path,
    flag: &str,
    name: &str,
    host_pid: u32,
) -> Result<Worker> {
    if !matches!(flag, "--maintenance-worker" | "--netfilter-worker") {
        return Err(reject("invalid maintenance worker mode"));
    }
    validate_name(name)?;
    let file = super::security::path_wide(executable);
    let verb = wide("runas");
    let args = wide(&format!("{flag} {name} {host_pid}"));
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: verb.as_ptr(),
        lpFile: file.as_ptr(),
        lpParameters: args.as_ptr(),
        nShow: SW_HIDE,
        ..Default::default()
    };
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(1223) {
            return Err(reject("elevation-cancelled"));
        }
        return Err(error.into());
    }
    if info.hProcess.is_null() {
        return Err(reject("elevated worker handle unavailable"));
    }
    Ok(Worker(ProcessHandle(info.hProcess)))
}

impl Pipe {
    pub fn accept(&mut self, worker: &Worker) -> Result<()> {
        // Worker has already been launched and can connect before this call.
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if unsafe { ConnectNamedPipe(self.file.as_raw_handle(), null_mut()) } != 0 {
                break;
            }
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(ERROR_PIPE_CONNECTED as i32) {
                break;
            }
            if error.raw_os_error() != Some(ERROR_PIPE_LISTENING as i32) {
                return Err(error.into());
            }
            if worker.exited() || Instant::now() >= deadline {
                return Err(reject("maintenance worker did not connect"));
            }
            std::thread::sleep(Duration::from_millis(40));
        }
        let mode = PIPE_READMODE_BYTE | PIPE_WAIT;
        if unsafe { SetNamedPipeHandleState(self.file.as_raw_handle(), &mode, null(), null()) } == 0
        {
            return Err(last_error());
        }
        let mut pid = 0;
        if unsafe { GetNamedPipeClientProcessId(self.file.as_raw_handle(), &mut pid) } == 0 {
            return Err(last_error());
        }
        if pid != worker.id() {
            return Err(reject("maintenance worker identity mismatch"));
        }
        Ok(())
    }
    pub fn send(&mut self, value: &impl Serialize) -> Result<()> {
        let mut bytes = serde_json::to_vec(value)?;
        if bytes.len() > 60 * 1024 {
            return Err(reject("maintenance message too large"));
        }
        bytes.push(b'\n');
        self.file.write_all(&bytes)?;
        Ok(())
    }
    pub fn receive<T: DeserializeOwned>(
        &mut self,
        timeout: Duration,
        worker: Option<&Worker>,
    ) -> Result<T> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(end) = self.pending.iter().position(|b| *b == b'\n') {
                let bytes: Vec<_> = self.pending.drain(..=end).collect();
                return Ok(serde_json::from_slice(&bytes)?);
            }
            let mut available = 0;
            if unsafe {
                PeekNamedPipe(
                    self.file.as_raw_handle(),
                    null_mut(),
                    0,
                    null_mut(),
                    &mut available,
                    null_mut(),
                )
            } == 0
            {
                return Err(last_error());
            }
            if available > 0 {
                let mut buffer = vec![0; (available as usize).min(65536)];
                let size = self.file.read(&mut buffer)?;
                if size == 0 {
                    return Err(reject("maintenance channel closed"));
                }
                self.pending.extend_from_slice(&buffer[..size]);
                if self.pending.len() > 128 * 1024 {
                    return Err(reject("maintenance response too large"));
                }
            } else {
                if worker.is_some_and(Worker::exited) {
                    return Err(reject("maintenance worker exited without a result"));
                }
                if Instant::now() >= deadline {
                    return Err(reject("maintenance channel timed out"));
                }
                std::thread::sleep(Duration::from_millis(40));
            }
        }
    }
}

pub fn connect(name: &str, host_pid: u32) -> Result<Pipe> {
    validate_name(name)?;
    let handle = unsafe {
        CreateFileW(
            wide(name).as_ptr(),
            0xc0000000,
            0,
            null(),
            OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(last_error());
    }
    let pipe = Pipe {
        file: unsafe { File::from_raw_handle(handle) },
        pending: Vec::new(),
    };
    let mut server_pid = 0;
    if unsafe { GetNamedPipeServerProcessId(pipe.file.as_raw_handle(), &mut server_pid) } == 0 {
        return Err(last_error());
    }
    if server_pid != host_pid {
        return Err(reject("maintenance UI identity mismatch"));
    }
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, host_pid) };
    if process.is_null() {
        return Err(last_error());
    }
    let process = ProcessHandle(process);
    let mut image = vec![0u16; 32768];
    let mut size = image.len() as u32;
    if unsafe { QueryFullProcessImageNameW(process.0, 0, image.as_mut_ptr(), &mut size) } == 0 {
        return Err(last_error());
    }
    let host = std::path::PathBuf::from(String::from_utf16_lossy(&image[..size as usize]));
    if std::fs::canonicalize(host)? != std::fs::canonicalize(std::env::current_exe()?)? {
        return Err(reject("maintenance UI executable mismatch"));
    }
    Ok(pipe)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_channel_authenticates_pids_and_roundtrips_framed_messages() {
        // Same-process peer threads; no elevation or product service involved.
        let name = format!(r"\\.\pipe\cage-maintenance-{}", uuid::Uuid::new_v4());
        let mut server = create(&name, &current_user_sid().unwrap()).unwrap();
        let pid = std::process::id();
        let client = std::thread::spawn(move || {
            let mut pipe = connect(&name, pid).unwrap();
            pipe.send(&serde_json::json!({"step": 1, "message": "ready"}))
                .unwrap();
            let reply: String = pipe.receive(Duration::from_secs(5), None).unwrap();
            assert_eq!(reply, "apply");
        });
        let process =
            unsafe { OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        assert!(!process.is_null());
        let worker = Worker(ProcessHandle(process));
        server.accept(&worker).unwrap();
        let request: serde_json::Value = server
            .receive(Duration::from_secs(5), Some(&worker))
            .unwrap();
        assert_eq!(request["step"], 1);
        server.send(&"apply").unwrap();
        client.join().unwrap();
    }

    #[test]
    fn rejects_nonlocal_names_and_wrong_server_identity() {
        assert!(create(r"\\server\pipe\cage-maintenance-test", "S-1-5-21-1-2-3-4").is_err());
        let name = format!(r"\\.\pipe\cage-maintenance-{}", uuid::Uuid::new_v4());
        let _server = create(&name, &current_user_sid().unwrap()).unwrap();
        assert!(connect(&name, std::process::id() + 1).is_err());
    }
}
