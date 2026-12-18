//! Local connection management between an AppContainer and the desktop app without using network ports.
use super::*;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader as AsyncBufReader};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeServer, ServerOptions};
use windows_sys::Win32::{
    Foundation::{CloseHandle, LocalFree},
    Security::{
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        },
        GetTokenInformation, SECURITY_ATTRIBUTES, TOKEN_APPCONTAINER_INFORMATION, TOKEN_QUERY,
        TOKEN_USER, TokenAppContainerSid, TokenSessionId, TokenUser,
    },
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

fn token_session(token: windows_sys::Win32::Foundation::HANDLE) -> io::Result<u32> {
    let mut session = 0u32;
    let mut length = 0;
    // SAFETY: `token` is valid, and the buffer size and type match `TokenSessionId`.
    if unsafe {
        GetTokenInformation(
            token,
            TokenSessionId,
            (&mut session as *mut u32).cast(),
            4,
            &mut length,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(session)
}

fn valid_pipe_name(pipe: &str, instance: &str) -> io::Result<bool> {
    let leaf = format!("cage-vpn-{instance}");
    if pipe == format!(r"\\.\pipe\LOCAL\{leaf}") {
        return Ok(true);
    }
    let Some(rest) = pipe.strip_prefix(r"\\.\pipe\Sessions\") else {
        return Ok(false);
    };
    let parts: Vec<_> = rest.split('\\').collect();
    if parts.len() != 4
        || parts[1] != "AppContainerNamedObjects"
        || parts[3] != leaf
        || !parts[2].starts_with("S-1-15-2-")
        || !parts[2][9..]
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'-')
    {
        return Ok(false);
    }
    let Ok(expected) = parts[0].parse::<u32>() else {
        return Ok(false);
    };
    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let session = token_session(token);
        CloseHandle(token);
        Ok(session? == expected)
    }
}

fn create_pipe(name: &str, first: bool) -> io::Result<(NamedPipeServer, String)> {
    // DACL grants access to both the owning user and the plugin's own AppContainer while denying other users.
    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let sid_string = |class, app: bool| -> io::Result<Option<String>> {
            let mut length = 0;
            GetTokenInformation(token, class, std::ptr::null_mut(), 0, &mut length);
            let mut bytes = vec![0usize; (length as usize).div_ceil(std::mem::size_of::<usize>())];
            if GetTokenInformation(token, class, bytes.as_mut_ptr().cast(), length, &mut length)
                == 0
            {
                return Err(io::Error::last_os_error());
            }
            let sid = if app {
                (*bytes.as_ptr().cast::<TOKEN_APPCONTAINER_INFORMATION>()).TokenAppContainer
            } else {
                (*bytes.as_ptr().cast::<TOKEN_USER>()).User.Sid
            };
            if sid.is_null() {
                return Ok(None);
            }
            let mut text = std::ptr::null_mut();
            if ConvertSidToStringSidW(sid, &mut text) == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut count = 0;
            while *text.add(count) != 0 {
                count += 1;
            }
            let value = String::from_utf16_lossy(std::slice::from_raw_parts(text, count));
            LocalFree(text.cast());
            Ok(Some(value))
        };
        let result = (|| {
            let user =
                sid_string(TokenUser, false)?.ok_or_else(|| io::Error::other("missing control user"))?;
            let app = sid_string(TokenAppContainerSid, true)?;
            let mut dacl = format!("D:P(A;;GA;;;{user})");
            let mut resolved = name.to_owned();
            if let Some(app) = app {
                dacl.push_str(&format!("(A;;GA;;;{app})"));
                let session = token_session(token)?;
                let leaf = name
                    .strip_prefix(r"\\.\pipe\LOCAL\")
                    .ok_or_else(|| io::Error::other("invalid management pipe"))?;
                resolved =
                    format!(r"\\.\pipe\Sessions\{session}\AppContainerNamedObjects\{app}\{leaf}");
            }
            let sddl: Vec<u16> = dacl.encode_utf16().chain(Some(0)).collect();
            let mut descriptor = std::ptr::null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut descriptor,
                std::ptr::null_mut(),
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            let mut attributes = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor,
                bInheritHandle: 0,
            };
            let pipe = ServerOptions::new()
                .first_pipe_instance(first)
                .reject_remote_clients(true)
                .create_with_security_attributes_raw(
                    name,
                    (&mut attributes as *mut SECURITY_ATTRIBUTES).cast(),
                );
            LocalFree(descriptor.cast());
            pipe.map(|pipe| (pipe, resolved))
        })();
        CloseHandle(token);
        result
    }
}

async fn serve(
    mut pipe: NamedPipeServer,
    manager: Arc<SessionManager>,
    token: String,
) -> io::Result<()> {
    let mut line = Vec::new();
    AsyncBufReader::new((&mut pipe).take(MAX_REQUEST + 1))
        .read_until(b'\n', &mut line)
        .await?;
    if line.len() as u64 > MAX_REQUEST || !line.ends_with(b"\n") {
        return Err(io::Error::other("invalid management request"));
    }
    let response = response_for(&manager, &token, serde_json::from_slice(&line)?)?;
    let mut bytes = serde_json::to_vec(&response)?;
    bytes.push(b'\n');
    pipe.write_all(&bytes).await
}

impl RuntimeServer {
    pub fn start_pipe(
        manager: Arc<SessionManager>,
        name: &str,
        directory: &Path,
    ) -> io::Result<Self> {
        prepare_directory(directory)?;
        let pipe_name = format!(r"\\.\pipe\LOCAL\cage-vpn-{}", manager.instance_id);
        let mut endpoint = Endpoint {
            instance_id: manager.instance_id.clone(),
            name: name.into(),
            pid: std::process::id(),
            address: "127.0.0.1:0".parse().unwrap(),
            token: format!("{}{}", instance_id(), instance_id()),
            pipe: Some(pipe_name.clone()),
        };
        let stop = Arc::new(AtomicBool::new(false));
        let closing = stop.clone();
        let server_token = endpoint.token.clone();
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
        let worker = thread::spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = ready_tx.send(Err(error));
                    return;
                }
            };
            runtime.block_on(async move {
                let mut server = match create_pipe(&pipe_name, true) {
                    Ok((server, resolved)) => { let _ = ready_tx.send(Ok(resolved)); server },
                    Err(error) => { let _ = ready_tx.send(Err(error)); return; }
                };
                let mut tasks = tokio::task::JoinSet::new();
                let mut tick = tokio::time::interval(Duration::from_millis(25));
                loop {
                    tokio::select! {
                        _ = tick.tick() => { if closing.load(Ordering::Acquire) { break; } },
                        _ = tasks.join_next(), if !tasks.is_empty() => {},
                        connected = server.connect() => {
                            if connected.is_err() { break; }
                            let next = match create_pipe(&pipe_name, false) { Ok((next, _)) => next, Err(_) => break };
                            let connection = std::mem::replace(&mut server, next);
                            if tasks.len() < 32 {
                                let manager = manager.clone(); let token = server_token.clone();
                                tasks.spawn(async move { let _ = tokio::time::timeout(IO_TIMEOUT, serve(connection, manager, token)).await; });
                            }
                        }
                    }
                }
                tasks.abort_all();
                while tasks.join_next().await.is_some() {}
            });
        });
        match ready_rx.recv_timeout(Duration::from_secs(5)) {
            Ok(Ok(resolved)) => {
                endpoint.pipe = Some(resolved);
            }
            result => {
                stop.store(true, Ordering::Release);
                let _ = worker.join();
                return Err(match result {
                    Ok(Err(error)) => error,
                    _ => io::Error::other("management pipe startup timed out"),
                });
            }
        }
        let registration = directory.join(format!("{}.json", endpoint.instance_id));
        let written = (|| {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&registration)?;
            serde_json::to_writer(&mut file, &endpoint)?;
            file.flush()
        })();
        if let Err(error) = written {
            stop.store(true, Ordering::Release);
            let _ = worker.join();
            let _ = fs::remove_file(&registration);
            return Err(error);
        }
        Ok(Self {
            stop,
            worker: Some(worker),
            registration,
        })
    }
}

pub(super) fn request_pipe(
    endpoint: &Endpoint,
    pipe: &str,
    action: Action,
) -> io::Result<Response> {
    // Reject UNC paths or arbitrary pipes referenced by a registration file.
    if !valid_pipe_name(pipe, &endpoint.instance_id)? {
        return Err(io::Error::other("invalid management pipe"));
    }
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            tokio::time::timeout(IO_TIMEOUT, async {
                let mut stream = loop {
                    match ClientOptions::new().open(pipe) {
                        Ok(stream) => break stream,
                        Err(error) if error.raw_os_error() == Some(231) => {
                            tokio::time::sleep(Duration::from_millis(20)).await
                        }
                        Err(error) => return Err(error),
                    }
                };
                let mut bytes = serde_json::to_vec(&Request {
                    token: endpoint.token.clone(),
                    action,
                })?;
                bytes.push(b'\n');
                stream.write_all(&bytes).await?;
                let mut line = Vec::new();
                AsyncBufReader::new(stream.take(MAX_RESPONSE + 1))
                    .read_until(b'\n', &mut line)
                    .await?;
                if line.len() as u64 > MAX_RESPONSE || !line.ends_with(b"\n") {
                    return Err(io::Error::other("invalid management response"));
                }
                let response: Response = serde_json::from_slice(&line)?;
                if let Some(error) = &response.error {
                    return Err(io::Error::other(error.clone()));
                }
                Ok(response)
            })
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "management pipe request timed out"))?
        })
}
