//! Local control server responsible for endpoint lifecycle and request dispatch.
use crate::{Controller, Request, wait_stop};
use runtime_api::ipc::{MAX_REQUEST, TIMEOUT, action_timeout, read_frame, write_frame};
#[cfg(windows)]
use runtime_api::ipc::current_sid;
#[cfg(unix)]
use std::path::Path;
use std::{
    io,
    sync::{Arc, atomic::{AtomicBool, Ordering}, mpsc},
    thread::JoinHandle,
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite};

async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    mut socket: S,
    controller: Arc<Controller>,
) -> io::Result<()> {
    let request = tokio::time::timeout(TIMEOUT, read_frame::<_, Request>(&mut socket, MAX_REQUEST))
        .await
        .map_err(io::Error::other)??;
    tokio::time::timeout(action_timeout(&request.action), async {
        let reply = tokio::task::spawn_blocking(move || controller.handle(request))
            .await
            .map_err(io::Error::other)?;
        write_frame(&mut socket, &reply).await
    })
    .await
    .map_err(io::Error::other)?
}

pub struct ControlServer {
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<Result<(), String>>>,
}
impl ControlServer {
    pub fn is_finished(&self) -> bool {
        self.worker.as_ref().is_some_and(JoinHandle::is_finished)
    }
    pub fn start(
        endpoint: String,
        controller: Arc<Controller>,
        allowed_sid: Option<String>,
    ) -> Result<Self, String> {
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let (ready, receiver) = mpsc::sync_channel(1);
        let worker = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?;
            runtime.block_on(async move {
                #[cfg(unix)]
                let (listener, _lock) = bind_unix(&endpoint).map_err(|e| e.to_string())?;
                #[cfg(unix)]
                let _ = allowed_sid;
                #[cfg(windows)]
                let mut listener = create_pipe(&endpoint, allowed_sid.as_deref(), true)
                    .map_err(|e| e.to_string())?;
                ready.send(()).map_err(|e| e.to_string())?;
                let mut workers = tokio::task::JoinSet::new();
                loop {
                    tokio::select! {
                        biased;
                        _ = wait_stop(&stopping) => break,
                        Some(_) = workers.join_next(), if !workers.is_empty() => {},
                        connection = async {
                            #[cfg(unix)] { listener.accept().await.map(|(socket, _)| socket) }
                            #[cfg(windows)] {
                                listener.connect().await?;
                                let next = create_pipe(&endpoint, allowed_sid.as_deref(), false)?;
                                Ok::<_, io::Error>(std::mem::replace(&mut listener, next))
                            }
                        }, if workers.len() < 32 => {
                            let socket = connection.map_err(|e| e.to_string())?;
                            workers.spawn(serve(socket, controller.clone()));
                        }
                    }
                }
                let _ = tokio::time::timeout(Duration::from_secs(2), async {
                    while workers.join_next().await.is_some() {}
                })
                .await;
                workers.abort_all();
                while workers.join_next().await.is_some() {}
                #[cfg(unix)]
                std::fs::remove_file(endpoint).map_err(|e| e.to_string())?;
                Ok(())
            })
        });
        if receiver.recv_timeout(Duration::from_secs(5)).is_err() {
            stop.store(true, Ordering::Release);
            return Err(worker
                .join()
                .unwrap_or_else(|_| Err("Control endpoint thread exited abnormally".into()))
                .err()
                .unwrap_or_else(|| "Control endpoint failed to start".into()));
        }
        Ok(Self {
            stop,
            worker: Some(worker),
        })
    }
}
impl Drop for ControlServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

#[cfg(unix)]
fn bind_unix(endpoint: &str) -> io::Result<(tokio::net::UnixListener, std::fs::File)> {
    use std::os::{
        fd::AsRawFd,
        unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    };
    let path = Path::new(endpoint);
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("Invalid control endpoint path"))?;
    // Create portable directories with private permissions; service directories get group permissions from the installer.
    if !parent.exists() {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?;
    }
    let metadata = std::fs::symlink_metadata(parent)?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o002 != 0
    {
        return Err(io::Error::other("Invalid control endpoint directory permissions"));
    }
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(format!("{endpoint}.lock"))?;
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::other("Background service is already running"));
    }
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        if !metadata.file_type().is_socket() {
            return Err(io::Error::other("Control endpoint path is already in use"));
        }
        if std::os::unix::net::UnixStream::connect(path).is_ok() {
            return Err(io::Error::other("Background service is already running"));
        }
        std::fs::remove_file(path)?;
    }
    let listener = tokio::net::UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    Ok((listener, lock))
}

#[cfg(windows)]
fn create_pipe(
    endpoint: &str,
    allowed_sid: Option<&str>,
    first: bool,
) -> io::Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
            SECURITY_ATTRIBUTES,
        },
    };
    let sid = allowed_sid
        .map(str::to_owned)
        .map(Ok)
        .unwrap_or_else(current_sid)?;
    if !sid.starts_with("S-1-")
        || !sid
            .bytes()
            .all(|b| b.is_ascii_digit() || b == b'S' || b == b'-')
    {
        return Err(io::Error::other("Invalid control user SID"));
    }
    let sddl: Vec<u16> = format!("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{sid})")
        .encode_utf16()
        .chain(Some(0))
        .collect();
    unsafe {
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
        let result = tokio::net::windows::named_pipe::ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(
                endpoint,
                (&mut attributes as *mut SECURITY_ATTRIBUTES).cast(),
            );
        LocalFree(descriptor.cast());
        result
    }
}

#[cfg(test)]
mod rule_test_discovery {
    use super::*;
    use crate::{ClientError, RuntimeClient};

    #[test]
    fn rule_test_discovery_rejects_multiple_live_backends() {
        let id = session::instance_id();
        let directory = std::env::temp_dir().join(format!("rule-test-discovery-{id}"));
        #[cfg(unix)]
        let endpoints: Vec<String> = ["one", "two"]
            .into_iter()
            .map(|name| {
                directory
                    .join(format!("{name}.sock"))
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        #[cfg(windows)]
        let endpoints: Vec<String> = ["one", "two"]
            .into_iter()
            .map(|name| format!(r"\\.\pipe\rule-test-{id}-{name}"))
            .collect();
        assert!(matches!(
            RuntimeClient::discover_unique_at(endpoints.clone()),
            Err(ClientError::NotRunning)
        ));
        let first = Controller::new(directory.join("one"), Arc::new(|_, _, _, _| Ok(()))).unwrap();
        let server = ControlServer::start(endpoints[0].clone(), first.clone(), None).unwrap();
        assert_eq!(
            RuntimeClient::discover_unique_at(endpoints.clone())
                .unwrap()
                .endpoint,
            endpoints[0]
        );
        assert_eq!(
            RuntimeClient::discover_unique_at(vec![endpoints[0].clone(); 2])
                .unwrap()
                .endpoint,
            endpoints[0]
        );
        let second = Controller::new(directory.join("two"), Arc::new(|_, _, _, _| Ok(()))).unwrap();
        let other = ControlServer::start(endpoints[1].clone(), second.clone(), None).unwrap();
        let error = RuntimeClient::discover_unique_at(endpoints).err().unwrap();
        assert!(error.to_string().contains("--endpoint"));
        drop(other);
        drop(server);
        drop(second);
        drop(first);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
