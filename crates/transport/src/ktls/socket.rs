use std::{
    io, mem,
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
};
use tokio::{io::Interest, net::TcpStream};
use tokio_rustls::rustls::ConnectionTrafficSecrets;
use zeroize::Zeroizing;

pub(super) const TX: libc::c_int = 1;
pub(super) const RX: libc::c_int = 2;
pub(super) const ALERT: u8 = 21;
pub(super) const HANDSHAKE: u8 = 22;
pub(super) const APPLICATION: u8 = 23;
const SET_RECORD_TYPE: libc::c_int = 1;
const GET_RECORD_TYPE: libc::c_int = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RxSplice {
    Unavailable,
    Single,
    Batch,
}

#[derive(Clone, Copy)]
pub(super) enum Cipher {
    Aes128,
    Aes256,
    ChaCha20,
}

impl Cipher {
    pub(super) fn of(secrets: &ConnectionTrafficSecrets) -> Option<Self> {
        match secrets {
            ConnectionTrafficSecrets::Aes128Gcm { .. } => Some(Self::Aes128),
            ConnectionTrafficSecrets::Aes256Gcm { .. } => Some(Self::Aes256),
            ConnectionTrafficSecrets::Chacha20Poly1305 { .. } => Some(Self::ChaCha20),
            _ => None,
        }
    }

    fn fields(self) -> (u16, usize, usize) {
        match self {
            Self::Aes128 => (51, 8, 16),
            Self::Aes256 => (52, 8, 32),
            Self::ChaCha20 => (54, 12, 32),
        }
    }

    pub(super) fn install(
        self,
        tcp: &TcpStream,
        direction: libc::c_int,
        (sequence, secrets): (u64, ConnectionTrafficSecrets),
    ) -> io::Result<()> {
        let (key, iv) = match &secrets {
            ConnectionTrafficSecrets::Aes128Gcm { key, iv }
            | ConnectionTrafficSecrets::Aes256Gcm { key, iv }
            | ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => (key, iv),
            _ => return Err(io::ErrorKind::Unsupported.into()),
        };
        self.set(tcp, direction, sequence, key.as_ref(), iv.as_ref())
    }

    pub(super) fn probe(self, tcp: &TcpStream) -> io::Result<bool> {
        attach(tcp)?;
        let (_, _, key_len) = self.fields();
        let key = [0; 32];
        let iv = [0; 12];
        self.set(tcp, RX, 0, &key[..key_len], &iv)?;
        self.set(tcp, TX, 0, &key[..key_len], &iv)?;
        Ok(self.set(tcp, RX, 0, &key[..key_len], &iv).is_ok()
            && self.set(tcp, TX, 0, &key[..key_len], &iv).is_ok())
    }

    /// Some kernels drop the remainder of a TLS record after a short splice.
    /// Check preservation on a disposable connection using a one-page pipe.
    pub(super) async fn probe_rx_splice(
        self,
        tcp: &TcpStream,
        peer: &TcpStream,
    ) -> io::Result<RxSplice> {
        let (_, _, key_len) = self.fields();
        attach(peer)?;
        self.set(peer, TX, 0, &[0; 32][..key_len], &[0; 12])?;
        let mut fds = [0; 2];
        // SAFETY: pipe2 writes the returned descriptors into the two-element array.
        syscall(
            unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } as isize,
        )?;
        // SAFETY: both descriptors were just created. Holding the read end open permits splice.
        let (_read, write) =
            unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        // SAFETY: F_SETPIPE_SZ shrinks an empty pipe, rounding one byte up to one system page.
        syscall(unsafe { libc::fcntl(write.as_raw_fd(), libc::F_SETPIPE_SZ, 1) } as isize)?;

        let sample = [0xa5; super::MAX_RECORD];
        let sent = peer
            .async_io(Interest::WRITABLE, || send(peer, &sample))
            .await?;
        socket2::SockRef::from(peer).shutdown(std::net::Shutdown::Write)?;
        if sent != sample.len() {
            return Ok(RxSplice::Unavailable);
        }
        let spliced = tcp
            .async_io(Interest::READABLE, || {
                splice(tcp.as_raw_fd(), write.as_raw_fd(), sample.len())
            })
            .await?;
        if spliced == sample.len() {
            return Ok(RxSplice::Single);
        }
        let mut tail = [0; super::MAX_RECORD];
        let count = tcp
            .async_io(Interest::READABLE, || recv(tcp, &mut tail))
            .await?
            .len;
        if spliced > 0 && spliced + count == sample.len() && tail[..count] == sample[spliced..] {
            Ok(RxSplice::Batch)
        } else {
            Ok(RxSplice::Unavailable)
        }
    }

    fn set(
        self,
        tcp: &TcpStream,
        direction: libc::c_int,
        sequence: u64,
        key: &[u8],
        iv: &[u8],
    ) -> io::Result<()> {
        let (kind, iv_len, key_len) = self.fields();
        let mut info = Zeroizing::new([0u8; 56]);
        // Linux UAPI: native-endian header, then iv, key, salt and big-endian sequence.
        // For TLS 1.3 the combined salt and IV are the static 12-byte IV.
        info[..2].copy_from_slice(&0x0304_u16.to_ne_bytes());
        info[2..4].copy_from_slice(&kind.to_ne_bytes());
        let salt_len = 12 - iv_len;
        info[4..4 + iv_len].copy_from_slice(&iv[salt_len..]);
        info[4 + iv_len..4 + iv_len + key_len].copy_from_slice(key);
        info[4 + iv_len + key_len..16 + key_len].copy_from_slice(&iv[..salt_len]);
        info[16 + key_len..24 + key_len].copy_from_slice(&sequence.to_be_bytes());
        set_option(tcp, libc::SOL_TLS, direction, &info[..24 + key_len])
    }

    pub(super) fn sequence(self, tcp: &TcpStream, direction: libc::c_int) -> io::Result<u64> {
        let (_, _, key_len) = self.fields();
        let mut info = Zeroizing::new([0u8; 56]);
        let mut len = (24 + key_len) as libc::socklen_t;
        // SAFETY: info has space for any supported TLS crypto-info structure.
        syscall(unsafe {
            libc::getsockopt(
                tcp.as_raw_fd(),
                libc::SOL_TLS,
                direction,
                info.as_mut_ptr().cast(),
                &mut len,
            )
        } as isize)?;
        if len as usize != 24 + key_len {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(u64::from_be_bytes(
            info[16 + key_len..24 + key_len].try_into().unwrap(),
        ))
    }
}

pub(super) fn attach(tcp: &TcpStream) -> io::Result<()> {
    set_option(tcp, libc::IPPROTO_TCP, libc::TCP_ULP, b"tls\0")
}

fn set_option(
    tcp: &TcpStream,
    level: libc::c_int,
    option: libc::c_int,
    data: &[u8],
) -> io::Result<()> {
    // SAFETY: data remains readable for the duration of setsockopt.
    syscall(unsafe {
        libc::setsockopt(
            tcp.as_raw_fd(),
            level,
            option,
            data.as_ptr().cast(),
            data.len() as libc::socklen_t,
        )
    } as isize)?;
    Ok(())
}

const CONTROL_WORDS: usize =
    unsafe { libc::CMSG_SPACE(1) as usize }.div_ceil(mem::size_of::<usize>());

pub(super) struct Record {
    pub(super) ty: u8,
    pub(super) len: usize,
    pub(super) end: bool,
}

pub(super) fn recv(tcp: &TcpStream, bytes: &mut [u8]) -> io::Result<Record> {
    // Use machine-word alignment for cmsghdr and the layout expected by CMSG_*.
    let mut control = [0usize; CONTROL_WORDS];
    let mut iov = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: bytes.len(),
    };
    // SAFETY: msghdr is a plain C structure and all pointers in use are set below.
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = mem::size_of_val(&control) as _;
    loop {
        // SAFETY: both buffers are valid and writable for their indicated lengths.
        let len = match syscall(unsafe {
            libc::recvmsg(tcp.as_raw_fd(), &mut msg, libc::MSG_DONTWAIT)
        }) {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if msg.msg_flags & libc::MSG_CTRUNC != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut ty = if len == 0 { 0 } else { APPLICATION };
        // SAFETY: CMSG_* traverses the initialized ancillary bytes reported by recvmsg.
        unsafe {
            let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
            while !cmsg.is_null() {
                if (*cmsg).cmsg_level == libc::SOL_TLS && (*cmsg).cmsg_type == GET_RECORD_TYPE {
                    if (*cmsg).cmsg_len < libc::CMSG_LEN(1) as _ {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    ty = *libc::CMSG_DATA(cmsg);
                    break;
                }
                cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
            }
        }
        return Ok(Record {
            ty,
            len,
            end: msg.msg_flags & libc::MSG_EOR != 0,
        });
    }
}

pub(super) fn send_control(tcp: &TcpStream, ty: u8, bytes: &[u8]) -> io::Result<()> {
    let mut control = [0usize; CONTROL_WORDS];
    let mut iov = libc::iovec {
        iov_base: bytes.as_ptr().cast_mut().cast(),
        iov_len: bytes.len(),
    };
    // SAFETY: msghdr is a plain C structure and all pointers in use are set below.
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = mem::size_of_val(&control) as _;
    // SAFETY: control is aligned and sized for one header with a one-byte payload.
    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = libc::SOL_TLS;
        (*cmsg).cmsg_type = SET_RECORD_TYPE;
        (*cmsg).cmsg_len = libc::CMSG_LEN(1) as _;
        *libc::CMSG_DATA(cmsg) = ty;
    }
    loop {
        // SAFETY: sendmsg only reads the two initialized buffers.
        match syscall(unsafe {
            libc::sendmsg(
                tcp.as_raw_fd(),
                &msg,
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            )
        }) {
            Ok(len) if len == bytes.len() => return Ok(()),
            Ok(_) => return Err(io::ErrorKind::WriteZero.into()),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
}

pub(super) fn splice(from: RawFd, to: RawFd, len: usize) -> io::Result<usize> {
    loop {
        // SAFETY: callers hold both descriptors open and null offsets are required for sockets/pipes.
        let result = syscall(unsafe {
            libc::splice(
                from,
                std::ptr::null_mut(),
                to,
                std::ptr::null_mut(),
                len,
                libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK,
            )
        });
        if !matches!(&result, Err(error) if error.kind() == io::ErrorKind::Interrupted) {
            return result;
        }
    }
}

fn syscall(result: isize) -> io::Result<usize> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result as usize)
    }
}

pub(super) fn send(tcp: &TcpStream, bytes: &[u8]) -> io::Result<usize> {
    loop {
        // SAFETY: bytes is valid and readable, and the stream holds the descriptor open.
        let result = syscall(unsafe {
            libc::send(
                tcp.as_raw_fd(),
                bytes.as_ptr().cast(),
                bytes.len(),
                libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
            )
        });
        if !matches!(&result, Err(error) if error.kind() == io::ErrorKind::Interrupted) {
            return result;
        }
    }
}
