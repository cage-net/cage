//! Primitive benchmarks: encryption, TLS handshakes, memory allocation, and loopback sockets without proxying.
use crate::Spread;
use ring::aead::{
    AES_128_GCM, AES_256_GCM, Aad, Algorithm, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey,
};
use rustls::{
    ClientConfig, ClientConnection, Connection, DigitallySignedStruct, ServerConfig,
    ServerConnection, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::WebPkiSupportedAlgorithms,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
};
use serde::Serialize;
use std::{
    collections::VecDeque,
    hint::black_box,
    io::{self, Read, Write},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::{
        Arc, Barrier,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

/// Maximum plaintext length of a TLS record.
const RECORD: usize = 16 * 1024;
const BLOCK: usize = 64 * 1024;
const DATAGRAM: usize = 1200;

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Unit {
    BytesPerSecond,
    PerSecond,
}

#[derive(Serialize)]
pub struct Primitive {
    pub id: &'static str,
    pub unit: Unit,
    pub single: Option<Spread>,
    pub all: Option<Spread>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

pub fn run(
    duration: Duration,
    rounds: usize,
    progress: &mut dyn FnMut(&'static str),
) -> Vec<Primitive> {
    let cores = crate::cores();
    let mut results = Vec::new();
    let mut measure =
        |id: &'static str, unit, parallel: bool, work: &dyn Fn(usize) -> io::Result<f64>| {
            progress(id);
            let repeat = |threads| -> io::Result<Option<Spread>> {
                let values = (0..rounds)
                    .map(|_| work(threads))
                    .collect::<io::Result<Vec<_>>>()?;
                Ok(Spread::of(&values))
            };
            let outcome = repeat(1).and_then(|single| {
                Ok((
                    single,
                    if parallel && cores > 1 {
                        repeat(cores)?
                    } else {
                        None
                    },
                ))
            });
            results.push(match outcome {
                Ok((single, all)) => Primitive {
                    id,
                    unit,
                    single,
                    all,
                    error: None,
                },
                Err(error) => Primitive {
                    id,
                    unit,
                    single: None,
                    all: None,
                    error: Some(error.to_string()),
                },
            });
        };
    for (id, algorithm) in [
        ("aes-128-gcm", &AES_128_GCM),
        ("aes-256-gcm", &AES_256_GCM),
        ("chacha20-poly1305", &CHACHA20_POLY1305),
    ] {
        measure(id, Unit::BytesPerSecond, true, &|threads| {
            Ok(parallel(threads, duration, |deadline| {
                seal(algorithm, deadline)
            }))
        });
    }
    let configs = handshake_configs().map_err(|error| error.to_string());
    measure("tls-handshake", Unit::PerSecond, true, &|threads| {
        let configs = configs
            .as_ref()
            .map_err(|error| io::Error::other(error.clone()))?;
        let failed = AtomicBool::new(false);
        let rate = parallel(threads, duration, |deadline| {
            let mut count = 0;
            while Instant::now() < deadline {
                if handshake(configs).is_err() {
                    failed.store(true, Ordering::Relaxed);
                    break;
                }
                count += 1;
            }
            count
        });
        if failed.load(Ordering::Relaxed) {
            Err(io::Error::other("TLS handshake failed"))
        } else {
            Ok(rate)
        }
    });
    measure("allocation", Unit::PerSecond, true, &|threads| {
        Ok(parallel(threads, duration, allocate))
    });
    measure("tcp-loopback", Unit::BytesPerSecond, false, &|_| {
        tcp(duration)
    });
    measure("udp-loopback", Unit::PerSecond, false, &|_| udp(duration));
    results
}

/// Starts all threads simultaneously and returns the sum of their per-thread rates.
fn parallel(threads: usize, duration: Duration, work: impl Fn(Instant) -> u64 + Sync) -> f64 {
    let barrier = Barrier::new(threads);
    thread::scope(|scope| {
        let workers: Vec<_> = (0..threads)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    let started = Instant::now();
                    let amount = work(started + duration);
                    amount as f64 / started.elapsed().as_secs_f64()
                })
            })
            .collect();
        workers
            .into_iter()
            .map(|worker| worker.join().unwrap_or(f64::NAN))
            .sum()
    })
}

fn seal(algorithm: &'static Algorithm, deadline: Instant) -> u64 {
    let key = LessSafeKey::new(
        UnboundKey::new(algorithm, &vec![7; algorithm.key_len()]).expect("valid key length"),
    );
    let mut buffer = vec![0; RECORD];
    let (mut counter, mut bytes) = (0u64, 0u64);
    while Instant::now() < deadline {
        for _ in 0..16 {
            let mut nonce = [0; 12];
            nonce[4..].copy_from_slice(&counter.to_be_bytes());
            counter += 1;
            let tag = key.seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::empty(),
                &mut buffer,
            );
            let _ = black_box(tag.expect("in-memory seal"));
            bytes += RECORD as u64;
        }
    }
    bytes
}

/// Short-lived allocations of varied sizes approximating connection buffers and packet allocations.
fn allocate(deadline: Instant) -> u64 {
    const SIZES: [usize; 8] = [64, 256, 1024, 4096, 16384, 512, 128, 2048];
    let mut live = VecDeque::with_capacity(65);
    let mut operations = 0u64;
    while Instant::now() < deadline {
        for _ in 0..256 {
            let mut buffer = Vec::<u8>::with_capacity(SIZES[operations as usize % SIZES.len()]);
            buffer.push(1);
            live.push_back(black_box(buffer));
            if live.len() > 64 {
                drop(live.pop_front());
            }
            operations += 1;
        }
    }
    operations
}

struct Handshake {
    client: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
}

fn handshake_configs() -> Result<Handshake, Box<dyn std::error::Error>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let certificate = CertificateDer::from(certified.cert.der().to_vec());
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));
    let server = ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![certificate], key)?;
    let mut client = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SignatureOnly(
            provider.signature_verification_algorithms,
        )))
        .with_no_client_auth();
    client.resumption = rustls::client::Resumption::disabled();
    Ok(Handshake {
        client: Arc::new(client),
        server: Arc::new(server),
    })
}

/// Verifies handshake signatures without validating the certificate chain so per-handshake signature cost matches real connections.
#[derive(Debug)]
struct SignatureOnly(WebPkiSupportedAlgorithms);

impl ServerCertVerifier for SignatureOnly {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, certificate, signature, &self.0)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, certificate, signature, &self.0)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}

fn handshake(configs: &Handshake) -> io::Result<()> {
    let name = ServerName::try_from("localhost").expect("valid server name");
    let mut client = Connection::from(
        ClientConnection::new(configs.client.clone(), name).map_err(io::Error::other)?,
    );
    let mut server =
        Connection::from(ServerConnection::new(configs.server.clone()).map_err(io::Error::other)?);
    let mut buffer = Vec::new();
    for _ in 0..16 {
        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(());
        }
        transfer(&mut client, &mut server, &mut buffer)?;
        transfer(&mut server, &mut client, &mut buffer)?;
    }
    Err(io::Error::other("TLS handshake did not complete"))
}

fn transfer(from: &mut Connection, to: &mut Connection, buffer: &mut Vec<u8>) -> io::Result<()> {
    buffer.clear();
    while from.wants_write() {
        from.write_tls(buffer)?;
    }
    let mut pending = &buffer[..];
    while !pending.is_empty() {
        to.read_tls(&mut pending)?;
        to.process_new_packets().map_err(io::Error::other)?;
    }
    Ok(())
}

/// Kernel forwarding ceiling of a single loopback TCP connection.
fn tcp(duration: Duration) -> io::Result<f64> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let sender = thread::spawn(move || -> io::Result<()> {
        let mut stream = TcpStream::connect(address)?;
        let block = vec![0; BLOCK];
        let deadline = Instant::now() + duration;
        while Instant::now() < deadline {
            stream.write_all(&block)?;
        }
        Ok(())
    });
    let (mut stream, _) = listener.accept()?;
    let started = Instant::now();
    let mut buffer = vec![0; BLOCK];
    let mut bytes = 0u64;
    loop {
        match stream.read(&mut buffer)? {
            0 => break,
            count => bytes += count as u64,
        }
    }
    let elapsed = started.elapsed().as_secs_f64();
    sender
        .join()
        .map_err(|_| io::Error::other("sender panicked"))??;
    Ok(bytes as f64 / elapsed)
}

/// Per-packet receive ceiling of a single loopback UDP socket while the sender transmits continuously at full speed.
fn udp(duration: Duration) -> io::Result<f64> {
    let receiver = UdpSocket::bind("127.0.0.1:0")?;
    receiver.set_read_timeout(Some(Duration::from_millis(200)))?;
    let address = receiver.local_addr()?;
    let sender = thread::spawn(move || -> io::Result<()> {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        socket.connect(address)?;
        let packet = [0; DATAGRAM];
        let deadline = Instant::now() + duration;
        while Instant::now() < deadline {
            for _ in 0..64 {
                // The kernel may reject sends when the receive buffer is full; keep sending.
                if let Err(error) = socket.send(&packet)
                    && !matches!(error.raw_os_error(), Some(code) if code == ENOBUFS)
                    && error.kind() != io::ErrorKind::WouldBlock
                {
                    return Err(error);
                }
            }
        }
        Ok(())
    });
    let started = Instant::now();
    let deadline = started + duration;
    let mut buffer = [0; DATAGRAM];
    let mut packets = 0u64;
    while Instant::now() < deadline {
        match receiver.recv(&mut buffer) {
            Ok(_) => packets += 1,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) => {}
            Err(error) => return Err(error),
        }
    }
    let elapsed = started.elapsed().as_secs_f64();
    sender
        .join()
        .map_err(|_| io::Error::other("sender panicked"))??;
    Ok(packets as f64 / elapsed)
}

#[cfg(unix)]
const ENOBUFS: i32 = libc::ENOBUFS;
#[cfg(windows)]
const ENOBUFS: i32 = 10055;
