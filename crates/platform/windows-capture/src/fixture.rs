//! Live SOCKS5 server for transparent end-to-end tests. Runs in the excluded controller.
use std::{
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
};
#[derive(Default)]
pub struct Counts {
    pub tcp: AtomicU64,
    pub udp: AtomicU64,
    pub errors: AtomicU64,
}
pub async fn start() -> io::Result<(SocketAddr, Arc<Counts>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    let counts = Arc::new(Counts::default());
    let log = counts.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let log = log.clone();
            tokio::spawn(async move {
                if serve(stream, log.clone()).await.is_err() {
                    log.errors.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
    });
    Ok((address, counts))
}
async fn serve(mut stream: TcpStream, log: Arc<Counts>) -> io::Result<()> {
    if stream.read_u8().await? != 5 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let n = stream.read_u8().await?;
    let mut methods = vec![0; n as usize];
    stream.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    stream.write_all(&[5, 0]).await?;
    let mut header = [0; 4];
    stream.read_exact(&mut header).await?;
    let ip: std::net::IpAddr = match header[3] {
        1 => {
            let mut b = [0; 4];
            stream.read_exact(&mut b).await?;
            b.into()
        }
        4 => {
            let mut b = [0; 16];
            stream.read_exact(&mut b).await?;
            b.into()
        }
        _ => return Err(io::ErrorKind::InvalidData.into()),
    };
    let target = SocketAddr::new(ip, stream.read_u16().await?);
    if header[1] == 1 {
        let mut upstream = TcpStream::connect(target).await?;
        stream.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await?;
        log.tcp.fetch_add(1, Ordering::Relaxed);
        tokio::io::copy_bidirectional(&mut stream, &mut upstream).await?;
        return Ok(());
    }
    if header[1] != 3 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let relay = UdpSocket::bind("127.0.0.1:0").await?;
    let remote4 = UdpSocket::bind("0.0.0.0:0").await?;
    let remote6 = UdpSocket::bind("[::]:0").await?;
    let mut reply = vec![5, 0, 0, 1, 127, 0, 0, 1];
    reply.extend_from_slice(&relay.local_addr()?.port().to_be_bytes());
    stream.write_all(&reply).await?;
    let mut client = None;
    let mut input = vec![0; 65536];
    let mut v4 = vec![0; 65536];
    let mut v6 = vec![0; 65536];
    let mut control = [0];
    loop {
        tokio::select! {
            received=relay.recv_from(&mut input)=>{
                let(n,source)=received?;
                let Some((destination,offset))=socks5::parse_udp(&input[..n]) else {return Err(io::ErrorKind::InvalidData.into());};
                let ip:std::net::IpAddr=destination.host.parse().map_err(|_|io::ErrorKind::InvalidData)?;
                let target=SocketAddr::new(ip,destination.port);
                client=Some(source);
                (if ip.is_ipv4(){&remote4}else{&remote6}).send_to(&input[offset..n],target).await?;
                log.udp.fetch_add(1,Ordering::Relaxed);
            }
            received=remote4.recv_from(&mut v4)=>{let(n,source)=received?;respond(&relay,client,source,&v4[..n]).await?;}
            received=remote6.recv_from(&mut v6)=>{let(n,source)=received?;respond(&relay,client,source,&v6[..n]).await?;}
            _=stream.read(&mut control)=>return Ok(()),
        }
    }
}
async fn respond(
    relay: &UdpSocket,
    client: Option<SocketAddr>,
    source: SocketAddr,
    bytes: &[u8],
) -> io::Result<()> {
    let mut reply = socks5::udp_header(&source.ip().to_canonical().to_string(), source.port())
        .map_err(|_| io::ErrorKind::InvalidData)?;
    reply.extend_from_slice(bytes);
    relay
        .send_to(&reply, client.ok_or(io::ErrorKind::InvalidData)?)
        .await?;
    Ok(())
}
