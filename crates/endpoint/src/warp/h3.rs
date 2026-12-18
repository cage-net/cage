//! Minimal HTTP/3 required for this path: control stream SETTINGS, extended CONNECT requests, QPACK static table and literals, and HTTP Datagrams.
use quinn::{Connection, RecvStream, SendStream};
use std::io;

pub fn put_varint(buf: &mut Vec<u8>, value: u64) {
    match value {
        0..=0x3f => buf.push(value as u8),
        0x40..=0x3fff => buf.extend_from_slice(&(value as u16 | 0x4000).to_be_bytes()),
        0x4000..=0x3fff_ffff => buf.extend_from_slice(&(value as u32 | 0x8000_0000).to_be_bytes()),
        _ => buf.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

pub fn get_varint(buf: &mut &[u8]) -> Option<u64> {
    let first = *buf.first()?;
    let len = 1 << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut value = u64::from(first & 0x3f);
    for byte in &buf[1..len] {
        value = value << 8 | u64::from(*byte);
    }
    *buf = &buf[len..];
    Some(value)
}

async fn read_varint(stream: &mut RecvStream) -> io::Result<Option<u64>> {
    let mut first = [0u8];
    if stream
        .read(&mut first)
        .await
        .map_err(io::Error::other)?
        .is_none_or(|n| n == 0)
    {
        return Ok(None);
    }
    let len = 1 << (first[0] >> 6);
    let mut rest = [0u8; 7];
    stream
        .read_exact(&mut rest[..len - 1])
        .await
        .map_err(io::Error::other)?;
    let mut value = u64::from(first[0] & 0x3f);
    for byte in &rest[..len - 1] {
        value = value << 8 | u64::from(*byte);
    }
    Ok(Some(value))
}

/// Reads a single HTTP/3 frame; returns `None` on stream EOF.
pub async fn read_frame(stream: &mut RecvStream) -> io::Result<Option<(u64, Vec<u8>)>> {
    let Some(kind) = read_varint(stream).await? else {
        return Ok(None);
    };
    let Some(len) = read_varint(stream).await? else {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "missing HTTP/3 frame length"));
    };
    if len > 1 << 16 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "HTTP/3 frame too large"));
    }
    let mut payload = vec![0; len as usize];
    stream
        .read_exact(&mut payload)
        .await
        .map_err(io::Error::other)?;
    Ok(Some((kind, payload)))
}

pub(super) fn frame(kind: u64, payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(payload.len() + 8);
    put_varint(&mut buf, kind);
    put_varint(&mut buf, payload.len() as u64);
    buf.extend_from_slice(payload);
    buf
}

/// QPACK dynamic table capacity and blocked streams are 0; enables extended CONNECT and HTTP Datagrams.
/// The official client still sends the deprecated draft-00 H3_DATAGRAM (0x276).
const SETTINGS: &[(u64, u64)] = &[(0x01, 0), (0x07, 0), (0x08, 1), (0x33, 1), (0x276, 1)];

/// Opens the control stream and sends SETTINGS. The returned send stream must stay open; closing it is a connection error.
pub async fn open_control(conn: &Connection) -> io::Result<SendStream> {
    let mut stream = conn.open_uni().await.map_err(io::Error::other)?;
    let mut settings = Vec::new();
    for (id, value) in SETTINGS {
        put_varint(&mut settings, *id);
        put_varint(&mut settings, *value);
    }
    let mut buf = vec![0x00];
    buf.extend(frame(0x04, &settings));
    stream.write_all(&buf).await.map_err(io::Error::other)?;
    Ok(stream)
}

/// Drains server unidirectional streams. Server SETTINGS only impose constraints we already satisfy, and unknown stream types are ignored per RFC 9114.
pub async fn drain_uni(conn: Connection) {
    while let Ok(mut stream) = conn.accept_uni().await {
        tokio::spawn(async move {
            let mut sink = vec![0; 4096];
            while let Ok(Some(_)) = stream.read(&mut sink).await {}
        });
    }
}

fn put_prefixed(buf: &mut Vec<u8>, flags: u8, prefix: u8, value: usize) {
    let max = (1usize << prefix) - 1;
    if value < max {
        buf.push(flags | value as u8);
        return;
    }
    buf.push(flags | max as u8);
    let mut rest = value - max;
    while rest >= 0x80 {
        buf.push((rest as u8 & 0x7f) | 0x80);
        rest >>= 7;
    }
    buf.push(rest as u8);
}

fn get_prefixed(buf: &mut &[u8], prefix: u8) -> Option<usize> {
    let max = (1usize << prefix) - 1;
    let first = *buf.first()? as usize & max;
    *buf = &buf[1..];
    if first < max {
        return Some(first);
    }
    let mut value = max;
    let mut shift = 0;
    loop {
        let byte = *buf.first()?;
        *buf = &buf[1..];
        value = value.checked_add(((byte & 0x7f) as usize).checked_shl(shift)?)?;
        if byte & 0x80 == 0 {
            return Some(value);
        }
        shift += 7;
    }
}

fn put_string(buf: &mut Vec<u8>, flags: u8, prefix: u8, value: &str) {
    put_prefixed(buf, flags, prefix, value.len());
    buf.extend_from_slice(value.as_bytes());
}

/// Reads a string literal; Huffman-encoded values are not decoded and return `None`.
fn get_string(buf: &mut &[u8], prefix: u8) -> Option<Option<String>> {
    let huffman = *buf.first()? & (1 << prefix) != 0;
    let len = get_prefixed(buf, prefix)?;
    let raw = buf.get(..len)?;
    *buf = &buf[len..];
    Some((!huffman).then(|| String::from_utf8_lossy(raw).into_owned()))
}

/// Encodes CONNECT-IP request headers using only the static table and literals, without a dynamic table.
pub fn connect_headers(authority: &str, protocol: &str) -> Vec<u8> {
    let mut block = vec![0x00, 0x00];
    block.push(0xc0 | 15); // :method CONNECT
    block.push(0xc0 | 23); // :scheme https
    put_prefixed(&mut block, 0x50, 4, 0); // :authority
    put_string(&mut block, 0x00, 7, authority);
    block.push(0xc0 | 1); // :path /
    for (name, value) in [
        (":protocol", protocol),
        ("capsule-protocol", "?1"),
        ("user-agent", ""),
    ] {
        put_string(&mut block, 0x20, 3, name);
        put_string(&mut block, 0x00, 7, value);
    }
    frame(0x01, &block)
}

/// Extracts `:status` from a response header block (RFC 9204 Appendix A static table entry or literal).
pub fn response_status(block: &[u8]) -> Option<u16> {
    const STATIC: &[(usize, u16)] = &[
        (24, 103),
        (25, 200),
        (26, 304),
        (27, 404),
        (28, 503),
        (63, 100),
        (64, 204),
        (65, 206),
        (66, 302),
        (67, 400),
        (68, 403),
        (69, 421),
        (70, 425),
        (71, 500),
    ];
    let mut rest = block;
    // Dynamic table capacity is 0: both Required Insert Count and Base must be 0.
    if get_prefixed(&mut rest, 8)? != 0 {
        return None;
    }
    get_prefixed(&mut rest, 7)?;
    while let Some(&first) = rest.first() {
        if first & 0xc0 == 0xc0 {
            let index = get_prefixed(&mut rest, 6)?;
            if let Some((_, status)) = STATIC.iter().find(|(i, _)| *i == index) {
                return Some(*status);
            }
        } else if first & 0xd0 == 0x50 {
            let index = get_prefixed(&mut rest, 4)?;
            let value = get_string(&mut rest, 7)?;
            if (24..=28).contains(&index) || (63..=71).contains(&index) {
                return value?.parse().ok();
            }
        } else if first & 0xe0 == 0x20 {
            get_string(&mut rest, 3)?;
            get_string(&mut rest, 7)?;
        } else {
            return None;
        }
    }
    None
}

/// HTTP Datagram: Quarter Stream ID, Context ID 0, and IP packet.
pub fn encode_datagram(quarter: u64, packet: &[u8]) -> bytes::Bytes {
    let mut buf = Vec::with_capacity(packet.len() + 4);
    put_varint(&mut buf, quarter);
    put_varint(&mut buf, 0);
    buf.extend_from_slice(packet);
    buf.into()
}

pub fn decode_datagram(quarter: u64, datagram: &[u8]) -> Option<&[u8]> {
    let mut rest = datagram;
    (get_varint(&mut rest)? == quarter && get_varint(&mut rest)? == 0).then_some(rest)
}

/// Standard RFC 9114 CONNECT carrying only the method and IP target authority.
pub fn connect_tcp_headers(authority: &str) -> Vec<u8> {
    let mut block = vec![0, 0, 0xcf]; // :method CONNECT
    put_prefixed(&mut block, 0x50, 4, 0);
    put_string(&mut block, 0, 7, authority);
    frame(1, &block)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_is_read_from_static_and_literal_fields() {
        // Server sends literal fields (such as GREASE) before the static-table :status 200.
        let mut block = vec![0x00, 0x00];
        put_string(&mut block, 0x20, 3, "cf-warp-colo");
        put_string(&mut block, 0x00, 7, "SJC");
        block.push(0xc0 | 25);
        assert_eq!(response_status(&block), Some(200));

        let mut block = vec![0x00, 0x00];
        put_prefixed(&mut block, 0x50, 4, 24);
        put_string(&mut block, 0x00, 7, "429");
        assert_eq!(response_status(&block), Some(429));

        let mut block = vec![0x00, 0x00];
        put_prefixed(&mut block, 0xc0, 6, 68);
        assert_eq!(response_status(&block), Some(403));
        assert_eq!(response_status(&[0x01, 0x00, 0xc0 | 25]), None);

        let datagram = encode_datagram(70, b"packet");
        assert_eq!(decode_datagram(70, &datagram), Some(&b"packet"[..]));
        assert_eq!(decode_datagram(0, &datagram), None);
    }
}
