use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::rdata::opt::EdnsCode;
use hickory_proto::serialize::binary::{BinDecodable, BinDecoder};
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub(crate) fn parse(wire: &[u8]) -> io::Result<Message> {
    if !(12..=65535).contains(&wire.len()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid DNS message length",
        ));
    }
    let questions = usize::from(u16::from_be_bytes([wire[4], wire[5]]));
    let records: usize = wire[6..12]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|bytes| usize::from(u16::from_be_bytes(*bytes)))
        .sum();
    if questions * 5 + records * 11 > wire.len() - 12 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS record counts exceed message length",
        ));
    }
    let mut decoder = BinDecoder::new(wire);
    let message = Message::read(&mut decoder).map_err(io::Error::other)?;
    if !decoder.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS message contains trailing data",
        ));
    }
    Ok(message)
}
pub(crate) fn query(wire: &[u8]) -> io::Result<Message> {
    let m = parse(wire)?;
    if m.message_type != MessageType::Query || m.queries.len() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS query must contain exactly one question",
        ));
    }
    Ok(m)
}
pub(crate) fn response(wire: &[u8], request: &Message, id: u16) -> io::Result<Message> {
    let m = parse(wire)?;
    if m.message_type != MessageType::Response
        || m.id != id
        || m.op_code != request.op_code
        || m.queries != request.queries
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "DNS response does not match request",
        ));
    }
    Ok(m)
}
pub(crate) fn encode(m: &Message) -> io::Result<Vec<u8>> {
    m.to_vec().map_err(io::Error::other)
}

pub(crate) fn doq_request(query: &mut Message) -> io::Result<Option<Vec<u8>>> {
    let options = query.edns.as_mut().map(|edns| edns.options_mut());
    if query.metadata.id != 0
        || options.as_ref().is_some_and(|options| options.get(EdnsCode::Keepalive).is_some())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "DoQ request contains invalid transaction ID or TCP keepalive option",
        ));
    }
    if let Some(options) = options
        && options.get(EdnsCode::Padding).is_some()
    {
        // Padding is connection-specific; strip it so identical queries can still hit the cache.
        options.remove(EdnsCode::Padding);
        return encode(query).map(Some);
    }
    Ok(None)
}

pub(crate) fn doq_response(wire: Vec<u8>) -> io::Result<Vec<u8>> {
    if wire.get(10..12) == Some(&[0, 0]) {
        return Ok(wire);
    }
    let mut message = parse(&wire)?;
    if let Some(edns) = &mut message.edns {
        let options = edns.options_mut();
        if options.get(EdnsCode::Keepalive).is_some() || options.get(EdnsCode::Padding).is_some() {
            options.remove(EdnsCode::Keepalive);
            options.remove(EdnsCode::Padding);
            return encode(&message);
        }
    }
    Ok(wire)
}
pub(crate) fn failure(q: &Message, code: ResponseCode) -> io::Result<Vec<u8>> {
    encode(&reply(q, code))
}
pub(crate) fn reply(q: &Message, code: ResponseCode) -> Message {
    let mut m = Message::error_msg(q.id, q.op_code, code);
    m.metadata.recursion_desired = q.recursion_desired;
    m.metadata.recursion_available = true;
    m.edns = q.edns.as_ref().map(|request| {
        let mut edns = hickory_proto::op::Edns::new();
        edns.set_max_payload(request.max_payload());
        edns.flags_mut().dnssec_ok = request.flags().dnssec_ok;
        edns
    });
    for question in &q.queries {
        m.add_query(question.clone());
    }
    m
}
/// Authoritative response for a local record: answers A queries and returns empty NOERROR for other types.
pub(crate) fn local(
    q: &Message,
    code: ResponseCode,
    address: Option<std::net::Ipv4Addr>,
) -> io::Result<Vec<u8>> {
    answer(q, code, address.map(std::net::IpAddr::V4), 60)
}
/// Authoritative response answering with a single address, or empty when `address` is `None`.
pub(crate) fn answer(
    q: &Message,
    code: ResponseCode,
    address: Option<std::net::IpAddr>,
    ttl: u32,
) -> io::Result<Vec<u8>> {
    use hickory_proto::rr::RData;
    let mut m = reply(q, code);
    m.metadata.authoritative = true;
    if let (Some(address), Some(question)) = (address, q.queries.first()) {
        let data = match address {
            std::net::IpAddr::V4(address) => RData::A(address.into()),
            std::net::IpAddr::V6(address) => RData::AAAA(address.into()),
        };
        m.add_answer(hickory_proto::rr::Record::from_rdata(
            question.name().clone(),
            ttl,
            data,
        ));
    }
    encode(&m)
}
pub(crate) fn supported(q: &Message) -> bool {
    q.op_code == OpCode::Query
        && q.signature.is_none()
        && !q
            .additionals
            .iter()
            .any(|record| record.record_type() == hickory_proto::rr::RecordType::SIG)
}
pub(crate) fn udp_response(mut wire: Vec<u8>, q: &Message) -> io::Result<Vec<u8>> {
    let limit = q
        .edns
        .as_ref()
        .map_or(512, |edns| usize::from(edns.max_payload()).max(512))
        .min(65507);
    if wire.len() <= limit {
        return Ok(wire);
    }
    let mut m = parse(&wire)?;
    m.metadata.truncation = true;
    // Preserve header, question, and EDNS without truncating mid-record or breaking compression pointers.
    m.answers.clear();
    m.authorities.clear();
    m.additionals.clear();
    wire = encode(&m)?;
    if wire.len() > limit {
        m.edns.take();
        wire = encode(&m)?;
    }
    Ok(wire)
}
pub async fn read_frame<R: AsyncRead + Unpin>(stream: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut first = [0];
    if stream.read(&mut first).await? == 0 {
        return Ok(None);
    }
    let second = stream.read_u8().await?;
    let length = u16::from_be_bytes([first[0], second]) as usize;
    if length < 12 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid DNS frame length"));
    }
    let mut wire = vec![0; length];
    stream.read_exact(&mut wire).await?;
    Ok(Some(wire))
}
pub async fn write_frame<W: AsyncWrite + Unpin>(stream: &mut W, wire: &[u8]) -> io::Result<()> {
    let length = u16::try_from(wire.len()).map_err(io::Error::other)?;
    stream.write_all(&length.to_be_bytes()).await?;
    stream.write_all(wire).await?;
    stream.flush().await
}
