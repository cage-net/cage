//! CLI lookup helpers: builds single-question requests and renders wire responses as text.
use crate::wire;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RecordType};
use std::{io, net::IpAddr};

/// Extracts IP addresses from a diagnostic response, preserving upstream order; error responses are surfaced rather than treated as empty.
pub fn addresses(response: &[u8]) -> io::Result<Vec<IpAddr>> {
    use hickory_proto::rr::RData;
    let message = wire::parse(response)?;
    if message.message_type != MessageType::Response || message.metadata.truncation {
        return Err(io::Error::other("DNS response is incomplete"));
    }
    if message.metadata.response_code != ResponseCode::NoError {
        return Err(io::Error::other(format!(
            "DNS: {}",
            message.metadata.response_code
        )));
    }
    let mut addresses = Vec::new();
    for record in &message.answers {
        let address = match &record.data {
            RData::A(address) => IpAddr::V4(address.0),
            RData::AAAA(address) => IpAddr::V6(address.0),
            _ => continue,
        };
        if !addresses.contains(&address) {
            addresses.push(address);
        }
    }
    Ok(addresses)
}

/// Builds a recursive query. When `name` is an IP address, queries its PTR record and `kind` must be omitted or PTR.
pub fn request(name: &str, kind: Option<&str>) -> Result<Vec<u8>, String> {
    let (name, kind) = match name.parse::<IpAddr>() {
        Ok(ip) => match kind.map(str::parse) {
            None | Some(Ok(RecordType::PTR)) => (Name::from(ip), RecordType::PTR),
            _ => return Err("IP addresses only support PTR queries".into()),
        },
        Err(_) => {
            let mut name = Name::from_utf8(name).map_err(|_| format!("Invalid domain name: {name}"))?;
            name.set_fqdn(true);
            let kind = match kind {
                Some(kind) => kind
                    .to_ascii_uppercase()
                    .parse()
                    .map_err(|_| format!("Invalid DNS record type: {kind}"))?,
                None => RecordType::A,
            };
            (name, kind)
        }
    };
    request_record(name, kind, false)
}

pub(crate) fn request_record(name: Name, kind: RecordType, request_ad: bool) -> Result<Vec<u8>, String> {
    let mut message = Message::new(rand::random(), MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.metadata.authentic_data = request_ad;
    message.add_query(Query::query(name, kind));
    message.to_vec().map_err(|e| e.to_string())
}

/// Renders a wire response as text: question and status on the first line, followed by answer records.
pub fn render(response: &[u8]) -> io::Result<String> {
    let message = wire::parse(response)?;
    let mut text = String::new();
    if let Some(question) = message.queries.first() {
        text += &format!("Query: {} {}\n", question.name(), question.query_type());
    }
    let code = message.metadata.response_code;
    text += &format!("Status: {code}\n");
    if message.metadata.truncation {
        text += "Response truncated\n";
    }
    if code == ResponseCode::NoError && message.answers.is_empty() {
        text += "No answer records\n";
    }
    for record in &message.answers {
        text += &format!("{record}\n");
    }
    Ok(text)
}
