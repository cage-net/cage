use super::*;
use hickory_proto::op::ResponseCode;
use std::ffi::{CString, c_char, c_int};

#[cfg_attr(target_env = "gnu", link(name = "resolv"))]
unsafe extern "C" {
    fn res_query(
        name: *const c_char,
        class: c_int,
        kind: c_int,
        answer: *mut u8,
        length: c_int,
    ) -> c_int;
    fn __h_errno_location() -> *mut c_int;
}

fn nameservers(config: &str) -> impl Iterator<Item = IpAddr> + '_ {
    config.lines().filter_map(|line| {
        let mut words = line.split_whitespace();
        (words.next()? == "nameserver").then_some(())?;
        words.next()?.parse().ok()
    })
}

pub(super) fn servers() -> Vec<IpAddr> {
    let Ok(config) = std::fs::read_to_string("/etc/resolv.conf") else {
        return Vec::new();
    };
    let servers: Vec<_> = nameservers(&config).collect();
    if servers.iter().any(|ip| !ip.is_loopback()) {
        return servers;
    }
    // systemd-resolved's local stub cannot be reached via a remote proxy; read its configured upstream servers.
    std::fs::read_to_string("/run/systemd/resolve/resolv.conf")
        .map(|config| nameservers(&config).collect())
        .unwrap_or_default()
}

pub(super) fn direct_servers() -> Vec<IpAddr> {
    let Ok(config) = std::fs::read_to_string("/etc/resolv.conf") else {
        return Vec::new();
    };
    let servers: Vec<_> = nameservers(&config).collect();
    if servers.iter().any(|ip| !ip.is_loopback()) {
        return servers;
    }
    let resolved: Vec<_> = std::fs::read_to_string("/run/systemd/resolve/resolv.conf")
        .map(|config| nameservers(&config).collect())
        .unwrap_or_default();
    if !resolved.is_empty() {
        resolved
    } else {
        servers
    }
}

pub(super) fn exchange(query: &Message, _exit: Exit, listen: &[SocketAddr]) -> io::Result<Vec<u8>> {
    // Refuse recursive queries when the system resolver points back to our standalone listener.
    let config = std::fs::read_to_string("/etc/resolv.conf")?;
    for ip in nameservers(&config) {
        if listen.iter().any(|address| {
            address.port() == 53
                && (address.ip() == ip
                    || (address.ip().is_unspecified() && address.is_ipv4() == ip.is_ipv4()))
        }) {
            return Err(io::Error::other("system DNS address points to local DNS listener"));
        }
    }
    let question = &query.queries[0];
    let name = CString::new(question.name().to_ascii()).map_err(io::Error::other)?;
    if matches!(question.query_type(), RecordType::A | RecordType::AAAA) {
        return addresses(query, &name);
    }
    let mut answer = vec![0u8; 65535];
    let length = unsafe {
        res_query(
            name.as_ptr(),
            1,
            u16::from(question.query_type()).into(),
            answer.as_mut_ptr(),
            answer.len() as c_int,
        )
    };
    if length < 0 {
        // res_query also returns -1 for NXDOMAIN, NODATA, SERVFAIL, etc.; when a complete
        // response is available, preserve the actual DNS status instead of failing over as a transport error.
        use hickory_proto::serialize::binary::{BinDecodable, BinDecoder};
        if let Ok(mut reply) = Message::read(&mut BinDecoder::new(&answer)) {
            let encoded = wire::encode(&reply)?;
            if wire::response(&encoded, query, reply.id).is_ok() {
                reply.metadata.id = query.id;
                reply.metadata.authentic_data = false;
                return wire::encode(&reply);
            }
        }
        return match unsafe { *__h_errno_location() } {
            1 => wire::failure(query, ResponseCode::NXDomain),
            4 => wire::failure(query, ResponseCode::NoError),
            status => Err(io::Error::other(format!("system DNS query failed: {status}"))),
        };
    }
    if length as usize > answer.len() {
        return Err(io::Error::other("system DNS response too large"));
    }
    answer.truncate(length as usize);
    let mut reply = wire::parse(&answer)?;
    // The system resolver generates its own transaction ID; still validate question and response shape.
    wire::response(&answer, query, reply.id)?;
    reply.metadata.id = query.id;
    reply.metadata.authentic_data = false;
    wire::encode(&reply)
}

fn addresses(query: &Message, name: &CString) -> io::Result<Vec<u8>> {
    // Strip the trailing root dot, which is not part of /etc/hosts entries.
    let name = CString::new(
        name.to_bytes()
            .strip_suffix(b".")
            .unwrap_or(name.to_bytes()),
    )
    .map_err(io::Error::other)?;
    let hints = libc::addrinfo {
        ai_family: libc::AF_UNSPEC,
        ai_socktype: libc::SOCK_STREAM,
        // Do not use AI_ADDRCONFIG; AAAA queries must not drop records due to current interface state.
        ..unsafe { std::mem::zeroed() }
    };
    let mut result = std::ptr::null_mut();
    let status = unsafe { libc::getaddrinfo(name.as_ptr(), std::ptr::null(), &hints, &mut result) };
    if status != 0 {
        // NSS cannot reliably distinguish NXDOMAIN from negative results of other name services.
        return Err(io::Error::other(format!("system address lookup failed: {status}")));
    }
    struct Addresses(*mut libc::addrinfo);
    impl Drop for Addresses {
        fn drop(&mut self) {
            unsafe {
                libc::freeaddrinfo(self.0);
            }
        }
    }
    let _guard = Addresses(result);
    let mut reply = wire::reply(query, ResponseCode::NoError);
    let question = &query.queries[0];
    let mut seen = std::collections::HashSet::new();
    while !result.is_null() {
        let entry = unsafe { &*result };
        let data = match (question.query_type(), entry.ai_family) {
            (RecordType::A, libc::AF_INET) if !entry.ai_addr.is_null() => {
                let address = unsafe { &*entry.ai_addr.cast::<libc::sockaddr_in>() };
                Some(RData::A(
                    std::net::Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes()).into(),
                ))
            }
            (RecordType::AAAA, libc::AF_INET6) if !entry.ai_addr.is_null() => {
                let address = unsafe { &*entry.ai_addr.cast::<libc::sockaddr_in6>() };
                Some(RData::AAAA(
                    std::net::Ipv6Addr::from(address.sin6_addr.s6_addr).into(),
                ))
            }
            _ => None,
        };
        if let Some(data) = data {
            if seen.insert(data.clone()) {
                reply.add_answer(Record::from_rdata(question.name().clone(), 60, data));
                if reply.answers.len() > 4096 {
                    return Err(io::Error::other("system DNS response too large"));
                }
            }
        }
        result = entry.ai_next;
    }
    wire::encode(&reply)
}
