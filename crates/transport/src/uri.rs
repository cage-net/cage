//! URI parameter encoding for `Tls` and `Transport`, shared by protocols built on the common transport layer.
use crate::{Tls, Transport};
use outbound::uri::encode_alpn;

pub fn push_tls_query(
    query: &mut Vec<(&'static str, String)>,
    tls: Option<&Tls>,
    include_security: bool,
) -> Result<(), String> {
    if let Some(tls) = tls {
        if let Some(sni) = &tls.server_name
            && !sni.is_empty()
        {
            query.push(("sni", sni.clone()));
        }
        if let Some(profile) = &tls.client_fingerprint {
            query.push(("fp", profile.clone()));
        }
        let alpn = encode_alpn(&tls.alpn)?;
        if !alpn.is_empty() {
            query.push(("alpn", alpn));
        }
        query.push((
            "allowInsecure",
            if tls.skip_cert_verify { "1" } else { "0" }.into(),
        ));
    } else {
        query.push(("allowInsecure", "0".into()));
    }
    if include_security {
        query.push((
            "security",
            if tls.is_some() { "tls" } else { "none" }.into(),
        ));
    }
    Ok(())
}

pub fn push_transport_query(query: &mut Vec<(&'static str, String)>, transport: &Transport) {
    match transport {
        Transport::Tcp => query.push(("type", "tcp".into())),
        Transport::WebSocket { path, host } => {
            query.push(("type", "ws".into()));
            query.push(("path", path.clone()));
            if let Some(host) = host
                && !host.is_empty()
            {
                query.push(("host", host.clone()));
            }
        }
        Transport::Grpc { service_name } => {
            query.push(("type", "grpc".into()));
            if !service_name.is_empty() {
                query.push(("serviceName", service_name.clone()));
            }
        }
    }
}
