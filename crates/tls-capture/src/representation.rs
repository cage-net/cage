//! Display decodes only the bounded body copy; forwarding and export preserve raw bytes.
use super::*;
use std::io::Read;
pub(super) fn detail(record: &Record) -> Result<serde_json::Value, String> {
    let mut value = serde_json::to_value(record).map_err(|e| e.to_string())?;
    for (name, message) in [("request", &record.request), ("response", &record.response)] {
        let (text, note) = preview(message);
        value[name]["preview"] = serde_json::json!(text);
        value[name]["previewNote"] = serde_json::json!(note);
    }
    Ok(value)
}
fn decode(message: &Message) -> (Option<Vec<u8>>, Option<String>) {
    let Ok(bytes) = STANDARD.decode(&message.body_base64) else {
        return (None, Some("invalid body record".into()));
    };
    let encoding = message
        .headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-encoding"))
        .map(|(_, value)| value.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let mut reader: Box<dyn Read + '_> = match encoding.as_str() {
        "" | "identity" => Box::new(bytes.as_slice()),
        "gzip" => Box::new(flate2::read::MultiGzDecoder::new(bytes.as_slice())),
        "deflate" => Box::new(flate2::read::ZlibDecoder::new(bytes.as_slice())),
        "br" => Box::new(brotli::Decompressor::new(bytes.as_slice(), 4096)),
        _ => return (None, Some("unsupported content encoding; export to inspect".into())),
    };
    let mut decoded = Vec::new();
    let result = reader
        .by_ref()
        .take((BODY_LIMIT + 1) as u64)
        .read_to_end(&mut decoded);
    let limited = decoded.len() > BODY_LIMIT;
    decoded.truncate(BODY_LIMIT);
    if result.is_err() && decoded.is_empty() {
        return (None, Some("body was not fully captured and cannot be decoded".into()));
    }
    (
        Some(decoded),
        if limited {
            Some("decoded body preview is limited to the first 64 KiB".into())
        } else if result.is_err() {
            Some("body was not fully captured; showing decoded prefix only".into())
        } else {
            None
        },
    )
}
fn preview(message: &Message) -> (Option<String>, Option<String>) {
    let (decoded, note) = decode(message);
    match decoded {
        Some(bytes) => match String::from_utf8(bytes) {
            Ok(text) => (Some(text), note),
            Err(error) if error.utf8_error().error_len().is_none() => {
                let valid = error.utf8_error().valid_up_to();
                (
                    Some(String::from_utf8(error.into_bytes()[..valid].to_vec()).unwrap()),
                    note.or(Some("trailing character was truncated".into())),
                )
            }
            Err(_) => (None, Some("body cannot be displayed; export to inspect".into())),
        },
        None => (None, note),
    }
}

pub(super) fn har(record: &Record) -> String {
    let headers = |message: &Message| {
        message
            .headers
            .iter()
            .map(|(name, value)| serde_json::json!({"name":name,"value":value}))
            .collect::<Vec<_>>()
    };
    let mime = |message: &Message| {
        message
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
            .map(|(_, value)| value.clone())
            .unwrap_or("application/octet-stream".into())
    };
    let (request, request_note) = decode(&record.request);
    let mut post_data =
        serde_json::json!({"mimeType":mime(&record.request),"text":"","_decodeNote":request_note});
    if let Some(bytes) = request {
        match String::from_utf8(bytes) {
            Ok(text) => post_data["text"] = serde_json::json!(text),
            Err(bytes) => {
                post_data["text"] = serde_json::json!(STANDARD.encode(bytes.as_bytes()));
                post_data["_encoding"] = serde_json::json!("base64");
            }
        }
    }
    let (response, response_note) = decode(&record.response);
    let mut content = serde_json::json!({"size":response.as_ref().map_or(0,Vec::len),"mimeType":mime(&record.response),"_decodeNote":response_note});
    if let Some(bytes) = response {
        content["text"] = serde_json::json!(STANDARD.encode(bytes));
        content["encoding"] = serde_json::json!("base64");
    }
    let started =
        time::OffsetDateTime::from_unix_timestamp_nanos(record.started_at as i128 * 1_000_000)
            .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    let status_text = record
        .status
        .and_then(|code| hyper::StatusCode::from_u16(code).ok())
        .and_then(|status| status.canonical_reason())
        .unwrap_or("");
    let url = if record.method == "CONNECT" {
        format!("https://{}:{}/", record.host, record.port)
    } else {
        format!("https://{}:{}{}", record.host, record.port, record.path)
    };
    // Messages are exported under browser-style HAR `_webSocketMessages`; the tunnel summary omits duplicates.
    let messages = record
        .tunnel
        .iter()
        .flat_map(|tunnel| &tunnel.messages)
        .map(|message| {
            let opcode = match message.kind.as_str() {
                "text" => 1,
                "binary" => 2,
                "close" => 8,
                "ping" => 9,
                _ => 10,
            };
            serde_json::json!({
                "type":if message.upload {"send"} else {"receive"},
                "time":message.at as f64/1000.0,"opcode":opcode,
                "data":message.text.as_ref().or(message.body_base64.as_ref()),
                "_encoding":message.body_base64.as_ref().map(|_|"base64"),
                "_bytes":message.bytes,"_truncated":message.truncated,
            })
        })
        .collect::<Vec<_>>();
    let tunnel = record.tunnel.clone().map(|mut tunnel| {
        tunnel.messages.clear();
        tunnel
    });
    let entry = serde_json::json!({
        "startedDateTime":format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",started.year(),u8::from(started.month()),started.day(),started.hour(),started.minute(),started.second(),started.millisecond()),
        "time":0,
        "request":{
            "method":record.method,"url":url,"httpVersion":record.protocol,
            "headers":headers(&record.request),"cookies":[],"queryString":[],"headersSize":-1,"bodySize":record.request.body_bytes,"postData":post_data,
            "_rawBodyBase64":record.request.body_base64,"_complete":record.request.complete
        },
        "response":{
            "status":record.status.unwrap_or(0),"statusText":status_text,"httpVersion":record.protocol,
            "headers":headers(&record.response),"cookies":[],"redirectURL":"","headersSize":-1,"bodySize":record.response.body_bytes,"content":content,
            "_rawBodyBase64":record.response.body_base64,"_complete":record.response.complete
        },
        "cache":{},"timings":{"send":0,"wait":0,"receive":0},"_timingsAvailable":false,
        "_tunnel":tunnel,"_webSocketMessages":messages,"_connectTarget":if record.method=="CONNECT" {Some(&record.path)} else {None},
        "_requestTruncated":record.request.truncated,"_responseTruncated":record.response.truncated,"_error":record.error
    });
    serde_json::to_string_pretty(&serde_json::json!({"log":{"version":"1.2","creator":{"name":"Cage","version":env!("CARGO_PKG_VERSION")},"entries":[entry]}})).unwrap()
}
