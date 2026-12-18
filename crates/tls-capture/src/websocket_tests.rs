use super::{TunnelInfo, websocket::*};
use flate2::{Compress, Compression, FlushCompress};
use std::{collections::VecDeque, sync::Mutex};

fn frame(first: u8, payload: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
    let mut frame = vec![first];
    let bit = if mask.is_some() { 0x80 } else { 0 };
    match payload.len() {
        0..=125 => frame.push(bit | payload.len() as u8),
        126..=65535 => {
            frame.push(bit | 126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        }
        _ => {
            frame.push(bit | 127);
            frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
    }
    match mask {
        Some(key) => {
            frame.extend_from_slice(&key);
            frame.extend(payload.iter().enumerate().map(|(i, b)| b ^ key[i % 4]));
        }
        None => frame.extend_from_slice(payload),
    }
    frame
}
fn tunnel() -> TunnelInfo {
    TunnelInfo {
        kind: "websocket".into(),
        target: None,
        state: "active".into(),
        upload_bytes: 0,
        download_bytes: 0,
        finished_at: None,
        messages: VecDeque::new(),
        message_count: 0,
        dropped_messages: 0,
        messages_incomplete: false,
    }
}
fn parsed(parser: &mut Parser, bytes: &[u8]) -> TunnelInfo {
    let log = Mutex::new(Pending::default());
    parser.feed(bytes, &log);
    let mut tunnel = tunnel();
    log.lock().unwrap().publish(&mut tunnel);
    tunnel
}
fn deflate(compressor: &mut Compress, text: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(text.len() + 64);
    compressor
        .compress_vec(text, &mut output, FlushCompress::Sync)
        .unwrap();
    assert!(output.ends_with(&[0, 0, 0xff, 0xff]));
    output.truncate(output.len() - 4);
    output
}

#[test]
fn frames_split_at_every_byte_keep_mask_alignment() {
    let bytes = [
        frame(0x81, "中文消息".as_bytes(), Some([9, 8, 7, 6])),
        frame(0x82, &[0xff, 0x00], Some([1, 2, 3, 4])),
    ]
    .concat();
    let log = Mutex::new(Pending::default());
    let mut parser = Parser::new(true, false);
    for byte in bytes {
        parser.feed(&[byte], &log);
    }
    let mut tunnel = tunnel();
    log.lock().unwrap().publish(&mut tunnel);
    assert_eq!(tunnel.message_count, 2);
    assert!(tunnel.messages[0].upload);
    assert_eq!(tunnel.messages[0].text.as_deref(), Some("中文消息"));
    assert_eq!(tunnel.messages[1].body_base64.as_deref(), Some("/wA="));
}

#[test]
fn fragments_join_around_interleaved_control_frames() {
    let bytes = [
        frame(0x01, b"hel", None),
        frame(0x89, b"beat", None),
        frame(0x80, b"lo", None),
        frame(0x88, &[0x03, 0xe8, b'o', b'k'], None),
    ]
    .concat();
    let tunnel = parsed(&mut Parser::new(false, false), &bytes);
    let kinds: Vec<_> = tunnel.messages.iter().map(|m| m.kind.as_str()).collect();
    assert_eq!(kinds, ["ping", "text", "close"]);
    assert_eq!(tunnel.messages[1].text.as_deref(), Some("hello"));
    assert_eq!(tunnel.messages[2].text.as_deref(), Some("1000 ok"));
}

#[test]
fn compressed_messages_share_context_across_messages_and_fragments() {
    let mut compressor = Compress::new(Compression::default(), false);
    let text = b"repeated payload repeated payload";
    let first = deflate(&mut compressor, text);
    let second = deflate(&mut compressor, text);
    assert!(second.len() < first.len());
    let (head, tail) = second.split_at(2);
    let bytes = [
        frame(0xc1, &first, Some([1, 2, 3, 4])),
        frame(0x41, head, Some([1, 2, 3, 4])),
        frame(0x80, tail, Some([5, 6, 7, 8])),
    ]
    .concat();
    let tunnel = parsed(&mut Parser::new(true, true), &bytes);
    assert_eq!(tunnel.message_count, 2);
    for message in &tunnel.messages {
        assert_eq!(message.text.as_deref().map(str::as_bytes), Some(&text[..]));
        assert_eq!(message.bytes, text.len() as u64);
        assert!(message.note.is_none());
    }
}

#[test]
fn compressed_bomb_stops_decoding_without_stopping_frames() {
    let mut compressor = Compress::new(Compression::best(), false);
    let bomb = deflate(&mut compressor, &vec![0; 16 * 1024 * 1024]);
    let bytes = [frame(0xc2, &bomb, None), frame(0x81, b"next", None)].concat();
    let tunnel = parsed(&mut Parser::new(false, true), &bytes);
    assert_eq!(tunnel.messages.len(), 2);
    assert!(tunnel.messages[0].note.is_some());
    assert!(tunnel.messages[0].truncated);
    assert_eq!(tunnel.messages[1].text.as_deref(), Some("next"));
    assert!(!tunnel.messages_incomplete);
}

#[test]
fn long_message_is_truncated_on_character_boundary_with_full_size() {
    let text = "中".repeat(MESSAGE_LIMIT);
    let tunnel = parsed(
        &mut Parser::new(false, false),
        &frame(0x81, text.as_bytes(), None),
    );
    let message = &tunnel.messages[0];
    assert!(message.truncated);
    assert_eq!(message.bytes, text.len() as u64);
    assert_eq!(message.text.as_ref().unwrap().len(), MESSAGE_LIMIT / 3 * 3);
}

#[test]
fn retention_keeps_newest_messages_within_budget() {
    let payload = vec![b'x'; MESSAGE_LIMIT];
    let count = TUNNEL_LIMIT / MESSAGE_LIMIT + 4;
    let bytes: Vec<_> = (0..count)
        .flat_map(|_| frame(0x81, &payload, None))
        .chain(frame(0x81, b"last", None))
        .collect();
    let tunnel = parsed(&mut Parser::new(false, false), &bytes);
    assert_eq!(tunnel.message_count, count as u64 + 1);
    assert_eq!(
        tunnel.dropped_messages + tunnel.messages.len() as u64,
        tunnel.message_count
    );
    assert!(tunnel.dropped_messages > 0);
    assert_eq!(
        tunnel.messages.back().unwrap().text.as_deref(),
        Some("last")
    );
}

#[test]
fn invalid_frames_stop_parsing_and_keep_earlier_messages() {
    for invalid in [
        frame(0x83, b"", None),       // Reserved opcode
        frame(0x80, b"orphan", None), // Continuation frame without initial frame
        frame(0xc1, b"x", None),      // Unnegotiated compression
        frame(0x09, b"", None),       // Fragmented control frame
    ] {
        let bytes = [frame(0x81, b"ok", None), invalid, frame(0x81, b"no", None)].concat();
        let tunnel = parsed(&mut Parser::new(false, false), &bytes);
        assert_eq!(tunnel.messages.len(), 1);
        assert!(tunnel.messages_incomplete);
    }
}
