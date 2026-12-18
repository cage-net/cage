//! Optional, per-flow feedback in an authorized server FIN.
use crate::wire::invalid;
use cage_proto::tlv::{
    TLV_TCP_DELIVERY_RATE, TLV_TCP_RETRANS_DELTA, TLV_TCP_SAMPLE_FLAGS, TLV_TCP_SENT_DELTA,
    TLV_TCP_SRTT_US, TlvScanner, is_critical_tlv, put_tlv,
};
use outbound::TcpTransportInfo;
use std::io;

pub(crate) const MAX_LEN: usize = 64;
pub const CAP_SERVER_TELEMETRY: u16 = 0x0004;
pub const CAP_FLOW_TRAILER: u16 = CAP_SERVER_TELEMETRY;
pub use cage_proto::flow::{
    OPEN_FLOW_TRAILER, OPEN_FLOW_TRAILER as OPEN_TRAILER, RESP_FLOW_TRAILER_ACK,
    RESP_FLOW_TRAILER_ACK as TRAILER_ACK,
};

pub(crate) fn encode(start: TcpTransportInfo, end: TcpTransportInfo, reused: bool) -> Vec<u8> {
    let mut body = Vec::with_capacity(31);
    for (kind, start, end) in [
        (TLV_TCP_SENT_DELTA, start.sent_packets, end.sent_packets),
        (
            TLV_TCP_RETRANS_DELTA,
            start.retransmitted_packets,
            end.retransmitted_packets,
        ),
    ] {
        if let Some(delta) = end
            .checked_sub(start)
            .map(|value| u32::try_from(value).unwrap_or(u32::MAX))
        {
            put_tlv(&mut body, kind, &delta.to_be_bytes()).expect("4-byte TLV");
        }
    }
    if let Some(rtt) = end.rtt.and_then(|rtt| u32::try_from(rtt.as_micros()).ok()) {
        put_tlv(&mut body, TLV_TCP_SRTT_US, &rtt.to_be_bytes()).expect("4-byte TLV");
    }
    let mut flags = 5 | if reused { 8 } else { 0 };
    if let (Some(rate), Some(app_limited)) = (
        end.delivery_rate_bytes_per_sec,
        end.delivery_rate_app_limited,
    ) {
        put_tlv(&mut body, TLV_TCP_DELIVERY_RATE, &rate.to_be_bytes()).expect("8-byte TLV");
        if app_limited {
            flags |= 2;
        }
    }
    // Conservative flags: samples may include control segments, tail ACK
    // is not awaited, and recycled connections may have prior-flow events.
    if !body.is_empty() {
        put_tlv(&mut body, TLV_TCP_SAMPLE_FLAGS, &[flags]).expect("1-byte TLV");
    }
    body
}

pub fn validate_trailer(bytes: &[u8], allowed: bool) -> io::Result<()> {
    if bytes.is_empty() {
        return Ok(());
    }
    if !allowed || bytes.len() > MAX_LEN {
        return Err(invalid("Cage Wire FIN trailer"));
    }
    let mut seen_known = 0u32;
    let mut scan = TlvScanner::new(bytes);
    while let Some((kind, value)) = scan.next_tlv()? {
        if is_critical_tlv(kind) {
            return Err(invalid("Cage Wire unknown critical trailer TLV"));
        }
        if (TLV_TCP_SENT_DELTA..=TLV_TCP_SAMPLE_FLAGS).contains(&kind) {
            if value.len() != [0, 4, 4, 8, 4, 1][kind as usize] {
                return Err(invalid("Cage Wire trailer fields"));
            }
            seen_known |= 1 << kind;
        }
    }
    if seen_known & 0x1e != 0 && seen_known & 0x20 == 0 {
        return Err(invalid("Cage Wire trailer sample flags"));
    }
    Ok(())
}

pub(crate) fn report_trailer(
    remote_record: Option<&outbound::timing::RemoteRecord>,
    reporter: Option<&outbound::quality::PathReporter>,
    bytes: &[u8],
) {
    let mut attributes = std::collections::BTreeMap::new();
    let mut scan = TlvScanner::new(bytes);
    while let Ok(Some((kind, value))) = scan.next_tlv() {
        // Values have already passed the wire decoder's exact-length check.
        match kind {
            TLV_TCP_SENT_DELTA | TLV_TCP_RETRANS_DELTA | TLV_TCP_SRTT_US if value.len() == 4 => {
                let name = match kind {
                    TLV_TCP_SENT_DELTA => "s2cSentSegmentsDelta",
                    TLV_TCP_RETRANS_DELTA => "s2cRetransSegmentsDelta",
                    _ => "s2cSrttUs",
                };
                attributes.insert(
                    name.into(),
                    u32::from_be_bytes(value.try_into().unwrap()) as f64,
                );
            }
            TLV_TCP_DELIVERY_RATE if value.len() == 8 => {
                attributes.insert(
                    "s2cDeliveryRateBytesPerSec".into(),
                    u64::from_be_bytes(value.try_into().unwrap()) as f64,
                );
            }
            TLV_TCP_SAMPLE_FLAGS if value.len() == 1 => {
                attributes.insert("sampleFlags".into(), (value[0] & 0x0f) as f64);
            }
            _ => {}
        }
    }
    if let Some(reporter) = reporter
        && let (Some(sent), Some(retrans), Some(flags)) = (
            attributes.get("s2cSentSegmentsDelta"),
            attributes.get("s2cRetransSegmentsDelta"),
            attributes.get("sampleFlags"),
        )
    {
        reporter.record_remote_tcp(*sent as u64, *retrans as u64, *flags as u8);
    }
    if let Some(remote_record) = remote_record {
        remote_record.extend_attributes(attributes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grant_depends_on_this_flow_and_carrier_support() {
        use crate::wire::{CarrierSettings, FlowMode, OpenRequest, OpenResponse};
        let settings = CarrierSettings {
            flags: 0,
            capabilities: CAP_FLOW_TRAILER,
            ttl: 0,
            max_flows: 1,
            max_age: 10,
            pad_len: 0,
        };
        let mut open = OpenRequest {
            seq: 1,
            mode: FlowMode::TcpChunked,
            pad_len: 0,
            flags: OPEN_FLOW_TRAILER,
            target: Some(outbound::Target {
                host: "localhost".into(),
                port: 443,
            }),
        };
        let ok = OpenResponse {
            seq: 1,
            status: 0,
            flags: RESP_FLOW_TRAILER_ACK,
            dns_us: u32::MAX,
            connect_us: 0,
            load: 0,
            pad_len: 0,
        };
        ok.validate(&open, settings).unwrap();
        OpenResponse { flags: 0, ..ok }
            .validate(&open, settings)
            .unwrap();
        assert!(
            ok.validate(
                &open,
                CarrierSettings {
                    capabilities: 0,
                    ..settings
                }
            )
            .is_err()
        );
        assert!(
            OpenResponse { status: 3, ..ok }
                .validate(&open, settings)
                .is_err()
        );
        open.mode = FlowMode::Tcp;
        assert!(ok.validate(&open, settings).is_err());
        open.mode = FlowMode::TcpChunked;
        open.flags = 0;
        open.seq = 2;
        assert!(
            OpenResponse { seq: 2, ..ok }
                .validate(&open, settings)
                .is_err()
        );
    }

    #[test]
    fn counts_saturate_but_counter_reset_omits_the_sample() {
        let start = TcpTransportInfo {
            sent_packets: 1,
            retransmitted_packets: 2,
            ..Default::default()
        };
        let end = TcpTransportInfo {
            sent_packets: u64::from(u32::MAX) + 2,
            retransmitted_packets: 1,
            ..Default::default()
        };
        let body = encode(start, end, true);
        assert_eq!(body, [1, 4, 255, 255, 255, 255, 5, 1, 13]);
        validate_trailer(&body, true).unwrap();
    }

    #[test]
    fn extension_requires_grant_and_a_complete_bounded_tlv() {
        validate_trailer(&[], false).unwrap();
        validate_trailer(&[], true).unwrap();
        validate_trailer(&[0x7f, 1, 0], true).unwrap();
        // FT-07 applies to unknown types too, even with a valid trailer grant.
        for invalid in [
            &[0x00, 0x00][..],
            &[0x80, 0x00],
            &[0x7f, 0, 0x7f, 0],
            &[0x7f, 0x40, 1, 0],
        ] {
            assert!(validate_trailer(invalid, true).is_err());
        }
        assert!(validate_trailer(&[0x7f, 1, 0], false).is_err());
        assert!(validate_trailer(&[0x7f, 2, 0], true).is_err());
        let mut max = [0; 64];
        max[..2].copy_from_slice(&[0x7f, 62]);
        validate_trailer(&max, true).unwrap();
        assert!(validate_trailer(&[0; 66], true).is_err());
    }
}
