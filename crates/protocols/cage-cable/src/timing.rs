//! Cage Cable server-side stage timings: 1-byte bitmap header + canonical minimal QUIC varint sequence.
//! Uncollected stages (bitmap bit 0) are strictly distinguished from measured-zero stages (bitmap bit 1, encoded as `0x00`).

use cage_proto::flow::ResolvedFamily;
use cage_proto::tlv::{put_canonical_qvarint, take_canonical_qvarint};
use std::{io, time::Instant};

const QUIC_VARINT_MAX: u64 = (1 << 62) - 1;
const FLAG_FINAL: u8 = 1 << 6;
const RESERVED_HEADER_BIT: u8 = 1 << 7;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TimingSummary {
    pub open_us: Option<u64>,
    pub dns_us: Option<u64>,
    pub connect_us: Option<u64>,
    pub first_upload_us: Option<u64>,
    pub first_download_us: Option<u64>,
    pub total_us: Option<u64>,
    pub is_final: bool,
}

impl TimingSummary {
    pub fn encode(&self) -> Vec<u8> {
        let fields = [
            self.open_us,
            self.dns_us,
            self.connect_us,
            self.first_upload_us,
            self.first_download_us,
            self.total_us,
        ];
        let mut header = if self.is_final { FLAG_FINAL } else { 0 };
        for (idx, field) in fields.iter().enumerate() {
            if field.is_some() {
                header |= 1 << idx;
            }
        }
        let mut out = Vec::with_capacity(20);
        out.push(header);
        for value in fields.into_iter().flatten() {
            put_canonical_qvarint(&mut out, value.min(QUIC_VARINT_MAX))
                .expect("clamped to 62-bit QUIC varint");
        }
        out
    }

    pub fn decode(input: &[u8]) -> io::Result<Self> {
        let Some((&header, mut rest)) = input.split_first() else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        if header & RESERVED_HEADER_BIT != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut values = [None; 6];
        for (idx, slot) in values.iter_mut().enumerate() {
            if header & (1 << idx) != 0 {
                let (v, next) = take_canonical_qvarint(rest)?;
                *slot = Some(v);
                rest = next;
            }
        }
        if !rest.is_empty() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(Self {
            open_us: values[0],
            dns_us: values[1],
            connect_us: values[2],
            first_upload_us: values[3],
            first_download_us: values[4],
            total_us: values[5],
            is_final: header & FLAG_FINAL != 0,
        })
    }

    pub fn to_remote_snapshot(&self) -> outbound::timing::Snapshot {
        let mut stages = Vec::with_capacity(3);
        let mut stage = |name: &str, start_ms: f64, duration_ms: f64| {
            stages.push(outbound::timing::Stage {
                id: stages.len() + 1,
                parent_id: None,
                name: name.into(),
                start_ms,
                duration_ms,
                status: "completed".into(),
            });
        };
        if let Some(us) = self.open_us {
            stage("connect", 0.0, us as f64 / 1000.0);
        }
        if let Some(us) = self.first_upload_us {
            stage("first-upload", us as f64 / 1000.0, 0.0);
        }
        if let Some(us) = self.first_download_us {
            stage("first-download", us as f64 / 1000.0, 0.0);
        }
        let mut attributes = std::collections::BTreeMap::new();
        for (name, value) in [
            ("cable.dns_us", self.dns_us),
            ("cable.connect_us", self.connect_us),
        ] {
            if let Some(value) = value {
                attributes.insert(name.into(), value as f64);
            }
        }
        outbound::timing::Snapshot {
            attributes,
            duration_ms: self.total_us.or(self.open_us).unwrap_or_default() as f64 / 1000.0,
            stages,
            ..Default::default()
        }
    }
}

pub struct StreamTimer {
    started: Instant,
    summary: TimingSummary,
    resolved_family: ResolvedFamily,
}

fn micros(duration: std::time::Duration) -> u64 {
    duration.as_micros().min(QUIC_VARINT_MAX as u128) as u64
}

impl StreamTimer {
    pub fn start() -> Self {
        Self {
            started: Instant::now(),
            summary: TimingSummary::default(),
            resolved_family: ResolvedFamily::Unknown,
        }
    }

    pub fn set_dial(&mut self, report: inbound::TcpDialReport) {
        self.summary.dns_us = report.dns.map(micros);
        self.summary.connect_us = report.connect.map(micros);
        self.resolved_family = report.peer.map_or(ResolvedFamily::Unknown, |peer| {
            if peer.is_ipv4() {
                ResolvedFamily::Ipv4
            } else {
                ResolvedFamily::Ipv6
            }
        });
    }

    pub(crate) fn resolved_family(&self) -> ResolvedFamily {
        self.resolved_family
    }

    pub fn mark_connected(&mut self) {
        self.summary
            .open_us
            .get_or_insert_with(|| micros(self.started.elapsed()));
    }

    pub fn mark_upload(&mut self) {
        self.summary
            .first_upload_us
            .get_or_insert_with(|| micros(self.started.elapsed()));
    }

    pub fn mark_download(&mut self) {
        self.summary
            .first_download_us
            .get_or_insert_with(|| micros(self.started.elapsed()));
    }

    pub fn snapshot(&self, is_final: bool) -> TimingSummary {
        let mut summary = self.summary;
        summary.is_final = is_final;
        summary.total_us = Some(micros(self.started.elapsed()));
        if is_final && summary.open_us.is_none() {
            summary.open_us = summary.total_us;
        }
        summary
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timing_keeps_measured_zero_and_rejects_noncanonical_inputs() {
        let timing = TimingSummary {
            dns_us: Some(0),
            first_upload_us: Some(0),
            is_final: true,
            ..Default::default()
        };
        let wire = timing.encode();
        assert_eq!(wire, [0x4a, 0x00, 0x00]);
        assert_eq!(TimingSummary::decode(&wire).unwrap(), timing);
        assert_eq!(
            TimingSummary::decode(&[0x00]).unwrap(),
            TimingSummary::default()
        );
        for bad in [
            &[][..],
            // Reserved header bit set
            &[0x80],
            // Missing declared timestamp
            &[0x01],
            // Non-minimal 2-byte QUIC varint for 0
            &[0x01, 0x40, 0x00],
            // Trailing extra byte
            &[0x00, 0x00],
        ] {
            assert!(TimingSummary::decode(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn remote_timing_places_first_packets_at_their_elapsed_offsets() {
        let summary = TimingSummary {
            open_us: Some(12_000),
            first_upload_us: Some(18_250),
            first_download_us: Some(80_500),
            total_us: Some(100_000),
            ..Default::default()
        };
        let snapshot = summary.to_remote_snapshot();
        let stages = snapshot.stages.as_slice();
        let [connect, upload, download] = stages else {
            panic!("expected a connection interval and two first-packet milestones");
        };
        assert_eq!(
            (connect.name.as_str(), connect.start_ms, connect.duration_ms),
            ("connect", 0.0, 12.0),
        );
        assert_eq!(
            (upload.name.as_str(), upload.start_ms, upload.duration_ms),
            ("first-upload", 18.25, 0.0),
        );
        assert_eq!(
            (
                download.name.as_str(),
                download.start_ms,
                download.duration_ms
            ),
            ("first-download", 80.5, 0.0),
        );
        assert!(snapshot.valid_remote(0));
        assert!(
            TimingSummary::default()
                .to_remote_snapshot()
                .stages
                .is_empty()
        );
    }
}
