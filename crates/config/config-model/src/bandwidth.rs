//! Nominal node bandwidth. Preserves original representation when saved.
use crate::NumericUnit;
use serde::{Deserialize, Serialize};

/// Same upper bound as rate limits so values remain exact in JavaScript.
const MAX_BYTES: u64 = 9_007_199_254_740_991;

/// Transfer rate: numeric values are bytes per second; strings are bitrates with units such as `"10mbps"` or `"1.5 Gbps"`.
pub type Rate = NumericUnit<u64>;

impl Rate {
    /// Bytes per second, or an error description if the format is invalid.
    pub fn bytes(&self) -> Result<u64, String> {
        match self {
            Self::Number(bytes) if *bytes <= MAX_BYTES => Ok(*bytes),
            Self::Number(_) => Err("value is too large".into()),
            Self::Text(text) => parse(text),
        }
    }
}

fn parse(text: &str) -> Result<u64, String> {
    let compact: String = text
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_lowercase();
    let split = compact
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(compact.len());
    let (number, unit) = compact.split_at(split);
    let bits_per_unit = match unit {
        "bps" => 1e0,
        "kbps" => 1e3,
        "mbps" => 1e6,
        "gbps" => 1e9,
        "tbps" => 1e12,
        _ => return Err("unit must be bps, kbps, mbps, gbps, or tbps".into()),
    };
    let value: f64 = number.parse().map_err(|_| "invalid number".to_owned())?;
    let bytes = (value * bits_per_unit / 8.0).round();
    if !bytes.is_finite() || bytes > MAX_BYTES as f64 {
        return Err("value is too large".into());
    }
    Ok(bytes as u64)
}

/// Nominal bandwidth: a single rate applies to both directions, or specify upload and download separately.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(untagged, deny_unknown_fields)]
pub enum Bandwidth {
    Both(Rate),
    Directions(crate::v1::RateLimit),
}

impl Bandwidth {
    fn rates(&self) -> [Option<&Rate>; 2] {
        match self {
            Self::Both(rate) => [Some(rate), Some(rate)],
            Self::Directions(limit) => [limit.upload.as_ref(), limit.download.as_ref()],
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        for rate in self.rates().into_iter().flatten() {
            rate.bytes().map_err(|error| match rate {
                Rate::Text(text) => format!("'{text}': {error}"),
                Rate::Number(bytes) => format!("'{bytes}': {error}"),
            })?;
        }
        Ok(())
    }

    /// Upload rate in bytes per second; 0 if omitted or invalid.
    pub fn upload(&self) -> u64 {
        self.rates()[0]
            .and_then(|rate| rate.bytes().ok())
            .unwrap_or(0)
    }

    /// Download rate in bytes per second; 0 if omitted or invalid.
    pub fn download(&self) -> u64 {
        self.rates()[1]
            .and_then(|rate| rate.bytes().ok())
            .unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rates_accept_bytes_and_bit_units_and_keep_their_form() {
        for (text, bytes) in [
            ("10mbps", 1_250_000),
            ("1.5 Gbps", 187_500_000),
            ("800KBPS", 100_000),
            ("8bps", 1),
            ("0mbps", 0),
        ] {
            assert_eq!(Rate::Text(text.into()).bytes(), Ok(bytes), "{text}");
        }
        for text in [
            "10",
            "10mb/s",
            "mbps",
            "1.2.3mbps",
            "-1mbps",
            "99999999tbps",
        ] {
            assert!(Rate::Text(text.into()).bytes().is_err(), "{text}");
        }

        let both: Bandwidth = serde_json::from_value(json!("100mbps")).unwrap();
        assert_eq!(both.download(), 12_500_000);
        assert_eq!(serde_json::to_value(&both).unwrap(), json!("100mbps"));
        let split: Bandwidth =
            serde_json::from_value(json!({"upload":"10mbps", "download":125000000})).unwrap();
        assert_eq!(split.download(), 125_000_000);
        assert_eq!(
            serde_json::to_value(&split).unwrap(),
            json!({"upload":"10mbps", "download":125000000})
        );
        let invalid: Bandwidth = serde_json::from_value(json!({"download":"fast"})).unwrap();
        assert!(invalid.validate().unwrap_err().contains("fast"));
    }
}
