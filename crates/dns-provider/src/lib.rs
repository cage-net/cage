//! DNS record management through provider APIs.
mod providers;

pub use providers::{Cloudflare, DigitalOcean};

use reqwest::{Client, StatusCode};
use std::fmt;
use std::future::Future;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::time::Duration;

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecordData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Txt(String),
    Https {
        priority: u16,
        target: String,
        /// SvcParams in DNS presentation format.
        parameters: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub name: String,
    pub ttl: u32,
    pub data: RecordData,
}

#[derive(Debug)]
pub enum Error {
    InvalidName,
    InvalidId,
    UnsupportedType,
    Request(reqwest::Error),
    Api(StatusCode, Option<u64>),
    InvalidResponse,
}

impl From<reqwest::Error> for Error {
    fn from(error: reqwest::Error) -> Self {
        Self::Request(error.without_url())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidName => f.write_str("invalid DNS zone or record name"),
            Self::InvalidId => f.write_str("invalid DNS record ID"),
            Self::UnsupportedType => f.write_str("unsupported DNS record type"),
            Self::Request(error) => write!(f, "DNS provider request failed: {error}"),
            Self::Api(status, Some(code)) => {
                write!(f, "DNS provider returned {status} (code {code})")
            }
            Self::Api(status, None) => write!(f, "DNS provider returned {status}"),
            Self::InvalidResponse => f.write_str("invalid DNS provider response"),
        }
    }
}

impl std::error::Error for Error {}

pub type ProviderFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, Error>> + Send + 'a>>;

pub trait DnsProvider: Send + Sync {
    /// Create a record without removing other records under the same owner.
    fn create<'a>(&'a self, zone: &'a str, record: &'a Record) -> ProviderFuture<'a, String>;
    fn update<'a>(
        &'a self,
        zone: &'a str,
        id: &'a str,
        record: &'a Record,
    ) -> ProviderFuture<'a, ()>;
    /// Delete only the record identified by the provider's ID.
    fn delete<'a>(&'a self, zone: &'a str, id: &'a str) -> ProviderFuture<'a, ()>;
}

fn http_client() -> Result<Client, Error> {
    tls::install_default_crypto_provider();
    Ok(Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()?)
}

fn dns_name(name: &str) -> Result<String, Error> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.len() > 253
        || name.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'*'))
        })
    {
        return Err(Error::InvalidName);
    }
    Ok(name.to_ascii_lowercase())
}

fn relative_name<'a>(name: &'a str, zone: &str) -> Result<&'a str, Error> {
    if name == zone {
        return Ok("@");
    }
    name.strip_suffix(zone)
        .and_then(|left| left.strip_suffix('.'))
        .ok_or(Error::InvalidName)
}
