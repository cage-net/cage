//! X.509 certificate verification, renewal window calculation (supporting both 90-day and ~6-day short-lived IP certificates), and retry backoff policy.
use crate::HostId;
use rustls::pki_types::{CertificateDer, pem::PemObject};
use sha2::{Digest, Sha256};
use std::{collections::HashSet, net::IpAddr, time::Duration};
use ::time::OffsetDateTime;
use x509_parser::prelude::*;

#[derive(Debug, Clone)]
pub struct CertificateInfo {
    pub fingerprint: String,
    /// Unix timestamp in seconds.
    pub not_before: i64,
    pub not_after: i64,
    pub dns_names: Vec<String>,
    pub ip_addresses: Vec<IpAddr>,
}

/// Parses the leaf certificate and verifies: 1) certificate matches private key; 2) all target hosts are covered; 3) not expired.
pub fn inspect_and_verify(
    certificate_pem: &[u8],
    private_key_pem: &[u8],
    expected_hosts: &[HostId],
) -> Result<CertificateInfo, String> {
    tls::parse_certified_key(certificate_pem, private_key_pem)?;
    let der = CertificateDer::from_pem_slice(certificate_pem)
        .map_err(|error| format!("failed to parse leaf certificate PEM: {error}"))?;
    let (_, cert) =
        parse_x509_certificate(&der).map_err(|error| format!("failed to parse X.509 certificate: {error}"))?;

    let mut dns_names = Vec::new();
    let mut ip_addresses = Vec::new();
    if let Some(sans) = cert
        .subject_alternative_name()
        .map_err(|error| format!("failed to read SAN extension: {error}"))?
    {
        for name in &sans.value.general_names {
            match name {
                GeneralName::DNSName(dns) => dns_names.push(dns.to_ascii_lowercase()),
                GeneralName::IPAddress(bytes) => {
                    if let Ok(octets) = <[u8; 4]>::try_from(*bytes) {
                        ip_addresses.push(IpAddr::from(octets));
                    } else if let Ok(octets) = <[u8; 16]>::try_from(*bytes) {
                        ip_addresses.push(IpAddr::from(octets));
                    }
                }
                _ => {}
            }
        }
    }

    let dns_set: HashSet<&str> = dns_names.iter().map(String::as_str).collect();
    let ip_set: HashSet<IpAddr> = ip_addresses.iter().copied().collect();
    for host in expected_hosts {
        let covered = match host {
            HostId::Dns(domain) => dns_set.contains(domain.as_str()),
            HostId::Ip(ip) => ip_set.contains(ip),
        };
        if !covered {
            return Err(format!("certificate SAN does not cover host '{host}'"));
        }
    }

    let not_before = cert.validity().not_before.timestamp();
    let not_after = cert.validity().not_after.timestamp();
    let now = OffsetDateTime::now_utc().unix_timestamp();
    if not_after <= now {
        return Err("certificate has expired".into());
    }

    Ok(CertificateInfo {
        fingerprint: format!("{:x}", Sha256::digest(&der)),
        not_before,
        not_after,
        dns_names,
        ip_addresses,
    })
}

/// Returns whether the certificate should be renewed now; defaults to triggering when remaining lifetime <= 1/3 of total lifetime.
/// If `renew_before_days` exceeds 2/3 of total lifetime, it is clamped to prevent short-lived certificates from entering a renewal loop.
pub fn should_renew(
    not_before: i64,
    not_after: i64,
    now_unix: i64,
    renew_before_days: Option<u32>,
) -> bool {
    now_unix >= renew_at_unix(not_before, not_after, renew_before_days)
}

pub fn renew_at_unix(not_before: i64, not_after: i64, renew_before_days: Option<u32>) -> i64 {
    let lifetime = (not_after - not_before).max(60);
    let default_lead = (lifetime / 3).max(60);
    let lead = match renew_before_days {
        Some(days) => {
            let requested = i64::from(days).saturating_mul(86_400);
            let max_lead = (lifetime * 2 / 3).max(60);
            requested.clamp(60, max_lead)
        }
        None => default_lead,
    };
    not_after - lead
}

/// Computes retry backoff duration (capped at 1 hour so it does not miss the ~53-hour renewal window of 6-day IP certificates).
pub fn failure_backoff(consecutive_failures: u32) -> Duration {
    match consecutive_failures {
        0 => Duration::from_secs(0),
        1 => Duration::from_secs(60),
        2 => Duration::from_secs(300),
        3 => Duration::from_secs(900),
        _ => Duration::from_secs(3600),
    }
}
