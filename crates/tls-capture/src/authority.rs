use ::time::{Duration, OffsetDateTime};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SanType,
};
use rustls::pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    fs,
    io::{self, Write},
    path::Path,
    sync::Arc,
};
use x509_parser::prelude::*;

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificateStatus {
    pub fingerprint: String,
    pub not_before: i64,
    pub not_after: i64,
    pub algorithm: String,
}
#[derive(Serialize, Deserialize)]
struct Material {
    certificate: String,
    private_key: String,
}
pub struct Authority {
    pub pem: String,
    pub der: Vec<u8>,
    pub status: CertificateStatus,
    issuer: Issuer<'static, KeyPair>,
    cache: VecDeque<(String, i64, Arc<rustls::ServerConfig>)>,
}
impl Authority {
    pub fn load(directory: &Path) -> Result<Option<Self>, String> {
        let path = directory.join("authority.json");
        match fs::symlink_metadata(&path) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() {
                    return Err("certificate file must not be a symlink".into());
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if metadata.permissions().mode() & 0o077 != 0 {
                        return Err("certificate private key file permissions are too permissive".into());
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.to_string()),
        }
        let material: Material =
            serde_json::from_slice(&fs::read(&path).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
        Self::from_material(material).map(Some)
    }
    fn from_material(material: Material) -> Result<Self, String> {
        use rustls::pki_types::pem::PemObject;
        let der = CertificateDer::from_pem_slice(material.certificate.as_bytes())
            .map_err(|e| e.to_string())?;
        let (_, certificate) = parse_x509_certificate(&der).map_err(|e| e.to_string())?;
        let status = CertificateStatus {
            fingerprint: format!("{:x}", Sha256::digest(&der)),
            not_before: certificate.validity().not_before.timestamp() * 1000,
            not_after: certificate.validity().not_after.timestamp() * 1000,
            algorithm: "ECDSA P-256".into(),
        };
        let key = KeyPair::from_pem(&material.private_key).map_err(|e| e.to_string())?;
        // Verify certificate and private key on load to avoid silently issuing unverifiable certificates.
        tls::server_config(
            material.certificate.as_bytes(),
            material.private_key.as_bytes(),
            &[],
            false,
            false,
        )?;
        let issuer =
            Issuer::from_ca_cert_pem(&material.certificate, key).map_err(|e| e.to_string())?;
        Ok(Self {
            pem: material.certificate,
            der: der.to_vec(),
            status,
            issuer,
            cache: VecDeque::new(),
        })
    }
    pub fn generate(directory: &Path) -> Result<Self, String> {
        let key = KeyPair::generate().map_err(|e| e.to_string())?;
        let mut params = CertificateParams::new(Vec::<String>::new()).map_err(|e| e.to_string())?;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, "Cage Local CA");
        params.not_before = OffsetDateTime::now_utc() - Duration::minutes(5);
        params.not_after = OffsetDateTime::now_utc() + Duration::days(3650);
        let certificate = params.self_signed(&key).map_err(|e| e.to_string())?;
        let material = Material {
            certificate: certificate.pem(),
            private_key: key.serialize_pem(),
        };
        let bytes = serde_json::to_vec(&material).map_err(|e| e.to_string())?;
        let authority = Self::from_material(material)?;
        write_private(&directory.join("authority.json"), &bytes).map_err(|e| e.to_string())?;
        Ok(authority)
    }
    pub fn leaf(
        &mut self,
        host: &str,
        upstream: &[u8],
        alpn: Vec<u8>,
    ) -> Result<Arc<rustls::ServerConfig>, String> {
        let now = OffsetDateTime::now_utc();
        let cache_key = format!(
            "{host}:{:x}:{}",
            Sha256::digest(upstream),
            String::from_utf8_lossy(&alpn)
        );
        self.cache
            .retain(|(_, until, _)| *until > now.unix_timestamp() + 60);
        if let Some(index) = self.cache.iter().position(|(key, _, _)| key == &cache_key) {
            let item = self.cache.remove(index).unwrap();
            let config = item.2.clone();
            self.cache.push_back(item);
            return Ok(config);
        }
        let (_, certificate) = parse_x509_certificate(upstream).map_err(|e| e.to_string())?;
        let mut params = CertificateParams::new(vec![host.into()]).map_err(|e| e.to_string())?;
        if let Some(sans) = certificate
            .subject_alternative_name()
            .map_err(|e| e.to_string())?
        {
            params.subject_alt_names = sans
                .value
                .general_names
                .iter()
                .filter_map(|san| match san {
                    GeneralName::DNSName(name) => {
                        name.to_string().try_into().ok().map(SanType::DnsName)
                    }
                    GeneralName::IPAddress(bytes) => match bytes.len() {
                        4 => Some(SanType::IpAddress(std::net::IpAddr::from(
                            <[u8; 4]>::try_from(*bytes).ok()?,
                        ))),
                        16 => Some(SanType::IpAddress(std::net::IpAddr::from(
                            <[u8; 16]>::try_from(*bytes).ok()?,
                        ))),
                        _ => None,
                    },
                    _ => None,
                })
                .collect();
        }
        params.not_before = (now - Duration::minutes(5))
            .max(
                OffsetDateTime::from_unix_timestamp(certificate.validity().not_before.timestamp())
                    .map_err(|e| e.to_string())?,
            )
            .max(OffsetDateTime::from_unix_timestamp(self.status.not_before / 1000).unwrap());
        params.not_after = (now + Duration::days(7))
            .min(
                OffsetDateTime::from_unix_timestamp(certificate.validity().not_after.timestamp())
                    .map_err(|e| e.to_string())?,
            )
            .min(OffsetDateTime::from_unix_timestamp(self.status.not_after / 1000).unwrap());
        if params.not_after <= now || params.not_before > now {
            return Err("certificate has expired or is not yet valid".into());
        }
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, host);
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        let until = params.not_after.unix_timestamp();
        let key = KeyPair::generate().map_err(|e| e.to_string())?;
        let certificate = params
            .signed_by(&key, &self.issuer)
            .map_err(|e| e.to_string())?;
        let config = Arc::new(tls::server_config(
            certificate.pem().as_bytes(),
            key.serialize_pem().as_bytes(),
            &[alpn],
            false,
            false,
        )?);
        if self.cache.len() >= 128 {
            self.cache.pop_front();
        }
        self.cache.push_back((cache_key, until, config.clone()));
        Ok(config)
    }
}
pub fn private_directory(path: &Path) -> io::Result<()> {
    if let Ok(metadata) = fs::symlink_metadata(path)
        && (metadata.file_type().is_symlink() || !metadata.is_dir())
    {
        return Err(io::Error::other("invalid certificate directory"));
    }
    fs::create_dir_all(path)?;
    #[cfg(windows)]
    crate::windows::protect_directory(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}
pub fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    // Directory is owner-accessible only; temporary files are never reused and have restricted permissions at creation.
    let temporary = path.with_extension(format!(
        "{}-{}.tmp",
        std::process::id(),
        OffsetDateTime::now_utc().unix_timestamp_nanos()
    ));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| {
        let mut file = options.open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}
