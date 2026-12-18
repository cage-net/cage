//! WARP TLS: client certificates are self-signed by the registered P-256 private key; the server certificate does not match SNI and is verified via public-key pinning.
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use rustls::{
    DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{WebPkiSupportedAlgorithms, ring},
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
};
use std::sync::Arc;

/// Validated device credentials.
#[derive(Debug)]
pub struct Credentials {
    pkcs8: Vec<u8>,
    spki: Vec<u8>,
}

impl Credentials {
    /// `private_key` is Base64-encoded SEC1 DER; `peer_public_key` is PEM.
    pub fn new(private_key: &str, peer_public_key: &str) -> Result<Self, String> {
        let sec1 = B64
            .decode(private_key.trim())
            .map_err(|_| "private key is not valid Base64".to_owned())?;
        let pkcs8 = pkcs8_from_sec1(&sec1);
        rcgen::KeyPair::try_from(pkcs8.as_slice())
            .map_err(|_| "private key is not a P-256 SEC1 key with public key".to_owned())?;
        let body: String = peer_public_key
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .map(str::trim)
            .collect();
        let spki = B64
            .decode(body)
            .ok()
            .filter(|spki| element(spki).is_some_and(|(tag, _, _)| tag == 0x30))
            .ok_or_else(|| "endpoint public key is not valid PEM".to_owned())?;
        Ok(Self { pkcs8, spki })
    }

    /// Reissues a client certificate for each connection: empty subject and 24-hour validity, matching the official client.
    pub fn client_config(&self, alpn: &[u8]) -> Result<rustls::ClientConfig, String> {
        let key_pair = rcgen::KeyPair::try_from(self.pkcs8.as_slice())
            .map_err(|error| error.to_string())?;
        let mut params = rcgen::CertificateParams::default();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params.not_before = time::OffsetDateTime::now_utc();
        params.not_after = params.not_before + time::Duration::days(1);
        let cert = params
            .self_signed(&key_pair)
            .map_err(|error| error.to_string())?;

        // Server prefers P-256; offering X25519 first triggers a HelloRetryRequest and adds an extra round trip.
        let mut provider = ring::default_provider();
        provider
            .kx_groups
            .sort_by_key(|group| group.name() != rustls::NamedGroup::secp256r1);
        let verifier = Pinned {
            spki: self.spki.clone(),
            algorithms: provider.signature_verification_algorithms,
        };
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|error| error.to_string())?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_client_auth_cert(
                vec![cert.der().clone()],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.pkcs8.clone())),
            )
            .map_err(|error| error.to_string())?;
        config.alpn_protocols = vec![alpn.to_vec()];
        Ok(config)
    }
}

/// Generates a P-256 key pair, returning the SEC1 private key and SubjectPublicKeyInfo as DER.
pub fn generate_key() -> Result<(Vec<u8>, Vec<u8>), String> {
    use rcgen::PublicKeyData;
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|error| error.to_string())?;
    let sec1 = sec1_from_pkcs8(&key.serialize_der()).ok_or("failed to encode private key")?;
    Ok((sec1, key.subject_public_key_info()))
}

/// Extracts the SEC1 private key from PKCS#8 and adds the named curve OID to match Go's `x509.MarshalECPrivateKey`;
/// usque and LibreSSL cannot read keys that omit the curve OID.
fn sec1_from_pkcs8(pkcs8: &[u8]) -> Option<Vec<u8>> {
    const CURVE: &[u8] = &[0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
    let (_, info, _) = element(pkcs8)?;
    let rest = element(contents(info))?.2; // version
    let rest = element(rest)?.2; // algorithm
    let (_, octets, _) = element(rest)?;
    let (_, sec1, _) = element(contents(octets))?;
    let (_, version, rest) = element(contents(sec1))?;
    let (_, private, rest) = element(rest)?;
    let mut body = [version, private].concat();
    if rest.first() != Some(&0xa0) {
        body.extend_from_slice(CURVE);
    }
    body.extend_from_slice(rest);
    let mut der = vec![0x30];
    put_length(&mut der, body.len());
    der.extend(body);
    Some(der)
}

/// Wraps a SEC1 private key in PKCS#8 (RFC 5915 -> RFC 5208) with algorithm id-ecPublicKey and prime256v1.
fn pkcs8_from_sec1(sec1: &[u8]) -> Vec<u8> {
    const ALGORITHM: &[u8] = &[
        0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86,
        0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
    ];
    let mut body = vec![0x02, 0x01, 0x00];
    body.extend_from_slice(ALGORITHM);
    body.push(0x04);
    put_length(&mut body, sec1.len());
    body.extend_from_slice(sec1);
    let mut der = vec![0x30];
    put_length(&mut der, body.len());
    der.extend(body);
    der
}

fn put_length(buf: &mut Vec<u8>, len: usize) {
    match len {
        0..0x80 => buf.push(len as u8),
        0x80..0x100 => buf.extend_from_slice(&[0x81, len as u8]),
        _ => buf.extend_from_slice(&[0x82, (len >> 8) as u8, len as u8]),
    }
}

/// Reads one DER element, returning its tag, full encoded slice, and trailing remainder.
fn element(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *input.first()?;
    let first = *input.get(1)? as usize;
    let (header, len) = if first < 0x80 {
        (2, first)
    } else {
        let count = first & 0x7f;
        if count == 0 || count > 3 {
            return None;
        }
        let bytes = input.get(2..2 + count)?;
        (
            2 + count,
            bytes.iter().fold(0, |len, byte| len << 8 | *byte as usize),
        )
    };
    let end = header.checked_add(len)?;
    let whole = input.get(..end)?;
    Some((tag, whole, &input[end..]))
}

fn contents(element: &[u8]) -> &[u8] {
    let first = element[1] as usize;
    &element[if first < 0x80 { 2 } else { 2 + (first & 0x7f) }..]
}

/// Extracts the SubjectPublicKeyInfo element from a certificate (RFC 5280 §4.1).
fn certificate_spki(certificate: &[u8]) -> Option<&[u8]> {
    let (_, certificate, _) = element(certificate)?;
    let (_, tbs, _) = element(contents(certificate))?;
    let mut rest = contents(tbs);
    // Skip optional version, serialNumber, signature, issuer, validity, and subject.
    if rest.first() == Some(&0xa0) {
        rest = element(rest)?.2;
    }
    for _ in 0..5 {
        rest = element(rest)?.2;
    }
    Some(element(rest)?.1)
}

#[derive(Debug)]
struct Pinned {
    spki: Vec<u8>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for Pinned {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let spki = certificate_spki(end_entity).ok_or(rustls::Error::InvalidCertificate(
            rustls::CertificateError::BadEncoding,
        ))?;
        if spki != self.spki.as_slice() {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_sign_and_pin_the_matching_certificate() {
        let (sec1, spki) = generate_key().unwrap();
        // Same structure as Go x509.MarshalECPrivateKey: version, privateKey, curve OID, publicKey.
        assert_eq!(&sec1[..7], &[0x30, 0x77, 0x02, 0x01, 0x01, 0x04, 0x20]);
        assert_eq!(&sec1[39..51], &[0xa0, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]);
        let key = rcgen::KeyPair::try_from(pkcs8_from_sec1(&sec1).as_slice()).unwrap();
        let pem = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            B64.encode(&spki)
        );
        let credentials = Credentials::new(&B64.encode(&sec1), &pem).unwrap();
        credentials.client_config(b"h3").unwrap();

        let cert = rcgen::CertificateParams::new(vec!["masque.cloudflareclient.com".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        assert_eq!(certificate_spki(cert.der()), Some(spki.as_slice()));

        assert!(Credentials::new("not base64", &pem).is_err());
        assert!(Credentials::new(&B64.encode(&sec1), "-----BEGIN PUBLIC KEY-----\n-----END PUBLIC KEY-----").is_err());
    }
}
