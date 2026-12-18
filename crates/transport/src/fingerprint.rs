use super::{FingerprintProfile, Tls};
#[cfg(feature = "tls-fingerprint")]
use crate::fingerprint_profile::{ChromiumProfile, FirefoxProfile, OkHttpProfile, SafariProfile};
#[cfg(feature = "tls-fingerprint")]
use btls::ssl::{CertificateCompressionAlgorithm, CertificateCompressor, ExtensionType, KeyShare, SslOptions};
use btls::{
    ssl::{SslConnector, SslConnectorBuilder, SslMethod, SslVerifyMode, SslVersion},
    x509::{X509, store::X509StoreBuilder},
};
use outbound::BoxStream;
use std::{io, pin::Pin};
use tokio_btls::SslStream;

// When no fingerprint is specified, retain the legacy Chrome handshake parameters with Cage's default key exchange groups.
#[cfg(feature = "tls-fingerprint")]
const IMPLICIT_PROFILE: FingerprintProfile = FingerprintProfile::Chromium(ChromiumProfile::Legacy);

#[derive(Clone)]
pub(super) struct Connector {
    tls: SslConnector,
    skip_cert_verify: bool,
    profile: Option<FingerprintProfile>,
    h2: bool,
    ech_grease: bool,
}

// The selected transport controls ALPN and handles application-layer settings.
impl Connector {
    #[cfg(all(test, feature = "ech"))]
    pub(super) fn with_test_root(options: &Tls, root: &btls::x509::X509Ref) -> Self {
        #[cfg(feature = "tls-fingerprint")]
        let profile = options
            .client_fingerprint
            .as_deref()
            .map(|name| name.parse().unwrap());
        #[cfg(not(feature = "tls-fingerprint"))]
        let profile = None;
        let mut tls =
            Self::settings(profile, &options.alpn, false, SslVersion::TLS1_3, false).unwrap();
        let mut store = X509StoreBuilder::new().unwrap();
        store.add_cert(root.to_owned()).unwrap();
        tls.set_cert_store(store.build());
        Self {
            tls: tls.build(),
            skip_cert_verify: false,
            profile,
            h2: options.alpn.iter().any(|protocol| protocol == b"h2"),
            ech_grease: true,
        }
    }

    pub(super) fn new(
        options: &Tls,
        profile: Option<FingerprintProfile>,
        tls13_only: bool,
    ) -> Result<Self, String> {
        let minimum = if tls13_only {
            SslVersion::TLS1_3
        } else {
            SslVersion::TLS1_2
        };
        Self::settings(
            profile,
            &options.alpn,
            options.skip_cert_verify,
            minimum,
            false,
        )
        .map(|tls| Self {
            tls: tls.build(),
            skip_cert_verify: options.skip_cert_verify,
            profile,
            h2: options.alpn.iter().any(|protocol| protocol == b"h2"),
            ech_grease: true,
        })
        .map_err(|error| {
            #[cfg(feature = "tls-fingerprint")]
            let label = profile.map_or("BoringSSL", FingerprintProfile::name);
            #[cfg(not(feature = "tls-fingerprint"))]
            let label = "BoringSSL";
            format!("failed to configure {label} TLS: {error}")
        })
    }

    pub(super) fn settings(
        profile: Option<FingerprintProfile>,
        protocols: &[Vec<u8>],
        skip_cert_verify: bool,
        minimum: SslVersion,
        quic: bool,
    ) -> Result<SslConnectorBuilder, Box<dyn std::error::Error>> {
        let mut tls = SslConnector::bare_builder(SslMethod::tls())?;
        tls.set_min_proto_version(Some(minimum))?;
        tls.set_max_proto_version(Some(SslVersion::TLS1_3))?;
        #[cfg(feature = "tls-fingerprint")]
        profile.unwrap_or(IMPLICIT_PROFILE).apply(&mut tls, quic)?;
        #[cfg(not(feature = "tls-fingerprint"))]
        let _ = quic;
        if profile.is_none() {
            tls.set_curves_list(crate::boringssl::DEFAULT_GROUPS)?;
        }

        let mut alpn = Vec::new();
        for protocol in protocols {
            let length = u8::try_from(protocol.len())?;
            if length == 0 {
                return Err("ALPN protocol name cannot be empty".into());
            }
            alpn.push(length);
            alpn.extend_from_slice(protocol);
        }
        if !alpn.is_empty() {
            tls.set_alpn_protos(&alpn)?;
        }

        if skip_cert_verify {
            tls.set_verify(SslVerifyMode::NONE);
        } else {
            let mut store = X509StoreBuilder::new()?;
            for certificate in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
                store.add_cert(X509::from_der(certificate.as_ref())?)?;
            }
            #[cfg(feature = "internal-test-roots")]
            for certificate in crate::boringssl::test_roots() {
                store.add_cert(certificate)?;
            }
            tls.set_cert_store(store.build());
            tls.set_verify(SslVerifyMode::PEER);
        }

        Ok(tls)
    }

    #[cfg(feature = "ech")]
    pub(super) fn disable_ech_grease(&mut self) {
        self.ech_grease = false;
    }

    pub(super) async fn connect(
        &self,
        server_name: &str,
        verify_name: Option<&str>,
        stream: BoxStream,
        #[cfg(feature = "ech")] ech: Option<&crate::ech::Attempt>,
    ) -> io::Result<SslStream<BoxStream>> {
        #[cfg_attr(not(feature = "ech"), allow(unused_mut))]
        let mut ssl = prepare_ssl(
            &self.tls,
            self.profile,
            server_name,
            verify_name,
            self.skip_cert_verify,
            self.h2,
        )
        .map_err(handshake_error)?;
        if !self.ech_grease {
            ssl.set_enable_ech_grease(false);
        }
        #[cfg(feature = "ech")]
        if let Some(ech) = ech {
            if self.skip_cert_verify {
                return Err(handshake_error("TLS certificate verification is required when ECH is enabled"));
            }
            ech.apply(&mut ssl, server_name).map_err(handshake_error)?;
        }
        let mut stream = SslStream::new(ssl, stream).map_err(handshake_error)?;
        Pin::new(&mut stream).connect().await.map_err(|error| {
            #[cfg(feature = "ech")]
            if let (Some(ech), Some(stack)) = (ech, error.ssl_error()) {
                ech.rejected(stream.ssl(), stack);
            }
            match error.into_io_error() {
                Ok(error) => error,
                Err(error) => handshake_error(error),
            }
        })?;
        #[cfg(feature = "ech")]
        if ech.is_some() && !stream.ssl().ech_accepted() {
            return Err(handshake_error("server did not accept ECH"));
        }
        Ok(stream)
    }
}

#[cfg(feature = "tls-fingerprint")]
impl FingerprintProfile {
    fn apply(
        self,
        tls: &mut SslConnectorBuilder,
        quic: bool,
    ) -> Result<(), btls::error::ErrorStack> {
        tls.enable_ocsp_stapling();
        match self {
            Self::Chromium(profile) => configure_chromium(tls, profile),
            Self::Firefox(profile) => configure_firefox(tls, profile, quic),
            Self::Safari(profile) => configure_safari(tls, profile),
            Self::OkHttp(profile) => configure_okhttp(tls, profile),
        }
    }
}

#[cfg(feature = "tls-fingerprint")]
fn configure_chromium(
    tls: &mut SslConnectorBuilder,
    profile: ChromiumProfile,
) -> Result<(), btls::error::ErrorStack> {
    use ChromiumProfile::*;
    tls.set_grease_enabled(true);
    tls.set_permute_extensions(!matches!(profile, V100 | V105));
    tls.set_aes_hw_override(true);
    tls.set_curves_list(match profile {
        V124 => "X25519Kyber768Draft00:X25519:P-256:P-384",
        Legacy | V131 | V132 => "X25519MLKEM768:X25519:P-256:P-384",
        _ => "X25519:P-256:P-384",
    })?;
    tls.set_sigalgs_list(concat!(
        "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:",
        "ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:",
        "rsa_pss_rsae_sha512:rsa_pkcs1_sha512",
    ))?;
    tls.set_strict_cipher_list(concat!(
            "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:",
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:",
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:",
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:",
            "TLS_RSA_WITH_AES_128_GCM_SHA256:TLS_RSA_WITH_AES_256_GCM_SHA384:",
            "TLS_RSA_WITH_AES_128_CBC_SHA:TLS_RSA_WITH_AES_256_CBC_SHA",
        ))?;
    tls.set_preserve_tls13_cipher_list(true);
    tls.enable_signed_cert_timestamps();
    tls.add_certificate_compression_algorithm(Brotli)
}

#[cfg(feature = "tls-fingerprint")]
fn configure_firefox(
    tls: &mut SslConnectorBuilder,
    profile: FirefoxProfile,
    quic: bool,
) -> Result<(), btls::error::ErrorStack> {
    use FirefoxProfile::*;
    tls.set_curves_list(if matches!(profile, Ff109 | Ff128 | Android135) {
        "X25519:P-256:P-384:P-521:ffdhe2048:ffdhe3072"
    } else {
        "X25519MLKEM768:X25519:P-256:P-384:P-521:ffdhe2048:ffdhe3072"
    })?;
    tls.set_sigalgs_list(concat!(
        "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:",
        "rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:",
        "rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512:ecdsa_sha1:rsa_pkcs1_sha1",
    ))?;
    tls.set_aes_hw_override(true);
    tls.set_preserve_tls13_cipher_list(profile != LegacyFirefox);
    tls.set_strict_cipher_list(firefox_ciphers(profile))?;
    if profile == LegacyFirefox {
        tls.set_preserve_tls13_cipher_list(true);
    }
    if matches!(profile, Ff135 | LegacyFirefox | Private135 | Ff150) {
        tls.enable_signed_cert_timestamps();
    }
    if matches!(profile, Ff128 | Private135) {
        tls.set_options(SslOptions::NO_TICKET | SslOptions::NO_PSK_DHE_KE);
    }
    tls.set_delegated_credentials(
        "ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:ecdsa_sha1",
    )?;
    if !quic {
        tls.set_record_size_limit(0x4001);
    }
    tls.set_extension_permutation(&[
        ExtensionType::SERVER_NAME,
        ExtensionType::EXTENDED_MASTER_SECRET,
        ExtensionType::RENEGOTIATE,
        ExtensionType::SUPPORTED_GROUPS,
        ExtensionType::EC_POINT_FORMATS,
        ExtensionType::SESSION_TICKET,
        ExtensionType::APPLICATION_LAYER_PROTOCOL_NEGOTIATION,
        ExtensionType::STATUS_REQUEST,
        ExtensionType::DELEGATED_CREDENTIAL,
        ExtensionType::CERTIFICATE_TIMESTAMP,
        ExtensionType::KEY_SHARE,
        ExtensionType::SUPPORTED_VERSIONS,
        ExtensionType::SIGNATURE_ALGORITHMS,
        ExtensionType::PSK_KEY_EXCHANGE_MODES,
        ExtensionType::RECORD_SIZE_LIMIT,
        ExtensionType::CERT_COMPRESSION,
        ExtensionType::ENCRYPTED_CLIENT_HELLO,
    ])?;
    if !matches!(profile, Ff109 | Ff128) {
        tls.add_certificate_compression_algorithm(Zlib)?;
        tls.add_certificate_compression_algorithm(Brotli)?;
        tls.add_certificate_compression_algorithm(Zstd)?;
    }
    Ok(())
}

#[cfg(feature = "tls-fingerprint")]
fn configure_safari(
    tls: &mut SslConnectorBuilder,
    profile: SafariProfile,
) -> Result<(), btls::error::ErrorStack> {
    use SafariProfile::*;
    tls.set_grease_enabled(true);
    tls.set_options(SslOptions::NO_TICKET);
    tls.enable_signed_cert_timestamps();
    tls.set_preserve_tls13_cipher_list(profile == Safari26);
    tls.set_curves_list(if matches!(profile, Safari26 | LegacySafari) {
        "X25519MLKEM768:X25519:P-256:P-384:P-521"
    } else {
        "X25519:P-256:P-384:P-521"
    })?;
    tls.set_sigalgs_list(if matches!(profile, Safari15 | Safari16) {
        concat!(
            "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:",
            "ecdsa_secp384r1_sha384:ecdsa_sha1:rsa_pss_rsae_sha384:rsa_pss_rsae_sha384:",
            "rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512:rsa_pkcs1_sha1",
        )
    } else {
        concat!(
            "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:",
            "ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pss_rsae_sha384:",
            "rsa_pkcs1_sha384:rsa_pss_rsae_sha512:rsa_pkcs1_sha512:rsa_pkcs1_sha1",
        )
    })?;
    tls.set_strict_cipher_list(safari_ciphers(profile))?;
    if profile == LegacySafari {
        tls.set_preserve_tls13_cipher_list(true);
    }
    tls.add_certificate_compression_algorithm(Zlib)
}

#[cfg(feature = "tls-fingerprint")]
fn configure_okhttp(
    tls: &mut SslConnectorBuilder,
    profile: OkHttpProfile,
) -> Result<(), btls::error::ErrorStack> {
    tls.set_aes_hw_override(true);
    tls.set_curves_list("X25519:P-256:P-384")?;
    tls.set_sigalgs_list(concat!(
        "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:",
        "ecdsa_secp384r1_sha384:rsa_pss_rsae_sha384:rsa_pkcs1_sha384:",
        "rsa_pss_rsae_sha512:rsa_pkcs1_sha512:rsa_pkcs1_sha1",
    ))?;
    tls.set_strict_cipher_list(okhttp_ciphers(profile))
}

#[cfg(feature = "tls-fingerprint")]
fn firefox_ciphers(profile: FirefoxProfile) -> &'static str {
    use FirefoxProfile::*;
    match profile {
        Ff128 => concat!(
            "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:",
            "TLS_AES_256_GCM_SHA384:TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:",
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:",
            "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:TLS_RSA_WITH_AES_128_GCM_SHA256:",
            "TLS_RSA_WITH_AES_256_GCM_SHA384:TLS_RSA_WITH_AES_128_CBC_SHA:",
            "TLS_RSA_WITH_AES_256_CBC_SHA",
        ),
        Ff150 => concat!(
            "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:",
            "TLS_AES_256_GCM_SHA384:TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:",
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:",
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:",
            "TLS_RSA_WITH_AES_128_GCM_SHA256:TLS_RSA_WITH_AES_256_GCM_SHA384:",
            "TLS_RSA_WITH_AES_128_CBC_SHA:TLS_RSA_WITH_AES_256_CBC_SHA",
        ),
        _ => concat!(
            "TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256:",
            "TLS_AES_256_GCM_SHA384:TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:",
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:",
            "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:",
            "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:TLS_RSA_WITH_AES_128_GCM_SHA256:",
            "TLS_RSA_WITH_AES_256_GCM_SHA384:TLS_RSA_WITH_AES_128_CBC_SHA:",
            "TLS_RSA_WITH_AES_256_CBC_SHA",
        ),
    }
}

#[cfg(feature = "tls-fingerprint")]
fn safari_ciphers(profile: SafariProfile) -> &'static str {
    use SafariProfile::*;
    match profile {
        Safari15 => concat!(
            "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:",
            "TLS_CHACHA20_POLY1305_SHA256:TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:",
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:",
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:",
            "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256:",
            "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:",
            "TLS_RSA_WITH_AES_256_GCM_SHA384:TLS_RSA_WITH_AES_128_GCM_SHA256:",
            "TLS_RSA_WITH_AES_256_CBC_SHA:TLS_RSA_WITH_AES_128_CBC_SHA:",
            "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        ),
        Safari16 | Safari18 => concat!(
            "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:",
            "TLS_CHACHA20_POLY1305_SHA256:TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:",
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:",
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:",
            "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:",
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:TLS_RSA_WITH_AES_256_GCM_SHA384:",
            "TLS_RSA_WITH_AES_128_GCM_SHA256:TLS_RSA_WITH_AES_256_CBC_SHA:",
            "TLS_RSA_WITH_AES_128_CBC_SHA:TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        ),
        Safari26 | LegacySafari => concat!(
            "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:",
            "TLS_AES_128_GCM_SHA256:TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:",
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:",
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:",
            "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:",
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:TLS_RSA_WITH_AES_256_GCM_SHA384:",
            "TLS_RSA_WITH_AES_128_GCM_SHA256:TLS_RSA_WITH_AES_256_CBC_SHA:",
            "TLS_RSA_WITH_AES_128_CBC_SHA:TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        ),
    }
}

#[cfg(feature = "tls-fingerprint")]
fn okhttp_ciphers(profile: OkHttpProfile) -> &'static str {
    use OkHttpProfile::*;
    match profile {
        OkHttp39 => concat!(
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:",
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:",
            "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA:TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:",
            "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:",
            "TLS_RSA_WITH_AES_128_GCM_SHA256:TLS_RSA_WITH_AES_256_GCM_SHA384:",
            "TLS_RSA_WITH_AES_128_CBC_SHA:TLS_RSA_WITH_AES_256_CBC_SHA:",
            "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        ),
        OkHttp311 => concat!(
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:",
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:",
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:",
            "TLS_RSA_WITH_AES_128_GCM_SHA256:TLS_RSA_WITH_AES_256_GCM_SHA384:",
            "TLS_RSA_WITH_AES_128_CBC_SHA:TLS_RSA_WITH_AES_256_CBC_SHA:",
            "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        ),
        OkHttp314 => concat!(
            "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:",
            "TLS_CHACHA20_POLY1305_SHA256:TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:",
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:",
            "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:TLS_RSA_WITH_AES_128_GCM_SHA256:",
            "TLS_RSA_WITH_AES_256_GCM_SHA384:TLS_RSA_WITH_AES_128_CBC_SHA:",
            "TLS_RSA_WITH_AES_256_CBC_SHA:TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        ),
        OkHttp49 => concat!(
            "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:",
            "TLS_CHACHA20_POLY1305_SHA256:TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:",
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA:",
            "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:TLS_RSA_WITH_AES_128_GCM_SHA256:",
            "TLS_RSA_WITH_AES_256_GCM_SHA384:TLS_RSA_WITH_AES_128_CBC_SHA:",
            "TLS_RSA_WITH_AES_256_CBC_SHA",
        ),
    }
}

pub(super) fn prepare_ssl(
    connector: &SslConnector,
    profile: Option<FingerprintProfile>,
    server_name: &str,
    verify_name: Option<&str>,
    skip_cert_verify: bool,
    h2: bool,
) -> Result<btls::ssl::Ssl, Box<dyn std::error::Error>> {
    let mut configuration = connector.configure()?;
    let sni = tls::normalize_server_name(server_name);
    tls::server_name(sni)?;
    let verify = verify_name.map(tls::normalize_server_name).unwrap_or(sni);
    tls::server_name(verify)?;
    configuration.set_verify_hostname(false);
    let mut ssl = configuration.into_ssl(sni)?;
    if !skip_cert_verify {
        let param = ssl.param_mut();
        param.set_hostflags(btls::x509::verify::X509CheckFlags::NO_PARTIAL_WILDCARDS);
        match verify.parse::<std::net::IpAddr>() {
            Ok(ip) => param.set_ip(ip)?,
            Err(_) => param.set_host(verify)?,
        }
    }
    #[cfg(feature = "tls-fingerprint")]
    {
        match profile.unwrap_or(IMPLICIT_PROFILE) {
            FingerprintProfile::Chromium(profile) => {
                use ChromiumProfile::*;
                let shares: &[_] = match profile {
                    V124 => &[KeyShare::X25519_KYBER768_DRAFT00, KeyShare::X25519],
                    Legacy | V131 | V132 => &[KeyShare::X25519_MLKEM768, KeyShare::X25519],
                    _ => &[KeyShare::X25519],
                };
                ssl.set_client_key_shares(shares)?;
                ssl.set_enable_ech_grease(!matches!(profile, V100 | V106));
                if h2 && profile != Legacy {
                    ssl.set_alps_use_new_codepoint(profile == V132);
                    ssl.add_application_settings(b"h2")?;
                }
            }
            FingerprintProfile::Firefox(profile) => {
                use FirefoxProfile::*;
                match profile {
                    Ff109 => {}
                    Ff128 | Android135 => {
                        ssl.set_client_key_shares(&[KeyShare::X25519, KeyShare::P256])?;
                    }
                    _ => ssl.set_client_key_shares(&[
                        KeyShare::X25519_MLKEM768,
                        KeyShare::X25519,
                        KeyShare::P256,
                    ])?,
                }
                ssl.set_enable_ech_grease(profile != Ff109);
            }
            FingerprintProfile::Safari(_) | FingerprintProfile::OkHttp(_) => {}
        }
    }
    #[cfg(not(feature = "tls-fingerprint"))]
    let _ = (profile, h2);
    Ok(ssl)
}

fn handshake_error(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}

#[cfg(feature = "tls-fingerprint")]
struct Brotli;

#[cfg(feature = "tls-fingerprint")]
impl CertificateCompressor for Brotli {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::BROTLI;
    const CAN_COMPRESS: bool = false;
    const CAN_DECOMPRESS: bool = true;

    fn decompress<W: io::Write>(&self, mut input: &[u8], output: &mut W) -> io::Result<()> {
        brotli_decompressor::BrotliDecompress(&mut input, output)
    }
}

#[cfg(feature = "tls-fingerprint")]
struct Zlib;

#[cfg(feature = "tls-fingerprint")]
impl CertificateCompressor for Zlib {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::ZLIB;
    const CAN_COMPRESS: bool = false;
    const CAN_DECOMPRESS: bool = true;

    fn decompress<W: io::Write>(&self, input: &[u8], output: &mut W) -> io::Result<()> {
        io::copy(&mut flate2::read::ZlibDecoder::new(input), output).map(|_| ())
    }
}

#[cfg(feature = "tls-fingerprint")]
struct Zstd;

#[cfg(feature = "tls-fingerprint")]
impl CertificateCompressor for Zstd {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::ZSTD;
    const CAN_COMPRESS: bool = false;
    const CAN_DECOMPRESS: bool = true;

    fn decompress<W: io::Write>(&self, input: &[u8], output: &mut W) -> io::Result<()> {
        let mut reader = zstd::stream::read::Decoder::with_buffer(input)?;
        // TLS handshake lengths are encoded in 24 bits.
        reader.window_log_max(24)?;
        io::copy(&mut reader, output).map(|_| ())
    }
}

#[cfg(all(test, feature = "tls-fingerprint"))]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    async fn client_hello(profile: &str) -> Vec<u8> {
        let (client, mut peer) = tokio::io::duplex(4096);
        let options = Tls {
            alpn: vec![b"h2".to_vec()],
            skip_cert_verify: true,
            ..Tls::default()
        };
        let connector = Connector::new(&options, Some(profile.parse().unwrap()), false).unwrap();
        let capture = async move {
            assert_eq!(peer.read_u8().await.unwrap(), 22);
            let _legacy_version = peer.read_u16().await.unwrap();
            let length = peer.read_u16().await.unwrap();
            let mut hello = vec![0; usize::from(length)];
            peer.read_exact(&mut hello).await.unwrap();
            assert_eq!(hello[0], 1);
            hello
        };
        let (result, hello) = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            tokio::join!(
                connector.connect(
                    "localhost",
                    None,
                    Box::new(client),
                    #[cfg(feature = "ech")]
                    None,
                ),
                capture
            )
        })
        .await
        .unwrap();
        assert!(result.is_err());
        hello
    }

    fn vector<'a>(bytes: &mut &'a [u8]) -> &'a [u8] {
        let length = usize::from(u16::from_be_bytes([bytes[0], bytes[1]]));
        let (value, rest) = bytes[2..].split_at(length);
        *bytes = rest;
        value
    }

    fn hello_fields(hello: &[u8]) -> (&[u8], Vec<(u16, &[u8])>) {
        let mut bytes = &hello[39 + usize::from(hello[38])..];
        let ciphers = vector(&mut bytes);
        bytes = &bytes[1 + usize::from(bytes[0])..];
        let mut extensions = vector(&mut bytes);
        let mut fields = Vec::new();
        while !extensions.is_empty() {
            let id = u16::from_be_bytes([extensions[0], extensions[1]]);
            extensions = &extensions[2..];
            fields.push((id, vector(&mut extensions)));
        }
        (ciphers, fields)
    }

    #[tokio::test]
    async fn versioned_client_hello_preserves_groups_alps_and_cipher_order() {
        for (name, group, alps) in [
            ("chrome_124", 0x6399, 0x4469),
            ("chrome_131", 0x11ec, 0x4469),
            ("edge_148", 0x11ec, 0x44cd),
            ("opera_131", 0x11ec, 0x4469),
        ] {
            let hello = client_hello(name).await;
            let (_, extensions) = hello_fields(&hello);
            let extension = |id| {
                extensions
                    .iter()
                    .find(|&&(number, _)| id == number)
                    .unwrap()
                    .1
            };
            assert!(
                extension(0x000a)[2..]
                    .chunks_exact(2)
                    .any(|bytes| bytes == u16::to_be_bytes(group)),
                "{name}"
            );
            assert_eq!(extension(alps), b"\x00\x03\x02h2", "{name}");
        }

        let private = client_hello("firefox_private_136").await;
        let regular = client_hello("firefox_135").await;
        let (_, private_extensions) = hello_fields(&private);
        let (_, regular_extensions) = hello_fields(&regular);
        for id in [0x0023, 0x002d] {
            assert!(regular_extensions.iter().any(|&(ext, _)| ext == id));
            assert!(!private_extensions.iter().any(|&(ext, _)| ext == id));
        }

        let early = client_hello("okhttp_3.9").await;
        let later = client_hello("okhttp_3.11").await;
        let cipher_ids = |hello: &[u8]| {
            hello_fields(hello)
                .0
                .chunks_exact(2)
                .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))
                .collect::<Vec<_>>()
        };
        let early_ciphers = cipher_ids(&early);
        let later_ciphers = cipher_ids(&later);
        assert!(early_ciphers.windows(2).any(|ids| ids == [0xc009, 0xc013]));
        assert!(!later_ciphers.contains(&0xc009));

        let tls13_ciphers = |hello: &[u8]| {
            cipher_ids(hello)
                .into_iter()
                .filter(|id| (0x1301..=0x1303).contains(id))
                .collect::<Vec<_>>()
        };
        assert_eq!(tls13_ciphers(&regular), [0x1301, 0x1303, 0x1302]);
        let safari = client_hello("safari_26").await;
        assert_eq!(tls13_ciphers(&safari), [0x1302, 0x1303, 0x1301]);
    }
}
