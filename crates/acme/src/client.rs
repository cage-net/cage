//! RFC 8555 / RFC 8738 ACME client: ES384 JWS, EAB, profiles (including shortlived IP certificates), nonce management, and order workflow.
use crate::{
    HostId, dns_persist,
    schedule::{self, CertificateInfo},
    solver::{ChallengeKind, ChallengeSolver, PendingChallenge},
    store::{self, StoredAccount},
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD},
};
use bytes::Bytes;
use http::{Method, Request, header};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use outbound::{BoxStream, Exit, Outbound, Target};
use rcgen::{CertificateParams, DnType, KeyPair, SanType};
use ring::{
    hmac,
    rand::SystemRandom,
    signature::{
        ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair,
        KeyPair as _,
    },
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, VecDeque},
    path::Path,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};
use tokio::{sync::Mutex as AsyncMutex, time::Instant};
use tokio_rustls::{TlsConnector, rustls, rustls::pki_types::ServerName};

const HTTP_TIMEOUT: Duration = Duration::from_secs(20);
const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const AUTHZ_TIMEOUT: Duration = Duration::from_secs(90);
const FINALIZE_TIMEOUT: Duration = Duration::from_secs(60);

pub const LETSENCRYPT_DIRECTORY: &str = "https://acme-v02.api.letsencrypt.org/directory";
pub const LETSENCRYPT_STAGING_DIRECTORY: &str =
    "https://acme-staging-v02.api.letsencrypt.org/directory";
pub const ZEROSSL_DIRECTORY: &str = "https://acme.zerossl.com/v2/DV90";
pub const GOOGLE_DIRECTORY: &str = "https://dv.acme-v02.api.pki.goog/directory";

pub fn resolve_directory_url(input: &str) -> String {
    match input.trim() {
        "" | "letsencrypt" => LETSENCRYPT_DIRECTORY.to_owned(),
        "letsencrypt-staging" => LETSENCRYPT_STAGING_DIRECTORY.to_owned(),
        "zerossl" => ZEROSSL_DIRECTORY.to_owned(),
        "google" => GOOGLE_DIRECTORY.to_owned(),
        other => other.to_owned(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EabCredentials {
    pub kid: String,
    pub hmac_key: String,
}

#[derive(Debug, Clone)]
pub struct ClientOptions {
    pub account_ref: Option<String>,
    pub directory_url: String,
    pub email: Option<String>,
    pub eab: Option<EabCredentials>,
    pub profile: Option<String>,
    pub challenge_kind: ChallengeKind,
    pub exit: Exit,
}

pub struct IssuedCertificate {
    pub certificate_pem: Vec<u8>,
    pub private_key_pem: Vec<u8>,
    pub info: CertificateInfo,
    pub effective_profile: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Directory {
    new_nonce: String,
    new_account: String,
    new_order: String,
    #[serde(default)]
    meta: Option<DirectoryMeta>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct DirectoryMeta {
    #[serde(default)]
    profiles: HashMap<String, String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct OrderResponse {
    status: String,
    #[serde(default)]
    authorizations: Vec<String>,
    finalize: String,
    #[serde(default)]
    certificate: Option<String>,
    #[serde(default)]
    error: Option<ProblemDocument>,
}

#[derive(Debug, Deserialize)]
struct AuthzResponse {
    status: String,
    identifier: Identifier,
    #[serde(default)]
    wildcard: bool,
    #[serde(default)]
    challenges: Vec<ChallengeItem>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Identifier {
    #[serde(rename = "type")]
    kind: String,
    value: String,
}

#[derive(Debug, Deserialize)]
struct ChallengeItem {
    #[serde(rename = "type")]
    kind: String,
    url: String,
    status: String,
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    accounturi: Option<String>,
    #[serde(default, rename = "issuer-domain-names")]
    issuer_domain_names: Option<Vec<String>>,
    #[serde(default)]
    error: Option<ProblemDocument>,
}

#[derive(Debug, Deserialize)]
struct ProblemDocument {
    #[serde(rename = "type", default)]
    kind: Option<String>,
    #[serde(default)]
    detail: Option<String>,
    #[serde(default)]
    subproblems: Vec<ProblemDocument>,
}

impl ProblemDocument {
    fn format_message(&self) -> String {
        let mut msg = match (&self.kind, &self.detail) {
            (Some(kind), Some(detail)) => format!("{detail} ({kind})"),
            (None, Some(detail)) => detail.clone(),
            (Some(kind), None) => kind.clone(),
            (None, None) => "unknown ACME error".into(),
        };
        if !self.subproblems.is_empty() {
            let subs: Vec<String> = self.subproblems.iter().map(Self::format_message).collect();
            msg.push_str("; details: ");
            msg.push_str(&subs.join("; "));
        }
        msg
    }

    fn is_bad_nonce(&self) -> bool {
        self.kind.as_deref() == Some("urn:ietf:params:acme:error:badNonce")
    }
}

struct AccountKey {
    pair: EcdsaKeyPair,
    alg: &'static str,
    pkcs8: Vec<u8>,
    jwk_json: String,
    thumbprint: String,
}

impl AccountKey {
    fn generate() -> Result<Self, String> {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &rng)
            .map_err(|_| "failed to generate ACME account key".to_owned())?;
        Self::from_pkcs8(pkcs8.as_ref().to_vec())
    }

    fn from_pkcs8(pkcs8: Vec<u8>) -> Result<Self, String> {
        let rng = SystemRandom::new();
        // Account URLs and persistent DNS authorizations are bound to the original account. Accept ES256 only when loading legacy accounts.
        let (pair, alg, curve, width) =
            match EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &pkcs8, &rng) {
                Ok(pair) => (pair, "ES384", "P-384", 48),
                Err(_) => {
                    let pair =
                        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8, &rng)
                            .map_err(|_| "failed to parse ACME account private key".to_owned())?;
                    (pair, "ES256", "P-256", 32)
                }
            };
        let public = pair.public_key().as_ref();
        if public.len() != 1 + 2 * width || public[0] != 0x04 {
            return Err("invalid ACME account public key format".into());
        }
        let (x, y) = public[1..].split_at(width);
        let x = URL_SAFE_NO_PAD.encode(x);
        let y = URL_SAFE_NO_PAD.encode(y);
        // Construct JWK JSON in lexicographical key order per RFC 7638 for thumbprint calculation.
        let jwk_json = format!(r#"{{"crv":"{curve}","kty":"EC","x":"{x}","y":"{y}"}}"#);
        let thumbprint = URL_SAFE_NO_PAD.encode(Sha256::digest(jwk_json.as_bytes()));
        Ok(Self {
            pair,
            alg,
            pkcs8,
            jwk_json,
            thumbprint,
        })
    }

    fn sign_jws(
        &self,
        url: &str,
        nonce: &str,
        kid: Option<&str>,
        payload: Option<&[u8]>,
    ) -> Result<Vec<u8>, String> {
        let jwk_value: serde_json::Value = serde_json::from_str(&self.jwk_json).unwrap();
        let protected = match kid {
            Some(kid) => serde_json::json!({
                "alg": self.alg,
                "kid": kid,
                "nonce": nonce,
                "url": url,
            }),
            None => serde_json::json!({
                "alg": self.alg,
                "jwk": jwk_value,
                "nonce": nonce,
                "url": url,
            }),
        };
        let protected_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&protected).unwrap());
        let payload_b64 = match payload {
            Some(bytes) => URL_SAFE_NO_PAD.encode(bytes),
            None => String::new(),
        };
        let signing_input = format!("{protected_b64}.{payload_b64}");
        let rng = SystemRandom::new();
        let sig = self
            .pair
            .sign(&rng, signing_input.as_bytes())
            .map_err(|_| "ACME JWS signing failed".to_owned())?;
        let signature_b64 = URL_SAFE_NO_PAD.encode(sig.as_ref());
        Ok(serde_json::to_vec(&serde_json::json!({
            "protected": protected_b64,
            "payload": payload_b64,
            "signature": signature_b64,
        }))
        .unwrap())
    }

    fn build_eab(
        &self,
        eab: &EabCredentials,
        new_account_url: &str,
    ) -> Result<serde_json::Value, String> {
        let secret = decode_eab_hmac_key(&eab.hmac_key)?;
        let protected = serde_json::json!({
            "alg": "HS256",
            "kid": eab.kid,
            "url": new_account_url,
        });
        let protected_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&protected).unwrap());
        let payload_b64 = URL_SAFE_NO_PAD.encode(self.jwk_json.as_bytes());
        let signing_input = format!("{protected_b64}.{payload_b64}");
        let key = hmac::Key::new(hmac::HMAC_SHA256, &secret);
        let signature = hmac::sign(&key, signing_input.as_bytes());
        Ok(serde_json::json!({
            "protected": protected_b64,
            "payload": payload_b64,
            "signature": URL_SAFE_NO_PAD.encode(signature.as_ref()),
        }))
    }
}

#[test]
fn saved_p256_account_keeps_its_identity_and_signs_with_es256() {
    use ring::signature::{ECDSA_P256_SHA256_FIXED, UnparsedPublicKey};

    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let original =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let saved = AccountKey::from_pkcs8(pkcs8.as_ref().to_vec()).unwrap();
    let body = saved
        .sign_jws("https://ca.test/order", "nonce", Some("account"), None)
        .unwrap();
    let jws: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let protected = jws["protected"].as_str().unwrap();
    let header: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(protected).unwrap()).unwrap();
    assert_eq!(header["alg"], "ES256");
    let signature = URL_SAFE_NO_PAD
        .decode(jws["signature"].as_str().unwrap())
        .unwrap();
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, original.public_key())
        .verify(format!("{protected}.").as_bytes(), &signature)
        .unwrap();
}

fn decode_eab_hmac_key(input: &str) -> Result<Vec<u8>, String> {
    let trimmed = input.trim();
    URL_SAFE_NO_PAD
        .decode(trimmed.trim_end_matches('='))
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| STANDARD.decode(trimmed))
        .map_err(|_| "ACME EAB hmacKey is not valid Base64/Base64URL".to_owned())
}

pub struct AcmeClient {
    options: ClientOptions,
    outbound: Arc<dyn Outbound>,
    tls: Arc<rustls::ClientConfig>,
    nonces: Mutex<VecDeque<String>>,
}

struct HttpReply {
    status: http::StatusCode,
    location: Option<String>,
    retry_after: Option<Duration>,
    body: Bytes,
}

impl AcmeClient {
    pub fn new(options: ClientOptions) -> Result<Self, String> {
        let tls = Arc::new(tls::client_config(&[b"http/1.1".to_vec()], false, false)?);
        Ok(Self::with_transport(
            options,
            Arc::new(outbound::Direct),
            tls,
        ))
    }

    pub fn with_transport(
        options: ClientOptions,
        outbound: Arc<dyn Outbound>,
        tls: Arc<rustls::ClientConfig>,
    ) -> Self {
        Self {
            options,
            outbound,
            tls,
            nonces: Mutex::new(VecDeque::new()),
        }
    }

    /// Registers or reuses an existing account and returns the persistent authorization TXT records for the administrator to publish.
    pub async fn prepare_dns_persist(
        &self,
        storage_root: &Path,
        hosts: &[HostId],
    ) -> Result<Vec<String>, String> {
        let names = dns_persist::validation_names(hosts)?;
        let directory_url = resolve_directory_url(&self.options.directory_url);
        let storage_key =
            dns_persist::account_key(&directory_url, self.options.account_ref.as_deref())?;
        let _lock = store::lock_account(storage_root, &storage_key)?;

        let account = match store::load_account(storage_root, &storage_key)? {
            Some(account) => account,
            None => {
                let legacy_key = self.legacy_account_key(&directory_url);
                let account = match store::load_account(storage_root, &legacy_key)? {
                    Some(account) => account,
                    None => {
                        let key = AccountKey::generate()?;
                        StoredAccount {
                            directory: directory_url.clone(),
                            account_url: String::new(),
                            email: self.options.email.clone(),
                            key_pkcs8_b64: URL_SAFE_NO_PAD.encode(&key.pkcs8),
                        }
                    }
                };
                // Persist the key before contacting the CA so registration can retry with the same key.
                store::save_account(storage_root, &storage_key, &account)?;
                account
            }
        };
        let key = AccountKey::from_pkcs8(decode_account_pkcs8(&account.key_pkcs8_b64)?)?;
        let account_url = if account.account_url.is_empty() {
            if self.options.eab.is_none() {
                return Err("EAB is required to register a Google ACME account".into());
            }
            let directory = self.fetch_directory(&directory_url).await?;
            self.register_account(
                storage_root,
                &directory_url,
                &directory,
                &storage_key,
                &key,
            )
            .await?
        } else {
            account.account_url
        };
        Ok(dns_persist::txt_records(names, &account_url))
    }

    fn legacy_account_key(&self, directory_url: &str) -> String {
        store::account_key(
            directory_url,
            self.options.email.as_deref(),
            self.options.eab.as_ref().map(|e| e.kid.as_str()),
            self.options.account_ref.as_deref(),
        )
    }

    /// Executes a complete order workflow (fetch directory, ensure account, validate challenges, submit CSR, and download/verify the certificate chain).
    pub async fn issue(
        &self,
        storage_root: &Path,
        hosts: &[HostId],
        solver: Option<&dyn ChallengeSolver>,
    ) -> Result<IssuedCertificate, String> {
        if hosts.is_empty() {
            return Err("ACME certificate host list is empty".into());
        }
        let directory_url = resolve_directory_url(&self.options.directory_url);
        let prepared = if self.options.challenge_kind == ChallengeKind::DnsPersist01 {
            dns_persist::validation_names(hosts)?;
            let storage_key =
                dns_persist::account_key(&directory_url, self.options.account_ref.as_deref())?;
            let account = store::load_account(storage_root, &storage_key)?
                .filter(|account| !account.account_url.is_empty())
                .ok_or("DNS-PERSIST-01 account is not initialized; run 'cage acme prepare'")?;
            let key = AccountKey::from_pkcs8(decode_account_pkcs8(&account.key_pkcs8_b64)?)?;
            Some((key, account.account_url))
        } else {
            if !solver.is_some_and(|solver| solver.supports(self.options.challenge_kind)) {
                return Err("no matching ACME challenge solver found".into());
            }
            None
        };
        let directory = self.fetch_directory(&directory_url).await?;
        let (account_key, mut account_url) = match prepared {
            Some(account) => account,
            None => self.ensure_account(storage_root, &directory_url, &directory).await?,
        };

        let has_ip = hosts.iter().any(|h| matches!(h, HostId::Ip(_)));
        let profile = select_profile(
            self.options.profile.as_deref(),
            has_ip,
            directory.meta.as_ref(),
        )?;

        let identifiers: Vec<Identifier> = hosts
            .iter()
            .map(|host| match host {
                HostId::Dns(name) => Identifier {
                    kind: "dns".into(),
                    value: name.clone(),
                },
                HostId::Ip(ip) => Identifier {
                    kind: "ip".into(),
                    value: ip.to_string(),
                },
            })
            .collect();

        let mut order_payload = serde_json::json!({ "identifiers": identifiers });
        if let Some(ref p) = profile {
            order_payload["profile"] = serde_json::Value::String(p.clone());
        }
        let order_bytes = serde_json::to_vec(&order_payload).unwrap();

        let (order_reply, order_res) = self
            .post_signed_with_account_recovery(
                storage_root,
                &directory_url,
                &directory,
                &account_key,
                &mut account_url,
                &directory.new_order,
                Some(&order_bytes),
            )
            .await?;
        let order_url = order_reply
            .location
            .ok_or("ACME newOrder response missing Location header")?;
        let mut order: OrderResponse = order_res;

        if order.status == "pending" {
            self.fulfill_authorizations(
                &directory,
                &account_key,
                &account_url,
                &order,
                &order_url,
                solver,
                hosts,
            )
            .await?;
            order = self
                .poll_order(
                    &directory,
                    &account_key,
                    &account_url,
                    &order_url,
                    AUTHZ_TIMEOUT,
                    |status| status != "pending",
                )
                .await?;
        }

        if order.status == "invalid" {
            return Err(format!(
                "ACME order validation failed: {}",
                self.describe_order_failure(&directory, &account_key, &account_url, &order)
                    .await
            ));
        }

        let (cert_key_pem, csr_der) = generate_key_and_csr(hosts)?;
        if order.status == "ready" {
            let finalize_body = serde_json::to_vec(&serde_json::json!({
                "csr": URL_SAFE_NO_PAD.encode(&csr_der),
            }))
            .unwrap();
            let reply = self
                .post_jws(
                    &directory,
                    &account_key,
                    Some(&account_url),
                    &order.finalize,
                    Some(&finalize_body),
                )
                .await?;
            order = serde_json::from_slice(&reply.body)
                .map_err(|e| format!("failed to parse ACME finalize response: {e}"))?;
        }

        if order.status == "processing" {
            order = self
                .poll_order(
                    &directory,
                    &account_key,
                    &account_url,
                    &order_url,
                    FINALIZE_TIMEOUT,
                    |status| status != "processing",
                )
                .await?;
        }

        if order.status != "valid" {
            let reason = order
                .error
                .as_ref()
                .map(ProblemDocument::format_message)
                .unwrap_or_else(|| format!("unexpected order status: {}", order.status));
            return Err(format!("ACME issuance failed: {reason}"));
        }

        let cert_url = order
            .certificate
            .ok_or("ACME order is valid but missing certificate download URL")?;
        let cert_reply = self
            .post_jws(&directory, &account_key, Some(&account_url), &cert_url, None)
            .await?;
        let certificate_pem = cert_reply.body.to_vec();
        let private_key_pem = cert_key_pem.into_bytes();
        let info = schedule::inspect_and_verify(&certificate_pem, &private_key_pem, hosts)?;

        Ok(IssuedCertificate {
            certificate_pem,
            private_key_pem,
            info,
            effective_profile: profile,
        })
    }

    async fn fetch_directory(&self, url: &str) -> Result<Directory, String> {
        let reply = self.http_call(Method::GET, url, None, None).await?;
        if !reply.status.is_success() {
            return Err(format_http_error("ACME directory fetch", &reply));
        }
        serde_json::from_slice(&reply.body)
            .map_err(|error| format!("failed to parse ACME directory: {error}"))
    }

    async fn ensure_account(
        &self,
        storage_root: &Path,
        directory_url: &str,
        directory: &Directory,
    ) -> Result<(AccountKey, String), String> {
        static ACCOUNT_LOCK: OnceLock<AsyncMutex<()>> = OnceLock::new();
        let _guard = ACCOUNT_LOCK.get_or_init(|| AsyncMutex::new(())).lock().await;

        let acc_key_id = self.legacy_account_key(directory_url);
        if let Some(stored) = store::load_account(storage_root, &acc_key_id)? {
            let pkcs8 = decode_account_pkcs8(&stored.key_pkcs8_b64)?;
            let key = AccountKey::from_pkcs8(pkcs8)?;
            return Ok((key, stored.account_url));
        }
        let key = AccountKey::generate()?;
        let url = self
            .register_account(storage_root, directory_url, directory, &acc_key_id, &key)
            .await?;
        Ok((key, url))
    }

    async fn register_account(
        &self,
        storage_root: &Path,
        directory_url: &str,
        directory: &Directory,
        acc_key_id: &str,
        key: &AccountKey,
    ) -> Result<String, String> {
        let mut body = serde_json::json!({
            "termsOfServiceAgreed": true,
        });
        if let Some(email) = &self.options.email {
            body["contact"] = serde_json::json!([format!("mailto:{email}")]);
        }
        if let Some(eab) = &self.options.eab {
            body["externalAccountBinding"] = key.build_eab(eab, &directory.new_account)?;
        }
        let payload = serde_json::to_vec(&body).unwrap();
        let reply = self
            .post_jws(directory, key, None, &directory.new_account, Some(&payload))
            .await?;
        let account_url = reply
            .location
            .ok_or("ACME account registration response missing Location header")?;
        let stored = StoredAccount {
            directory: directory_url.to_owned(),
            account_url: account_url.clone(),
            email: self.options.email.clone(),
            key_pkcs8_b64: URL_SAFE_NO_PAD.encode(&key.pkcs8),
        };
        store::save_account(storage_root, acc_key_id, &stored)?;
        Ok(account_url)
    }

    #[allow(clippy::too_many_arguments)]
    async fn post_signed_with_account_recovery(
        &self,
        storage_root: &Path,
        directory_url: &str,
        directory: &Directory,
        account_key: &AccountKey,
        account_url: &mut String,
        url: &str,
        payload: Option<&[u8]>,
    ) -> Result<(HttpReply, OrderResponse), String> {
        match self
            .post_jws(directory, account_key, Some(account_url.as_str()), url, payload)
            .await
        {
            Ok(reply) => {
                let order = serde_json::from_slice(&reply.body)
                    .map_err(|e| format!("failed to parse ACME order: {e}"))?;
                Ok((reply, order))
            }
            Err(err) if err.contains("accountDoesNotExist") => {
                if self.options.challenge_kind == ChallengeKind::DnsPersist01 {
                    return Err(format!("DNS-PERSIST-01 account is no longer valid; update the account and DNS authorization: {err}"));
                }
                let acc_key_id = self.legacy_account_key(directory_url);
                let new_url = self
                    .register_account(storage_root, directory_url, directory, &acc_key_id, account_key)
                    .await?;
                *account_url = new_url;
                let reply = self
                    .post_jws(directory, account_key, Some(account_url.as_str()), url, payload)
                    .await?;
                let order = serde_json::from_slice(&reply.body)
                    .map_err(|e| format!("failed to parse ACME order: {e}"))?;
                Ok((reply, order))
            }
            Err(err) => Err(err),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn fulfill_authorizations(
        &self,
        directory: &Directory,
        account_key: &AccountKey,
        account_url: &str,
        order: &OrderResponse,
        order_url: &str,
        solver: Option<&dyn ChallengeSolver>,
        hosts: &[HostId],
    ) -> Result<(), String> {
        let mut pending_challenges = Vec::new();
        let mut challenge_urls = Vec::new();
        let want_type = self.options.challenge_kind.as_acme_type();

        for authz_url in &order.authorizations {
            let reply = self
                .post_jws(directory, account_key, Some(account_url), authz_url, None)
                .await?;
            let authz: AuthzResponse = serde_json::from_slice(&reply.body)
                .map_err(|e| format!("failed to parse ACME authorization: {e}"))?;
            if authz.status == "valid" {
                continue;
            }
            if authz.status != "pending" {
                return Err(format!(
                    "unexpected authorization status for host '{}': {}",
                    authz.identifier.value, authz.status
                ));
            }
            let challenge = authz
                .challenges
                .iter()
                .find(|c| c.kind == want_type)
                .ok_or_else(|| {
                    format!(
                        "CA did not offer a {want_type} challenge for host '{}'",
                        authz.identifier.value
                    )
                })?;
            if challenge.status == "valid" {
                continue;
            }
            let host = match authz.identifier.kind.as_str() {
                "ip" => HostId::Ip(
                    authz
                        .identifier
                        .value
                        .parse()
                        .map_err(|_| "ACME returned an invalid IP identifier".to_owned())?,
                ),
                "dns" if authz.wildcard => HostId::parse(&format!("*.{}", authz.identifier.value))?,
                "dns" => HostId::parse(&authz.identifier.value)?,
                _ => return Err("ACME returned an unsupported authorization identifier".into()),
            };
            if !hosts.contains(&host) {
                return Err(format!("ACME returned an authorization identifier '{host}' outside the order"));
            }
            if self.options.challenge_kind == ChallengeKind::DnsPersist01 {
                if challenge.accounturi.as_deref().is_some_and(|uri| uri != account_url)
                    || challenge.issuer_domain_names.as_ref().is_some_and(|issuers| {
                        !issuers.iter().any(|issuer| issuer == dns_persist::ISSUER)
                    })
                {
                    return Err(format!("DNS-PERSIST-01 challenge for host '{host}' does not match the prepared authorization"));
                }
            } else {
                let token = challenge.token.as_ref().ok_or_else(|| {
                    format!("challenge for host '{}' is missing token", authz.identifier.value)
                })?;
                pending_challenges.push(PendingChallenge {
                    kind: self.options.challenge_kind,
                    host,
                    key_authorization: format!("{token}.{}", account_key.thumbprint),
                    token: token.clone(),
                });
            }
            challenge_urls.push(challenge.url.clone());
        }

        if challenge_urls.is_empty() {
            return Ok(());
        }

        let guard = match solver {
            Some(solver) if !pending_challenges.is_empty() => {
                Some(solver.prepare(&pending_challenges).await?)
            }
            _ => None,
        };
        let verify_result: Result<(), String> = async {
            for url in &challenge_urls {
                self.post_jws(directory, account_key, Some(account_url), url, Some(b"{}"))
                    .await?;
            }
            self.poll_order(
                directory,
                account_key,
                account_url,
                order_url,
                AUTHZ_TIMEOUT,
                |status| status != "pending",
            )
            .await?;
            Ok(())
        }
        .await;
        if let Some(guard) = guard {
            guard.cleanup().await;
        }
        verify_result
    }

    async fn poll_order(
        &self,
        directory: &Directory,
        account_key: &AccountKey,
        account_url: &str,
        order_url: &str,
        timeout: Duration,
        done: impl Fn(&str) -> bool,
    ) -> Result<OrderResponse, String> {
        let deadline = Instant::now() + timeout;
        loop {
            let reply = self
                .post_jws(directory, account_key, Some(account_url), order_url, None)
                .await?;
            let order: OrderResponse = serde_json::from_slice(&reply.body)
                .map_err(|e| format!("failed to parse ACME order status: {e}"))?;
            if done(&order.status) {
                return Ok(order);
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(format!("timed out waiting for ACME order completion (current status: {})", order.status));
            }
            let wait = reply
                .retry_after
                .unwrap_or(Duration::from_secs(2))
                .clamp(Duration::from_secs(1), Duration::from_secs(10));
            tokio::time::sleep(wait.min(deadline - now)).await;
        }
    }

    async fn describe_order_failure(
        &self,
        directory: &Directory,
        account_key: &AccountKey,
        account_url: &str,
        order: &OrderResponse,
    ) -> String {
        let want_type = self.options.challenge_kind.as_acme_type();
        let mut details = Vec::new();
        for authz_url in &order.authorizations {
            let Ok(reply) = self
                .post_jws(directory, account_key, Some(account_url), authz_url, None)
                .await
            else {
                continue;
            };
            let Ok(authz) = serde_json::from_slice::<AuthzResponse>(&reply.body) else {
                continue;
            };
            if authz.status == "invalid" {
                if let Some(err) = authz
                    .challenges
                    .iter()
                    .find(|c| c.kind == want_type)
                    .and_then(|c| c.error.as_ref())
                    .or_else(|| authz.challenges.iter().find_map(|c| c.error.as_ref()))
                {
                    details.push(format!("{}: {}", authz.identifier.value, err.format_message()));
                } else {
                    details.push(format!("{}: validation failed", authz.identifier.value));
                }
            }
        }
        if !details.is_empty() {
            return details.join("; ");
        }
        order
            .error
            .as_ref()
            .map(ProblemDocument::format_message)
            .unwrap_or_else(|| "validation failed".into())
    }

    async fn post_jws(
        &self,
        directory: &Directory,
        key: &AccountKey,
        kid: Option<&str>,
        url: &str,
        payload: Option<&[u8]>,
    ) -> Result<HttpReply, String> {
        for attempt in 0..3 {
            let nonce = self.take_nonce(directory).await?;
            let body = key.sign_jws(url, &nonce, kid, payload)?;
            let reply = self
                .http_call(
                    Method::POST,
                    url,
                    Some("application/jose+json"),
                    Some(Bytes::from(body)),
                )
                .await?;
            if reply.status.is_success() {
                return Ok(reply);
            }
            if let Ok(problem) = serde_json::from_slice::<ProblemDocument>(&reply.body)
                && problem.is_bad_nonce()
                && attempt < 2
            {
                tracing::debug!(attempt, "ACME Replay-Nonce expired; retrying request");
                continue;
            }
            return Err(format_http_error("ACME request", &reply));
        }
        unreachable!()
    }

    async fn take_nonce(&self, directory: &Directory) -> Result<String, String> {
        if let Some(nonce) = self.nonces.lock().unwrap().pop_front() {
            return Ok(nonce);
        }
        let reply = self
            .http_call(Method::HEAD, &directory.new_nonce, None, None)
            .await?;
        if !reply.status.is_success() {
            return Err(format_http_error("ACME Replay-Nonce fetch", &reply));
        }
        self.nonces
            .lock()
            .unwrap()
            .pop_front()
            .ok_or_else(|| "ACME response missing Replay-Nonce header".into())
    }

    async fn http_call(
        &self,
        method: Method,
        url: &str,
        content_type: Option<&str>,
        body: Option<Bytes>,
    ) -> Result<HttpReply, String> {
        tokio::time::timeout(HTTP_TIMEOUT, self.http_call_inner(method, url, content_type, body))
            .await
            .map_err(|_| format!("request to {url} timed out"))?
    }

    async fn http_call_inner(
        &self,
        method: Method,
        url: &str,
        content_type: Option<&str>,
        body: Option<Bytes>,
    ) -> Result<HttpReply, String> {
        let parsed = parse_https_url(url)?;
        let target = Target {
            host: parsed.host.clone(),
            port: parsed.port,
        };
        let stream: BoxStream = self
            .outbound
            .connect_tcp(&target, self.options.exit)
            .await
            .map_err(|error| format!("failed to connect to ACME server: {error}"))?;
        let server_name = ServerName::try_from(parsed.host.clone())
            .map_err(|_| format!("invalid ACME hostname: {}", parsed.host))?;
        let tls_stream = TlsConnector::from(self.tls.clone())
            .connect(server_name, stream)
            .await
            .map_err(|error| format!("ACME TLS handshake failed: {error}"))?;
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
            .await
            .map_err(|error| format!("ACME HTTP handshake failed: {error}"))?;
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });

        let mut req = Request::builder()
            .method(method)
            .uri(parsed.path_and_query)
            .header(header::HOST, parsed.host_header)
            .header(header::USER_AGENT, "cage-acme/0.2")
            .header(header::CONNECTION, "close");
        if let Some(ct) = content_type {
            req = req.header(header::CONTENT_TYPE, ct);
        }
        let payload = body.unwrap_or_default();
        let req = req
            .body(Full::new(payload))
            .map_err(|error| format!("failed to build ACME HTTP request: {error}"))?;

        let response = sender
            .send_request(req)
            .await
            .map_err(|error| format!("failed to send ACME request: {error}"))?;
        let status = response.status();
        if let Some(nonce) = response
            .headers()
            .get("replay-nonce")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            self.nonces.lock().unwrap().push_back(nonce.to_owned());
        }
        let location = response
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let retry_after = response
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(Duration::from_secs);

        let collected = read_bounded_body(response.into_body(), MAX_RESPONSE_BYTES).await;
        driver.abort();
        let body = collected?;
        Ok(HttpReply {
            status,
            location,
            retry_after,
            body,
        })
    }
}

async fn read_bounded_body(mut body: hyper::body::Incoming, limit: usize) -> Result<Bytes, String> {
    let mut out = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|error| format!("failed to read ACME response body: {error}"))?;
        if let Ok(data) = frame.into_data() {
            if out.len() + data.len() > limit {
                return Err("ACME response body too large".into());
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(Bytes::from(out))
}

fn select_profile(
    configured: Option<&str>,
    has_ip: bool,
    meta: Option<&DirectoryMeta>,
) -> Result<Option<String>, String> {
    if let Some(profile) = configured.map(str::trim).filter(|p| !p.is_empty()) {
        if let Some(meta) = meta
            && !meta.profiles.is_empty()
            && !meta.profiles.contains_key(profile)
        {
            let supported: Vec<&str> = meta.profiles.keys().map(String::as_str).collect();
            return Err(format!(
                "CA does not support configured profile '{profile}' (available: {})",
                supported.join(", ")
            ));
        }
        return Ok(Some(profile.to_owned()));
    }
    if has_ip
        && let Some(meta) = meta
        && meta.profiles.contains_key("shortlived")
    {
        return Ok(Some("shortlived".into()));
    }
    Ok(None)
}

fn generate_key_and_csr(hosts: &[HostId]) -> Result<(String, Vec<u8>), String> {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)
        .map_err(|error| format!("failed to generate domain private key: {error}"))?;
    let mut params = CertificateParams::new(Vec::<String>::new())
        .map_err(|error| format!("failed to build CSR parameters: {error}"))?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    // RFC 8738 / CA/B BR: IP certificates must not place an IP in CommonName; set CN only when a DNS name <= 64 bytes is present.
    if let Some(HostId::Dns(domain)) = hosts
        .iter()
        .find(|host| matches!(host, HostId::Dns(name) if name.len() <= 64))
    {
        params
            .distinguished_name
            .push(DnType::CommonName, domain);
    }
    params.subject_alt_names = hosts
        .iter()
        .map(|host| match host {
            HostId::Dns(name) => name
                .clone()
                .try_into()
                .map(SanType::DnsName)
                .map_err(|error| format!("invalid CSR domain name '{name}': {error}")),
            HostId::Ip(ip) => Ok(SanType::IpAddress(*ip)),
        })
        .collect::<Result<Vec<_>, _>>()?;
    let csr = params
        .serialize_request(&key)
        .map_err(|error| format!("failed to generate CSR: {error}"))?;
    Ok((key.serialize_pem(), csr.der().to_vec()))
}

fn decode_account_pkcs8(b64: &str) -> Result<Vec<u8>, String> {
    let trimmed = b64.trim();
    URL_SAFE_NO_PAD
        .decode(trimmed.trim_end_matches('='))
        .or_else(|_| STANDARD.decode(trimmed))
        .map_err(|_| "invalid ACME account private key encoding".to_owned())
}

fn format_http_error(action: &str, reply: &HttpReply) -> String {
    if let Ok(problem) = serde_json::from_slice::<ProblemDocument>(&reply.body) {
        return format!("{action} failed ({}): {}", reply.status.as_u16(), problem.format_message());
    }
    let snippet = String::from_utf8_lossy(&reply.body);
    let snippet = snippet.trim();
    if snippet.is_empty() {
        format!("{action} failed (HTTP {})", reply.status.as_u16())
    } else {
        format!("{action} failed (HTTP {}): {snippet}", reply.status.as_u16())
    }
}

struct ParsedUrl {
    host: String,
    port: u16,
    host_header: String,
    path_and_query: String,
}

fn parse_https_url(url: &str) -> Result<ParsedUrl, String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| format!("ACME URL must use HTTPS: {url}"))?;
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(format!("invalid host in ACME URL: {url}"));
    }
    let (host, port) = if let Some(after) = authority.strip_prefix('[') {
        let (addr, suffix) = after
            .split_once(']')
            .ok_or_else(|| format!("invalid IPv6 format in ACME URL: {url}"))?;
        let port = if suffix.is_empty() {
            443
        } else {
            suffix
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .filter(|&p| p != 0)
                .ok_or_else(|| format!("invalid port in ACME URL: {url}"))?
        };
        (addr.to_owned(), port)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .ok()
            .filter(|&p| p != 0)
            .ok_or_else(|| format!("invalid port in ACME URL: {url}"))?;
        (h.to_owned(), port)
    } else {
        (authority.to_owned(), 443)
    };
    if host.is_empty() {
        return Err(format!("ACME URL is missing a hostname: {url}"));
    }
    Ok(ParsedUrl {
        host,
        port,
        host_header: authority.to_owned(),
        path_and_query: path_and_query.to_owned(),
    })
}
