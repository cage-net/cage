use engine::{
    CertificateConfig, InboundConfig, InboundKind, InboundTls, IngressConfig, ProxyConfig,
};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use tls::{CertificateMaterial, DynamicCertResolver};

pub(crate) type Resolvers = HashMap<String, Arc<DynamicCertResolver>>;

pub(crate) fn acme_service_id(source: &CertificateConfig) -> Option<&str> {
    source
        .acme
        .as_ref()?
        .hosts
        .iter()
        .find(|host| !host.trim().starts_with("*."))
        .map(String::as_str)
}

pub(crate) fn apply_service_ids(
    certs: &BTreeMap<String, CertificateConfig>,
    inbounds: &mut [InboundConfig],
) {
    for inbound in inbounds {
        if inbound.kind == InboundKind::CageCable
            && inbound.service_id.is_none()
            && let Some(reference) = inbound.tls.as_ref().and_then(|tls| tls.cert_ref.as_ref())
            && let Some(host) = certs.get(reference).and_then(acme_service_id)
        {
            inbound.service_id = Some(host.to_owned());
        }
    }
}

pub(crate) fn load_files(config: &ProxyConfig, previous: &Resolvers) -> Result<Resolvers, String> {
    let mut files = HashMap::new();
    for (id, source) in config.server_certificates() {
        let Some(paths) = &source.file else { continue };
        let certificate = std::fs::read(&paths.certificate)
            .map_err(|error| format!("Invalid TLS certificate: '{id}': failed to read certificate: {error}"))?;
        let key = std::fs::read(&paths.private_key)
            .map_err(|error| format!("Invalid TLS certificate: '{id}': failed to read private key: {error}"))?;
        let material = CertificateMaterial::from_pem(&certificate, &key)
            .map_err(|error| format!("Invalid TLS certificate: '{id}': failed to load certificate: {error}"))?;
        let resolver = previous
            .get(&id)
            .filter(|resolver| {
                resolver.material().is_some_and(|old| {
                    old.chain() == material.chain()
                        && old.private_key().secret_der() == material.private_key().secret_der()
                })
            })
            .cloned()
            .unwrap_or_else(|| {
                let resolver = Arc::new(DynamicCertResolver::new());
                resolver.update_material(material);
                resolver
            });
        files.insert(id, resolver);
    }
    Ok(files)
}

fn get<'a>(
    resolvers: &'a Resolvers,
    tls: &InboundTls,
    scope: &str,
    name: &str,
) -> Option<&'a Arc<DynamicCertResolver>> {
    let id = match &tls.cert_ref {
        Some(name) => format!("certs:{name}"),
        None => format!("{scope}:{name}"),
    };
    resolvers.get(&id)
}

pub(crate) fn for_inbound<'a>(
    resolvers: &'a Resolvers,
    inbound: &InboundConfig,
) -> Option<&'a Arc<DynamicCertResolver>> {
    get(resolvers, inbound.tls.as_ref()?, "inbound", &inbound.name)
}

pub(crate) fn for_ingress<'a>(
    resolvers: &'a Resolvers,
    entry: &IngressConfig,
) -> Option<&'a Arc<DynamicCertResolver>> {
    get(resolvers, &entry.tls, "ingress", &entry.name)
}

#[cfg(feature = "agent")]
pub(crate) fn changed(
    previous: Option<&Arc<DynamicCertResolver>>,
    next: Option<&Arc<DynamicCertResolver>>,
) -> bool {
    match (previous, next) {
        (Some(previous), Some(next)) => !Arc::ptr_eq(previous, next),
        (None, None) => false,
        _ => true,
    }
}
