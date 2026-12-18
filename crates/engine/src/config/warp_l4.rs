//! Proxy-layer WARP L4 configuration, independent of IP tunnel endpoints.
use super::endpoints::WarpStorage;
use config_model::WarpL4Proxy;
use endpoint::warp::{
    Storage,
    l4::{Account, L4},
};
use outbound::Outbound;
use std::sync::Arc;

pub(super) fn validate(config: &WarpL4Proxy, name: &str) -> Result<(), String> {
    if let Some(error) = super::proxies::server_error(name, &config.server, config.port) {
        return Err(error);
    }
    if config.private_key.is_some() || config.peer_public_key.is_some() {
        if config.private_key.is_none() || config.peer_public_key.is_none() {
            return Err(format!(
                "Proxy '{name}' must provide both privateKey and peerPublicKey"
            ));
        }
        if config.storage.is_some() || config.accept_terms || config.license.is_some() {
            return Err(format!(
                "Proxy '{name}' cannot set auto-registration options when using manual credentials"
            ));
        }
    } else {
        if !config.accept_terms {
            return Err(format!(
                "Proxy '{name}' auto-registration requires accepting Cloudflare Terms of Service"
            ));
        }
        if config.license.as_deref().is_some_and(|s| {
            s.is_empty()
                || s.len() > 64
                || !s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        }) {
            return Err(format!("Proxy '{name}' has an invalid license"));
        }
    }
    client(config, name, None).map(|_| ())
}

pub(crate) fn client(
    config: &WarpL4Proxy,
    name: &str,
    dialer: Option<Arc<dyn Outbound>>,
) -> Result<L4, String> {
    let account = match (&config.private_key, &config.peer_public_key) {
        (Some(private_key), Some(peer_public_key)) => Account::Manual {
            private_key,
            peer_public_key,
        },
        _ => Account::Registered {
            // Store credentials separately from same-named IP tunnels to avoid session conflicts.
            key: format!("warp-l4\0{}", name.to_lowercase()),
            storage: match config.storage.unwrap_or_default() {
                WarpStorage::Memory => Storage::Memory,
                WarpStorage::Persistent => Storage::Persistent,
            },
            license: config.license.clone(),
        },
    };
    L4::new(config.server.clone(), config.port, account, dialer)
        .map_err(|error| format!("Proxy '{name}': {error}"))
}
