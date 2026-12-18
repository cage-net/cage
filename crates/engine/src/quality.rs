//! Configuration revisions store digests only, covering the upstream chain and global parameters that affect transport.
use crate::ProxyConfig;
use outbound::QualityIdentity;
use serde_json::Value;
use sha2::{Digest, Sha256};

fn connection_parameters(mut value: Value) -> Value {
    if let Some(object) = value.as_object_mut() {
        for field in ["id", "name", "tags", "country", "dialer", "bandwidth"] {
            object.remove(field);
        }
    }
    value
}

impl ProxyConfig {
    pub fn quality_identities(&self) -> Vec<QualityIdentity> {
        let nodes: Vec<_> = self
            .proxies
            .iter()
            .map(|p| (&p.name, p.dialer.as_ref(), serde_json::to_value(p).unwrap()))
            .chain(
                self.endpoints
                    .iter()
                    .map(|p| (&p.name, p.dialer.as_ref(), serde_json::to_value(p).unwrap())),
            )
            .collect();
        self.proxies.iter().enumerate().map(|(index, proxy)| {
            let mut chain = Vec::new();
            let mut seen = std::collections::HashSet::new();
            let mut current = Some(index);
            while let Some(index) = current.filter(|i| seen.insert(*i)) {
                let (_, dialer, value) = &nodes[index];
                chain.push(connection_parameters(value.clone()));
                current = dialer.and_then(|name| nodes.iter().position(|(candidate, _, _)| candidate.eq_ignore_ascii_case(name)));
            }
            let value = serde_json::json!({"chain":chain,"tweak":self.tweak,"egress":self.egress,"dscp":self.bypass_dscp});
            let digest = Sha256::digest(serde_json::to_vec(&value).unwrap());
            let revision = digest.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
            QualityIdentity {
                id: proxy.id.clone().unwrap_or_else(|| format!("legacy-{revision}")),
                revision,
                name: proxy.name.clone(),
                protocol: serde_json::to_value(&proxy.kind).unwrap()["type"].as_str().unwrap().to_owned(),
                core_version: concat!(env!("CARGO_PKG_VERSION"), "+", env!("CAGE_CORE_BUILD")).into(),
            }
        }).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rename_preserves_revision_but_upstream_and_tweak_changes_do_not() {
        let mut config: ProxyConfig = crate::fixtures::parse(serde_json::json!({"proxies": [
            {"type":"socks5","name":"a","server":"localhost","port":1080},
            {"type":"socks5","name":"b","dialer":"a","server":"remote","port":1080}
        ]}))
        .unwrap();
        let before = config.quality_identities();
        config.proxies[0].bandwidth =
            Some(crate::Bandwidth::Both(crate::Rate::Text("10mbps".into())));
        config.proxies[0].name = "renamed".into();
        config.proxies[1].dialer = Some("renamed".into());
        assert_eq!(before[1].revision, config.quality_identities()[1].revision);
        config.proxies[0].kind = serde_json::from_value(
            serde_json::json!({"type":"socks5","server":"other","port":1080}),
        )
        .unwrap();
        assert_ne!(before[1].revision, config.quality_identities()[1].revision);
        let upstream_changed = config.quality_identities();
        config.tweak.connection.connect_timeout_ms = Some(5000);
        assert_ne!(
            upstream_changed[1].revision,
            config.quality_identities()[1].revision
        );
        assert!(
            !serde_json::to_string(&before)
                .unwrap()
                .contains("localhost")
        );
    }
}
