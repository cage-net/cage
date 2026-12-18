//! C ABI metadata adapters; connection lifecycle is managed by the cross-platform `session` crate.
pub use session::*;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FlowMetadata {
    pub target_host: *const u8,
    pub target_host_length: usize,
    pub target_port: u16,
    pub domain: *const u8,
    pub domain_length: usize,
    pub domain_source: u8,
    /// Identified app-layer protocol code (see `inspect_stream`); 0 = unknown.
    pub app_protocol: u8,
    pub app_name: *const u8,
    pub app_name_length: usize,
    pub app_identifier: *const u8,
    pub app_identifier_length: usize,
    pub app_path: *const u8,
    pub app_path_length: usize,
    /// Ancestor process executable paths, ordered nearest-to-farthest and NUL-delimited.
    pub app_ancestors: *const u8,
    pub app_ancestors_length: usize,
    /// Identity of the initiating process itself for connection details and quick rules; the app name, identifier, and path above belong to the owning app.
    pub app_signing_id: *const u8,
    pub app_signing_id_length: usize,
    pub app_executable: *const u8,
    pub app_executable_length: usize,
    pub app_owner_bundle_id: *const u8,
    pub app_owner_bundle_id_length: usize,
    pub matched_rule: *const u8,
    pub matched_rule_length: usize,
    pub rule_identity: *const u8,
    pub rule_identity_length: usize,
    pub tags: *const u8,
    pub tags_length: usize,
    pub route_trace: *const u8,
    pub route_trace_length: usize,
}

impl FlowMetadata {
    /// # Safety
    /// Same as [`Self::parse`].
    unsafe fn application(&self) -> Option<flow::ApplicationIdentity> {
        let text =
            |bytes, length| crate::utf8(bytes, length).filter(|text: &String| !text.is_empty());
        let signing_id = text(self.app_signing_id, self.app_signing_id_length);
        let executable = text(self.app_executable, self.app_executable_length);
        let owner_bundle_id = text(self.app_owner_bundle_id, self.app_owner_bundle_id_length);
        if signing_id.is_none() && executable.is_none() && owner_bundle_id.is_none() {
            return None;
        }
        Some(flow::ApplicationIdentity {
            bundle_id: None,
            executable,
            signing_id,
            pid: None,
            uid: None,
            ancestors: Vec::new(),
            owner_bundle_id,
        })
    }

    /// # Safety
    /// The caller guarantees that every pointer in this struct remains valid for the duration of the call.
    pub unsafe fn parse(&self) -> Option<ConnectionMeta> {
        if self.target_host.is_null() {
            return None;
        }
        let target_host = crate::utf8(self.target_host, self.target_host_length)?;
        let (domain, domain_source, query_domain) = crate::domain_of(
            self.target_port,
            crate::utf8(self.domain, self.domain_length).unwrap_or_default(),
            self.domain_source,
        );
        let domain_source = domain_source.map(|source| {
            match source {
                flow::DomainSource::Sni => "sni",
                flow::DomainSource::Dns => "dns",
                flow::DomainSource::Http => "http",
                _ => "system",
            }
            .to_string()
        });
        Some(ConnectionMeta {
            route_trace: (1..=65536).contains(&self.route_trace_length).then(|| crate::utf8(self.route_trace, self.route_trace_length)).flatten().and_then(|s| serde_json::from_str(&s).ok()),
            tags: (1..=65536).contains(&self.tags_length)
                .then(|| crate::utf8(self.tags, self.tags_length))
                .flatten()
                .and_then(|text| serde_json::from_str(&text).ok())
                .unwrap_or_default(),
            rule_identity: (1..=8192).contains(&self.rule_identity_length).then(||crate::utf8(self.rule_identity,self.rule_identity_length)).flatten().and_then(|s|serde_json::from_str(&s).ok()),
            target_host,
            target_port: self.target_port,
            domain,
            domain_source,
            query_domain,
            protocol: crate::protocol_of(self.app_protocol).map(|p| p.name().to_owned()),
            app_name: crate::utf8(self.app_name, self.app_name_length).unwrap_or_default(),
            app_identifier: crate::utf8(self.app_identifier, self.app_identifier_length)
                .unwrap_or_default(),
            app_path: crate::utf8(self.app_path, self.app_path_length).unwrap_or_default(),
            app_ancestors: crate::paths(self.app_ancestors, self.app_ancestors_length)
                .unwrap_or_default(),
            matched_rule: crate::utf8(self.matched_rule, self.matched_rule_length)
                .filter(|rule| !rule.is_empty()),
            // SAFETY: Same calling contract as this function.
            application: unsafe { self.application() },
            backend: session::Backend::MacosFlow,
            ..ConnectionMeta::default()
        })
    }
}
