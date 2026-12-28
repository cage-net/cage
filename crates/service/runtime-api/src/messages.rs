pub mod dns_quality {
    use serde::{Deserialize, Serialize};

    #[derive(Debug, Clone, Default, Serialize, Deserialize)]
    #[serde(default, rename_all = "camelCase", deny_unknown_fields)]
    pub struct Query {
        pub hours: u32,
        pub resolver_id: Option<String>,
        pub revision: Option<String>,
        pub network: Option<String>,
        pub include_buckets: bool,
    }
}

pub mod dns_records {
    use dns::records::Source;
    use serde::{Deserialize, Serialize};

    #[derive(Clone, Default, Serialize, Deserialize)]
    #[serde(default, rename_all = "camelCase", deny_unknown_fields)]
    pub struct Query {
        pub before: Option<i64>,
        pub limit: Option<u16>,
        pub since: Option<u64>,
        pub until: Option<u64>,
        pub source: Option<Source>,
        pub application: Option<String>,
        pub failed: Option<bool>,
        pub search: Option<String>,
    }

    #[derive(Clone, Serialize, Deserialize)]
    #[serde(
        tag = "kind",
        rename_all = "camelCase",
        rename_all_fields = "camelCase",
        deny_unknown_fields
    )]
    pub enum Request {
        List {
            #[serde(default)]
            query: Query,
        },
        Detail {
            id: i64,
        },
        Settings {
            enabled: Option<bool>,
        },
        Clear,
    }
}

pub mod events {
    use serde::{Deserialize, Serialize};

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub enum Kind {
        BackendStarted,
        BackendStopped,
        BackendInterrupted,
        ProxyEnabled,
        ProxyDisabled,
        ProxyStopped,
        ConfigChanged,
        GroupChanged,
        ChecksEnabled,
        ChecksDisabled,
        ChecksPaused,
        ChecksResumed,
        NetworkChanged,
        NetworkContextLost,
        NetworkContextRestored,
        ObservationGap,
        ClockChanged,
        StorageFailed,
        StorageRecovered,
        RecordsLost,
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub enum Source {
        ApplicationUsage,
        RuleUsage,
        Backend,
        Network,
        Quality,
        DnsQuality,
        DnsCache,
        DnsRecords,
        History,
        LinkChecks,
        Events,
    }

    #[derive(Clone, Default, Serialize, Deserialize)]
    #[serde(default, rename_all = "camelCase", deny_unknown_fields)]
    pub struct Query {
        pub since: Option<u64>,
        pub until: Option<u64>,
        pub kind: Option<Kind>,
        pub source: Option<Source>,
        pub before: Option<i64>,
        pub limit: Option<u16>,
    }
    #[derive(Clone, Serialize, Deserialize)]
    #[serde(tag = "operation", rename_all = "camelCase", deny_unknown_fields)]
    pub enum Request {
        Read {
            #[serde(default)]
            query: Query,
        },
        Clear,
    }
}

pub mod group_health {
    use engine::GroupType;
    use serde::{Deserialize, Serialize};

    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct GroupStatus {
        pub name: String,
        #[serde(rename = "type")]
        pub kind: GroupType,
        /// Node used for new connections; `None` when the group is empty.
        pub current: Option<String>,
        pub members: Vec<MemberStatus>,
    }

    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct MemberStatus {
        pub name: String,
        /// One of `unchecked`, `healthy`, or `unhealthy`.
        pub state: String,
        /// Median latency of recent successful health checks, in milliseconds.
        pub latency_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub bandwidth: Option<outbound::bandwidth::Snapshot>,
    }
}

pub mod history {
    use serde::{Deserialize, Serialize};

    #[derive(Clone, Default, Serialize, Deserialize)]
    #[serde(default, rename_all = "camelCase", deny_unknown_fields)]
    pub struct Query {
        pub before: Option<i64>,
        pub limit: Option<u16>,
        pub since: Option<u64>,
        pub until: Option<u64>,
        pub application: Option<String>,
        pub proxy_id: Option<String>,
        pub revision: Option<String>,
        pub transport: Option<String>,
        pub status: Option<String>,
        pub failed: Option<bool>,
        pub route: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub route_kind: Option<session::RouteKind>,
        pub search: Option<String>,
    }

    #[derive(Clone, Serialize, Deserialize)]
    #[serde(
        tag = "kind",
        rename_all = "camelCase",
        rename_all_fields = "camelCase",
        deny_unknown_fields
    )]
    pub enum Request {
        List {
            #[serde(default)]
            query: Query,
        },
        Detail {
            instance_id: String,
            id: String,
        },
        Settings {
            enabled: Option<bool>,
        },
        Clear,
    }

    #[derive(Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct Page {
        pub enabled: bool,
        pub storage_error: Option<String>,
        pub dropped: u64,
        pub evicted: u64,
        pub interrupted: bool,
        pub persisted_at: Option<u64>,
        pub available_since: Option<u64>,
        pub items: Vec<session::ConnectionItem>,
        pub next: Option<i64>,
        pub detail: Option<session::ConnectionItem>,
    }
}

pub mod link_check {
    use serde::{Deserialize, Serialize};

    pub const DIRECT: &str = "direct";

    #[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
    #[serde(default, rename_all = "camelCase", deny_unknown_fields)]
    pub struct Settings {
        pub enabled: bool,
        pub interval_seconds: u64,
        pub url: String,
        pub expected_status: u16,
        /// Stable proxy IDs (`direct` for direct connections); up to 32 paths.
        pub paths: Vec<String>,
    }
    impl Default for Settings {
        fn default() -> Self {
            Self {
                enabled: false,
                interval_seconds: 60,
                url: "https://www.gstatic.com/generate_204".into(),
                expected_status: 204,
                paths: vec![DIRECT.into()],
            }
        }
    }

    #[derive(Clone, Serialize, Deserialize)]
    #[serde(
        tag = "operation",
        rename_all = "camelCase",
        rename_all_fields = "camelCase"
    )]
    pub enum Request {
        Read {
            path_id: Option<String>,
            hours: Option<u32>,
        },
        Configure {
            settings: Settings,
        },
        Run,
        Clear,
    }
}

pub mod logging {
    use serde::{Deserialize, Serialize};

    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "lowercase")]
    pub enum LogLevel {
        Off,
        #[default]
        Error,
        Warn,
        Info,
        Debug,
        Trace,
    }
}

pub mod measurement {
    use engine::{ProxyConfig, latency::LatencyResult};
    use serde::{Deserialize, Serialize};

    #[derive(Clone, Serialize, Deserialize)]
    #[serde(tag = "operation", rename_all = "camelCase")]
    pub enum Request {
        StartLatency { config: ProxyConfig },
        LatencyStatus { id: String },
        CancelLatency { id: String },
        StartSpeedtest { config: ProxyConfig, name: String },
        SpeedtestStatus { id: String },
        CancelSpeedtest { id: String },
    }

    #[derive(Clone, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct LatencySnapshot {
        pub id: String,
        pub running: bool,
        /// While running, contains completed results in completion order; once finished, ordered as configured.
        pub results: Option<Vec<LatencyResult>>,
        pub error: Option<String>,
    }
}

pub mod providers {
    use engine::providers::Resources;
    use serde::{Deserialize, Serialize};
    use std::collections::BTreeMap;
    pub use subscription::{DiscoveryDocument, RuleSetCatalog, SubscriptionMeta};

    #[derive(Clone, Serialize, Deserialize)]
    #[serde(tag = "operation", rename_all = "camelCase")]
    pub enum Request {
        Read,
        UpdateGeo,
        GeoStatus,
        GeoSites,
        GeoLookup { ips: Vec<std::net::IpAddr> },
        Update {
            id: String,
        },
        Discover {
            target: String,
            #[serde(default)]
            authorization: Option<String>,
        },
        StoreCredential { id: String, credential: DeviceCredential },
    }

    #[derive(Clone, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    pub struct DeviceCredential {
        pub client_id: String,
        pub token_endpoint: String,
        pub resource: String,
        pub access_token: String,
        pub refresh_token: String,
        pub expires_at: u64,
    }

    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct DiscoveryResult {
        pub discovery_url: String,
        pub discovery: DiscoveryDocument,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub rule_set_catalog: Option<RuleSetCatalog>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub catalog_error: Option<String>,
    }

    #[derive(Clone, Debug, Default, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    pub struct Snapshot {
        pub id: String,
        pub url: String,
        pub resources: Resources,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        pub node_ids: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub etag: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub meta: Option<SubscriptionMeta>,
        pub last_attempt_at: Option<u64>,
        pub last_updated_at: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub last_updated_via: Option<String>,
        pub error: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub error_code: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub error_action_url: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pub retry_after_at: Option<u64>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        pub stop_auto_refresh: bool,
    }
}

pub mod quality {
    use serde::{Deserialize, Serialize};

    #[derive(Clone, Default, Serialize, Deserialize)]
    #[serde(default, rename_all = "camelCase")]
    pub struct Query {
        pub hours: u32,
        pub proxy_id: Option<String>,
        pub transport: Option<String>,
        pub include_buckets: bool,
    }
}

pub mod rule_usage {
    use serde::{Deserialize, Serialize};

    #[derive(Clone, Debug, Default, Serialize, Deserialize)]
    #[serde(default, rename_all = "camelCase", deny_unknown_fields)]
    pub struct Query {
        pub since: Option<u64>,
        pub until: Option<u64>,
        pub rule_id: Option<String>,
        pub revision: Option<String>,
        pub route: Option<String>,
    }
    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(tag = "operation", rename_all = "camelCase", deny_unknown_fields)]
    pub enum Request {
        Read {
            #[serde(default)]
            query: Query,
        },
        Configure {
            enabled: bool,
        },
        Clear,
    }
}

pub mod usage {
    use serde::{Deserialize, Serialize};

    #[derive(Clone, Debug, Default, Serialize, Deserialize)]
    #[serde(default, rename_all = "camelCase", deny_unknown_fields)]
    pub struct Query {
        pub since: Option<u64>,
        pub until: Option<u64>,
        pub application: Option<String>,
        pub route: Option<String>,
        /// Also returns per-outbound and per-region breakdown rows; trends always aggregate by application only.
        pub breakdown: bool,
        /// Trend bucket granularity (15 minutes, 1 hour, or 1 day); defaults based on the query window length.
        pub resolution_ms: Option<u64>,
    }
    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(tag = "operation", rename_all = "camelCase", deny_unknown_fields)]
    pub enum Request {
        Read {
            #[serde(default)]
            query: Query,
        },
        Configure {
            enabled: bool,
        },
        Clear,
    }
}
