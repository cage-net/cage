//! Command-line argument definitions; command implementations live in their respective modules.
#[cfg(any(feature = "serve", feature = "daemon", feature = "tun"))]
use clap::ArgGroup;
#[cfg(any(
    feature = "serve",
    feature = "daemon",
    feature = "agent",
    feature = "acme",
    feature = "tun",
    feature = "bench"
))]
use clap::Args;
use clap::{Parser, Subcommand, ValueEnum};
#[cfg(any(feature = "serve", feature = "daemon", feature = "tun"))]
use engine::BackendKind;
#[cfg(any(
    feature = "serve",
    feature = "daemon",
    feature = "agent",
    feature = "acme",
    feature = "tun"
))]
use std::path::PathBuf;

pub fn build_features() -> Vec<&'static str> {
    let mut features = server::build_features();
    #[cfg(feature = "daemon")]
    features.extend(proxy_host::build_features());
    if cfg!(feature = "serve") {
        features.push("serve");
    }
    if cfg!(feature = "daemon") {
        features.push("daemon");
    }
    if cfg!(feature = "probe") {
        features.push("probe");
    }
    if cfg!(feature = "bench") {
        features.push("bench");
    }
    if cfg!(all(windows, feature = "netfilter")) {
        features.push("netfilter");
    }
    features.sort_unstable();
    features.dedup();
    features
}

pub fn version_str() -> &'static str {
    static VERSION: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    VERSION.get_or_init(|| {
        let features = build_features().join(" ");
        if features.is_empty() {
            format!("{} ({})", env!("CARGO_PKG_VERSION"), allocator::ALLOCATOR)
        } else {
            format!(
                "{} ({}; {})",
                env!("CARGO_PKG_VERSION"),
                features,
                allocator::ALLOCATOR
            )
        }
    })
}

#[derive(Parser)]
#[command(
    name = "cage",
    about = "Cage proxy runtime and CLI",
    version = version_str(),
    arg_required_else_help = true
)]
pub struct Cli {
    /// Log level; overrides RUST_LOG (default: info)
    #[arg(long, global = true, value_enum)]
    pub log_level: Option<LogLevel>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
    Off,
}

impl LogLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
            Self::Off => "off",
        }
    }
}

#[derive(Subcommand)]
pub enum Command {
    /// End-to-end network probe
    #[cfg(feature = "probe")]
    #[command(subcommand)]
    Probe(crate::probe::Probe),
    /// Run proxy in the foreground (enables transparent capture if configured)
    #[cfg(feature = "serve")]
    Serve(Serve),
    /// Run managed agent node
    #[cfg(feature = "agent")]
    Agent(Agent),
    /// Configuration utilities (offline validation)
    #[cfg(any(feature = "serve", feature = "daemon", feature = "tun"))]
    #[command(subcommand)]
    Config(ConfigCommand),
    /// Prepare persistent ACME DNS certificate authorizations
    #[cfg(feature = "acme")]
    #[command(subcommand)]
    Acme(Acme),
    /// Query local per-user traffic ledger
    #[cfg(feature = "serve")]
    UserUsage {
        /// Node data directory
        #[arg(long, env = "CAGE_DATA_DIR", value_name = "DIR")]
        data_dir: PathBuf,
        /// Filter by a specific user ID
        #[arg(long, value_name = "USER_ID")]
        user_id: Option<String>,
    },
    /// Standalone TUN interface capture
    #[cfg(all(
        any(target_os = "linux", target_os = "windows", target_os = "macos"),
        feature = "tun"
    ))]
    Tun(Tun),
    /// Perform a DNS lookup using the configured resolver
    #[cfg(any(feature = "serve", feature = "daemon"))]
    Lookup {
        #[command(flatten)]
        config: ConfigArg,
        #[arg(value_name = "DOMAIN|IP")]
        name: String,
        #[arg(value_name = "RECORD_TYPE")]
        kind: Option<String>,
    },
    /// Manage live connections across foreground and background instances
    #[cfg(any(feature = "serve", feature = "daemon", feature = "tun"))]
    Connections(Connections),
    /// Test routing rules and proxy connectivity
    #[cfg(any(feature = "serve", feature = "daemon"))]
    #[command(subcommand)]
    Test(Test),
    /// Run background daemon service
    #[cfg(feature = "daemon")]
    Daemon(Daemon),
    /// Control the background daemon service
    #[cfg(feature = "daemon")]
    Ctl(Ctl),
    /// Linux transparent capture utilities
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    #[command(subcommand)]
    Linux(Linux),
    /// Run local protocol benchmarks
    #[cfg(feature = "bench")]
    Bench(Bench),
    /// Show version and compiled features
    Version {
        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
}

#[cfg(feature = "agent")]
#[derive(Args)]
pub struct Agent {
    /// Control-plane origin URL
    #[arg(long, env = "CAGE_CONTROL_URL")]
    pub control_url: String,
    /// Node authentication token
    #[arg(long, env = "CAGE_NODE_TOKEN")]
    pub node_token: String,
    /// Node data directory
    #[arg(
        long,
        env = "CAGE_DATA_DIR",
        default_value = "/var/lib/cage",
        value_name = "DIR"
    )]
    pub data_dir: PathBuf,
    /// HTTP polling and sync retry interval (seconds)
    #[arg(
        long,
        env = "CAGE_CONTROL_POLL_SECS",
        default_value_t = 30,
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub poll_secs: u64,
    /// Traffic reporting interval (seconds)
    #[arg(
        long,
        env = "CAGE_CONTROL_REPORT_SECS",
        default_value_t = 60,
        value_parser = clap::value_parser!(u64).range(1..)
    )]
    pub report_secs: u64,
}

#[cfg(feature = "bench")]
#[derive(Args)]
pub struct Bench {
    /// Protocols to benchmark (comma-separated; defaults to standard protocols)
    #[arg(long, value_enum, value_delimiter = ',', value_name = "PROTOCOLS")]
    pub protocols: Vec<BenchProtocol>,
    /// Duration per throughput round in seconds
    #[arg(long, default_value_t = 1.0, value_name = "SECONDS", value_parser = bench_seconds)]
    pub seconds: f64,
    /// Number of measurement rounds
    #[arg(long, default_value_t = 3, value_name = "ROUNDS", value_parser = clap::value_parser!(u8).range(1..=20))]
    pub rounds: u8,
    /// Output as JSON
    #[arg(long)]
    pub json: bool,
    // Each protocol runs in an isolated child process, reporting progress and results on stdout.
    #[arg(long, hide = true, value_enum)]
    pub worker: Option<BenchProtocol>,
}

#[cfg(feature = "bench")]
#[derive(Clone, Copy, ValueEnum)]
pub enum BenchProtocol {
    /// Direct connection
    Direct,
    /// VLESS+TLS
    VlessTls,
    /// AnyTLS
    Anytls,
    /// Cage Wire (adaptive chunked-to-raw, userspace TLS)
    CageWire,
    /// Cage Wire (userspace TLS, prewarm disabled)
    CageWireNoPrewarm,
    /// Cage Wire (client-side kTLS only)
    CageWireKtlsClient,
    /// Cage Wire (server-side kTLS only)
    CageWireKtlsServer,
    CageWireRaw,
    CageWireChunked,
    CageWireKtls,
    /// Cage Cable Direct H2
    CageCableH2,
    /// Cage Cable Direct H3
    CageCableH3,
    /// Cage Cable CDN H2 + AEAD
    CageCableCdnH2,
    /// Cage Cable CDN WSS + AEAD
    CageCableCdnWss,
    /// TUIC
    Tuic,
    /// Hysteria2
    Hysteria2,
}

#[cfg(feature = "bench")]
fn bench_seconds(text: &str) -> Result<f64, String> {
    match text.parse::<f64>() {
        Ok(seconds) if (0.2..=60.0).contains(&seconds) => Ok(seconds),
        _ => Err("duration must be between 0.2 and 60 seconds".into()),
    }
}

#[cfg(any(
    feature = "serve",
    feature = "daemon",
    feature = "acme",
    feature = "tun"
))]
#[derive(Args)]
pub struct ConfigArg {
    /// Configuration file path
    #[arg(short = 'c', long = "config", value_name = "CONFIG.json")]
    pub path: PathBuf,
}

#[cfg(any(feature = "serve", feature = "daemon", feature = "tun"))]
#[derive(Subcommand)]
pub enum ConfigCommand {
    /// Validate configuration structure and semantics offline without contacting a daemon
    Validate {
        #[command(flatten)]
        config: ConfigArg,
        /// Output validation result as JSON
        #[arg(long)]
        json: bool,
    },
}

#[cfg(feature = "acme")]
#[derive(Subcommand)]
pub enum Acme {
    /// Initialize ACME account and print required DNS TXT records
    Prepare {
        #[command(flatten)]
        config: ConfigArg,
        /// Certificate name, or inbound:<name> / ingress:<name>
        certificate: String,
        /// EAB credentials file for initial registration (JSON with kid and hmacKey)
        #[arg(long, value_name = "FILE")]
        eab_file: Option<PathBuf>,
        /// Data directory matching the server; defaults to data/ next to the config file
        #[arg(long, env = "CAGE_DATA_DIR", value_name = "DIR")]
        data_dir: Option<PathBuf>,
    },
}

#[cfg(feature = "serve")]
#[derive(Args)]
pub struct Serve {
    /// Node traffic billing multiplier applied to combined upload+download (up to 6 decimal places)
    #[arg(long, default_value_t = 1.0)]
    pub traffic_multiplier: f64,
    /// Configuration file path
    #[arg(short = 'c', long = "config", value_name = "CONFIG.json")]
    pub config: PathBuf,
    /// Data directory for user ledger, ACME certificates, and WARP state; defaults to data/ next to the config file
    #[arg(long, env = "CAGE_DATA_DIR", value_name = "DIR")]
    pub data_dir: Option<PathBuf>,
    /// Capture only the specified application (Windows capture)
    #[cfg(windows)]
    #[arg(long, value_name = "APP.exe")]
    pub app: Option<PathBuf>,
}

/// Resolve the capture backend from effective config; defaults to listeners-only when omitted.
#[cfg(any(feature = "serve", feature = "daemon", feature = "tun"))]
pub fn resolve_backend_kind(configured: Option<&str>) -> Result<BackendKind, String> {
    let default_backend = BackendKind::Listeners;
    match configured.map_or(Some(default_backend), BackendKind::from_name) {
        Some(BackendKind::Listeners) => Ok(BackendKind::Listeners),
        #[cfg(all(target_os = "linux", feature = "ebpf"))]
        Some(BackendKind::Linux) => Ok(BackendKind::Linux),
        #[cfg(all(target_os = "linux", not(feature = "ebpf")))]
        Some(BackendKind::Linux) => Err(engine::feature_disabled("ebpf")),
        #[cfg(all(windows, feature = "netfilter"))]
        Some(BackendKind::Netfilter) => Ok(BackendKind::Netfilter),
        #[cfg(all(windows, not(feature = "netfilter")))]
        Some(BackendKind::Netfilter) => Err(engine::feature_disabled("netfilter")),
        _ => {
            let name = configured.unwrap_or(default_backend.as_str());
            Err(format!("capture backend '{name}' is not supported on this platform"))
        }
    }
}

/// Matches the `backend` field values in configuration.
#[cfg(feature = "serve")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Capture {
    /// Inbound listeners only
    Listeners,
    /// Linux TC eBPF transparent capture
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    Linux,
    /// Windows NetFilter2 transparent capture
    #[cfg(all(windows, feature = "netfilter"))]
    Netfilter,
}

#[cfg(feature = "serve")]
impl Capture {
    pub fn resolve(configured: Option<&str>) -> Result<Self, String> {
        match resolve_backend_kind(configured)? {
            BackendKind::Listeners => Ok(Self::Listeners),
            #[cfg(all(target_os = "linux", feature = "ebpf"))]
            BackendKind::Linux => Ok(Self::Linux),
            #[cfg(all(windows, feature = "netfilter"))]
            BackendKind::Netfilter => Ok(Self::Netfilter),
            other => Err(format!(
                "capture backend '{}' is not supported on this platform",
                other.as_str()
            )),
        }
    }
}

#[cfg(all(
    any(target_os = "linux", target_os = "windows", target_os = "macos"),
    feature = "tun"
))]
#[derive(Args)]
pub struct Tun {
    #[command(flatten)]
    pub config: ConfigArg,
    /// TUN interface name
    #[arg(long, value_name = "IFACE", value_parser = interface_name)]
    pub name: String,
    /// Routing bypass mark (non-zero)
    #[cfg(target_os = "linux")]
    #[arg(long, value_name = "MARK", value_parser = clap::value_parser!(u32).range(1..))]
    pub bypass_mark: u32,
    /// Egress bypass interface name
    #[cfg(any(target_os = "windows", target_os = "macos"))]
    #[arg(long, value_name = "IFACE")]
    pub bypass_interface: String,
}

/// TUN interface names must be 1–15 ASCII alphanumeric, `-`, or `_` characters.
#[cfg(all(
    any(target_os = "linux", target_os = "windows", target_os = "macos"),
    feature = "tun"
))]
fn interface_name(name: &str) -> Result<String, String> {
    if name.is_empty()
        || name.len() > 15
        || name
            .bytes()
            .any(|c| !c.is_ascii_alphanumeric() && c != b'-' && c != b'_')
    {
        return Err("interface name must be 1 to 15 ASCII alphanumeric, '-', or '_' characters".into());
    }
    Ok(name.into())
}

#[cfg(any(feature = "serve", feature = "daemon"))]
#[derive(Subcommand)]
pub enum Test {
    /// Evaluate routing rules for a domain or IP (connects to daemon by default)
    Rule(RuleTest),
    /// Check TLS Encrypted Client Hello (ECH) handshake over TCP
    Ech {
        /// Target domain name
        #[arg(value_name = "DOMAIN")]
        target: String,
        /// Egress network interface for the probe connection
        #[arg(long, value_name = "IFACE")]
        interface: Option<String>,
        /// Explicit target IP and port
        #[arg(long, requires = "ech_config", value_name = "IP:PORT")]
        address: Option<std::net::SocketAddr>,
        /// Explicit Base64-encoded ECHConfigList
        #[arg(long, requires = "address", value_name = "BASE64")]
        ech_config: Option<String>,
        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Measure latency across all configured proxies
    Latency {
        #[command(flatten)]
        config: ConfigArg,
        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Measure latency, jitter, download, and upload speed sequentially per proxy
    Speed {
        #[command(flatten)]
        config: ConfigArg,
        /// Output as JSON
        #[arg(long)]
        json: bool,
        /// Proxy names to test (defaults to all configured outbounds)
        #[arg(value_name = "PROXY")]
        names: Vec<String>,
    },
}

#[cfg(any(feature = "serve", feature = "daemon"))]
#[derive(Args)]
pub struct RuleTest {
    #[arg(value_name = "DOMAIN|IP")]
    pub host: String,
    /// Test offline against a configuration file
    #[cfg(feature = "daemon")]
    #[arg(short = 'c', long = "config", conflicts_with = "endpoint")]
    pub config: Option<PathBuf>,
    /// Test offline against a configuration file
    #[cfg(not(feature = "daemon"))]
    #[arg(short = 'c', long = "config")]
    pub config: PathBuf,
    /// Control endpoint (defaults to CAGE_CONTROL_ENDPOINT or auto-discovery)
    #[cfg(feature = "daemon")]
    #[arg(long, value_name = "ENDPOINT")]
    pub endpoint: Option<String>,
    /// Destination port
    #[arg(long, default_value_t = 443, value_parser = clap::value_parser!(u16).range(1..))]
    pub port: u16,
    /// Use UDP instead of TCP
    #[arg(long)]
    pub udp: bool,
    /// Explicit destination IP for the domain
    #[arg(long = "ip", conflicts_with = "resolve")]
    pub address: Option<std::net::IpAddr>,
    /// Resolve domain via configured DNS and test each resulting IP
    #[arg(long)]
    pub resolve: bool,
    /// Application protocol (tls, quic, http, ssh, socks4, socks5, http-connect)
    #[arg(long, value_parser = parse_app_protocol)]
    pub protocol: Option<flow::AppProtocol>,
    /// Simulated client process name or path
    #[arg(long)]
    pub process: Option<String>,
    /// Output as JSON
    #[arg(long)]
    pub json: bool,
}

#[cfg(any(feature = "serve", feature = "daemon"))]
fn parse_app_protocol(value: &str) -> Result<flow::AppProtocol, String> {
    flow::AppProtocol::ALL
        .into_iter()
        .find(|protocol| protocol.name() == value)
        .ok_or_else(|| {
            "application protocol must be one of: tls, quic, http, ssh, socks4, socks5, http-connect".into()
        })
}

#[cfg(any(feature = "serve", feature = "daemon", feature = "tun"))]
#[derive(Args)]
pub struct Connections {
    /// Control endpoint (defaults to CAGE_CONTROL_ENDPOINT or auto-discovery)
    #[cfg(feature = "daemon")]
    #[arg(long, global = true, value_name = "ENDPOINT")]
    pub endpoint: Option<String>,
    /// Target runtime instance ID (from `connections list`)
    #[cfg_attr(
        feature = "daemon",
        arg(long, global = true, conflicts_with = "endpoint", value_name = "INSTANCE_ID")
    )]
    #[cfg_attr(
        not(feature = "daemon"),
        arg(long, global = true, value_name = "INSTANCE_ID")
    )]
    pub instance: Option<String>,
    #[command(subcommand)]
    pub action: ConnectionsAction,
}

#[cfg(any(feature = "serve", feature = "daemon", feature = "tun"))]
#[derive(Subcommand)]
pub enum ConnectionsAction {
    /// List active and recent connections
    List,
    /// Close one or all connections
    #[command(group(ArgGroup::new("target").required(true)))]
    Close {
        /// Connection ID in `<instanceId>/<connectionNumber>` format
        #[arg(value_name = "INSTANCE/ID", group = "target")]
        id: Option<String>,
        /// Close all connections on the target instance (requires --endpoint or --instance when multiple instances exist)
        #[arg(long, group = "target")]
        all: bool,
    },
}

/// Omitted options fall back to system service defaults.
#[cfg(feature = "daemon")]
#[derive(Args)]
pub struct Daemon {
    /// Check saved service state and cached providers without starting the daemon
    #[arg(long, conflicts_with = "parent_stdio")]
    #[cfg_attr(windows, arg(conflicts_with = "service"))]
    pub preflight: bool,
    /// Configuration file path
    #[arg(short, long, value_name = "CONFIG.json")]
    pub config: Option<PathBuf>,
    /// Runtime state file path
    #[arg(long, value_name = "STATE.json")]
    pub state: Option<PathBuf>,
    /// Local IPC control endpoint
    #[arg(long, value_name = "ENDPOINT")]
    pub endpoint: Option<String>,
    /// Authorized user SID
    #[cfg(windows)]
    #[arg(long, value_name = "SID")]
    pub allowed_sid: Option<String>,
    /// Exit when standard input closes
    #[arg(long)]
    pub parent_stdio: bool,
    /// Run as a Windows Service started by SCM
    #[cfg(windows)]
    #[arg(long)]
    pub service: bool,
}

#[cfg(feature = "daemon")]
#[derive(Args)]
pub struct Ctl {
    /// Control endpoint (defaults to auto-discovering the single running daemon)
    #[arg(long, global = true, env = "CAGE_CONTROL_ENDPOINT", value_name = "ENDPOINT")]
    pub endpoint: Option<String>,
    #[command(subcommand)]
    pub action: CtlAction,
}

#[cfg(feature = "daemon")]
#[derive(Subcommand)]
pub enum CtlAction {
    /// Interactively set or reset the HTTP management password
    SetManagementPassword,
    /// Inspect ACME certificate status or trigger renewal
    #[command(subcommand)]
    Acme(CtlAcme),
    // Raw JSON debug subcommands are intentionally excluded from the public v1 CLI contract.
    #[command(hide = true)]
    Mitm {
        #[arg(long, default_value = "{\"operation\":\"status\"}")]
        request: String,
    },
    #[command(hide = true)]
    RuleUsage {
        #[arg(long, default_value = "{\"operation\":\"read\"}")]
        request: String,
    },
    #[command(hide = true)]
    ApplicationUsage {
        #[arg(long, default_value = "{\"operation\":\"read\"}")]
        request: String,
    },
    #[command(hide = true)]
    DnsQuality {
        #[arg(long, default_value = "{}")]
        query: String,
        #[arg(long)]
        reset: bool,
    },
    #[command(hide = true)]
    DnsRecords {
        #[arg(long, default_value = "{\"kind\":\"list\"}")]
        request: String,
    },
    #[command(hide = true)]
    History {
        #[arg(long, default_value = "{\"kind\":\"list\"}")]
        request: String,
    },
    /// Show daemon status
    Status,
    /// Enable proxying (uses saved configuration if no file is given)
    Start {
        /// Configuration file path
        #[arg(short, long, value_name = "CONFIG.json")]
        config: Option<PathBuf>,
    },
    /// Apply a new configuration
    Apply(ConfigArg),
    /// Validate a configuration against the running daemon
    Validate(ConfigArg),
    /// Disable proxying while keeping the daemon running
    Stop,
    /// Shut down the background daemon
    Shutdown,
}

#[cfg(feature = "daemon")]
#[derive(Subcommand)]
pub enum CtlAcme {
    /// Show current ACME certificate status and HTTP-01 listen address
    Status,
    /// Immediately trigger renewal for all or a specific inbound/domain
    Renew {
        #[arg(long)]
        id: Option<String>,
    },
}

#[cfg(all(target_os = "linux", feature = "ebpf"))]
#[derive(Subcommand)]
pub enum Linux {
    /// Clean up leftover capture resources after an unexpected exit
    Recover,
    // Helper guard process spawned by capture; receives scope over stdin.
    #[command(hide = true)]
    Guard,
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "serve")]
    use super::Capture;

    #[cfg(feature = "serve")]
    #[test]
    fn serve_rejects_removed_alias_and_capture_overrides() {
        use clap::Parser;
        assert!(super::Cli::try_parse_from(["cage", "serve", "-c", "config.json"]).is_ok());
        for legacy in [
            vec!["cage", "run", "-c", "config.json"],
            vec!["cage", "serve", "-c", "config.json", "--no-capture"],
            vec!["cage", "serve", "-c", "config.json", "--capture"],
            vec!["cage", "serve", "-c", "config.json", "--backend", "listeners"],
        ] {
            let err = super::Cli::try_parse_from(&legacy).err().unwrap();
            assert_eq!(err.exit_code(), 2, "{legacy:?}");
        }
    }

    #[cfg(feature = "serve")]
    #[test]
    fn capture_follows_configured_backend() {
        assert_eq!(Capture::resolve(None).unwrap(), Capture::Listeners);
        assert_eq!(
            Capture::resolve(Some("listeners")).unwrap(),
            Capture::Listeners
        );
        assert!(Capture::resolve(Some("unsupported")).is_err());
    }

    #[cfg(any(feature = "serve", feature = "daemon"))]
    #[test]
    fn test_ech_requires_explicit_target() {
        use clap::Parser;
        assert!(super::Cli::try_parse_from(["cage", "test", "ech"]).is_err());
        let cli = super::Cli::try_parse_from(["cage", "test", "ech", "example.com"]).unwrap();
        let super::Command::Test(super::Test::Ech { target, .. }) = cli.command else {
            panic!("expected test ech")
        };
        assert_eq!(target, "example.com");
    }

    #[cfg(feature = "daemon")]
    #[test]
    fn ctl_hides_raw_json_subcommands_and_removes_connections() {
        use clap::{CommandFactory, Parser};
        assert!(super::Cli::try_parse_from(["cage", "ctl", "connections", "list"]).is_err());
        assert!(super::Cli::try_parse_from(["cage", "ctl", "tls-capture"]).is_err());
        assert!(super::Cli::try_parse_from(["cage", "ctl", "mitm"]).is_ok());

        let mut root = super::Cli::command();
        let ctl = root.find_subcommand_mut("ctl").unwrap();
        let help = ctl.render_help().to_string();
        for hidden in [
            "mitm",
            "tls-capture",
            "rule-usage",
            "application-usage",
            "dns-quality",
            "dns-records",
            "history",
            "connections",
        ] {
            assert!(!help.contains(hidden), "unexpected `{hidden}` in ctl help:\n{help}");
        }
        assert!(help.contains("CAGE_CONTROL_ENDPOINT"), "{help}");
    }

    #[cfg(any(feature = "serve", feature = "daemon"))]
    #[test]
    fn test_command_takes_proxy_names() {
        use clap::Parser;
        let cli = super::Cli::try_parse_from([
            "cage",
            "test",
            "speed",
            "-c",
            "config.json",
            "Hong Kong",
            "Tokyo",
            "--json",
        ])
        .unwrap();
        let super::Command::Test(super::Test::Speed { names, json, .. }) = cli.command else {
            panic!("expected test speed")
        };
        assert_eq!(names, ["Hong Kong", "Tokyo"]);
        assert!(json);
        assert!(super::Cli::try_parse_from(["cage", "test", "latency"]).is_err());
    }

    #[cfg(feature = "agent")]
    #[test]
    fn agent_command_parses_control_options() {
        use clap::Parser;
        let cli = super::Cli::try_parse_from([
            "cage",
            "agent",
            "--control-url",
            "https://mast.example.com",
            "--node-token",
            "tok_123",
            "--poll-secs",
            "15",
            "--report-secs",
            "45",
        ])
        .unwrap();
        let super::Command::Agent(args) = cli.command else {
            panic!("expected agent")
        };
        assert_eq!(args.control_url, "https://mast.example.com");
        assert_eq!(args.node_token, "tok_123");
        assert_eq!(args.poll_secs, 15);
        assert_eq!(args.report_secs, 45);
        assert_eq!(args.data_dir, std::path::PathBuf::from("/var/lib/cage"));
    }

    #[test]
    fn definitions_are_consistent() {
        <super::Cli as clap::CommandFactory>::command().debug_assert();
    }
}
