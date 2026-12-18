//! CLI argument definitions for `desktop ctl`; aligned with `cage ctl` plus network-extension-specific commands.
use clap::{ArgGroup, Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "ctl", bin_name = "desktop ctl", about = "Network extension control")]
pub struct Ctl {
    #[command(subcommand)]
    pub action: Action,
}

#[derive(Subcommand)]
pub enum Action {
    // The raw JSON debugging subcommands below are excluded from the public v1 stability contract.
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
    /// Activate the network extension without enabling the proxy
    Activate,
    /// Runtime status
    Status,
    /// Saved configuration
    Config,
    /// Capture mode; reads the current mode when omitted
    Mode {
        #[arg(value_parser = ["transparent", "vpn"])]
        mode: Option<String>,
    },
    /// Enable the proxy; reuses the saved configuration if omitted
    Start {
        /// Configuration file
        #[arg(short, long, value_name = "config.json")]
        config: Option<PathBuf>,
    },
    /// Apply configuration
    Apply {
        /// Configuration file
        #[arg(short, long, value_name = "config.json")]
        config: PathBuf,
    },
    /// Validate configuration
    Validate {
        /// Configuration file
        #[arg(short, long, value_name = "config.json")]
        config: PathBuf,
    },
    /// Disable the proxy while keeping the background service running
    Stop,
    /// Stop the background service while preserving the proxy toggle state
    Shutdown,
    /// Start the background service and restore the proxy according to the saved toggle state
    Restore,
    /// Connection management
    #[command(subcommand)]
    Connections(Connections),
}

#[derive(Subcommand)]
pub enum Connections {
    /// List connections
    List,
    /// Connection statistics
    Stats,
    /// Close connection(s)
    #[command(group(ArgGroup::new("target").required(true)))]
    Close {
        #[arg(value_name = "connection-id", group = "target")]
        id: Option<String>,
        /// Close all connections
        #[arg(long, group = "target")]
        all: bool,
    },
}

#[cfg(test)]
mod tests {
    #[test]
    fn definitions_are_consistent() {
        <super::Ctl as clap::CommandFactory>::command().debug_assert();
    }
}
