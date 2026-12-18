use crate::config::ResolvedConfig;
use std::{
    io::Write,
    process::{Command, Stdio},
};

pub(crate) fn command(
    program: &str,
    args: &[String],
    input: Option<&str>,
) -> Result<String, String> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|error| format!("failed to execute {program}: {error}"))?;
    if let Some(input) = input {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .map_err(|error| error.to_string())?;
    }
    let output = child
        .wait_with_output()
        .map_err(|error| error.to_string())?;
    if !output.status.success() {
        return Err(format!(
            "{program} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn args(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).into()).collect()
}

fn numeric(value: &serde_json::Value) -> Option<u64> {
    value.as_u64().or_else(|| value.as_str()?.parse().ok())
}

fn table_name() -> String {
    format!("cage_ebpf_{}", std::process::id())
}

fn fragment_rules(config: &ResolvedConfig) -> String {
    let name = table_name();
    let mark = config.settings.capture_mark.to_string();
    let fragment_mark = config.settings.capture_mark | 0x80000000;
    let ports = if config.settings.ports.is_empty() {
        String::new()
    } else {
        format!(
            " th dport {{ {} }}",
            config
                .settings
                .ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    let mut rules = String::new();
    // TC cannot inspect ports on non-initial fragments; bypass DHCP after reassembly before TPROXY and user rules.
    for (family, client, server) in [("ipv4", 68, 67), ("ipv6", 546, 547)] {
        for (source, destination) in [(client, server), (server, client), (server, server)] {
            rules.push_str(&format!("add rule inet {name} fragments meta mark {fragment_mark} meta nfproto {family} udp sport {source} udp dport {destination} meta mark set 0 return\n"));
        }
    }
    if !config.bypass_ports.is_empty() {
        let bypass_ports = config
            .bypass_ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        rules.push_str(&format!("add rule inet {name} fragments meta mark {fragment_mark} meta l4proto {{ tcp, udp }} th dport {{ {bypass_ports} }} meta mark set 0 return\n"));
    }
    for address in [config.ipv4, config.ipv6].into_iter().flatten() {
        let family = if address.is_ipv4() { "ip" } else { "ip6" };
        let target = if address.ip().is_unspecified() {
            if address.is_ipv4() {
                format!("127.0.0.1:{}", address.port())
            } else {
                format!("[::1]:{}", address.port())
            }
        } else {
            address.to_string()
        };
        rules.push_str(&format!("add rule inet {name} fragments meta mark {fragment_mark} meta nfproto {} meta l4proto {{ tcp, udp }}{ports} counter meta mark set {mark} tproxy {family} to {target} accept\n", if address.is_ipv4() { "ipv4" } else { "ipv6" }));
    }
    // Restore normal routing for reassembled fragments outside the captured port or protocol scope.
    rules.push_str(&format!(
        "add rule inet {name} fragments meta mark {fragment_mark} meta mark set 0\n"
    ));
    rules
}

pub(crate) struct Routing {
    undo: Vec<(&'static str, Vec<String>)>,
}

impl Routing {
    pub(crate) fn start(config: &ResolvedConfig) -> Result<Self, String> {
        let mut routing = Self { undo: Vec::new() };
        let table = config.settings.route_table.to_string();
        let priority = config.settings.rule_priority.to_string();
        let mark = config.settings.capture_mark.to_string();
        let families: Vec<_> = [
            ("-4", "0.0.0.0/0", config.ipv4.is_some()),
            ("-6", "::/0", config.ipv6.is_some()),
        ]
        .into_iter()
        .filter(|(_, _, enabled)| *enabled)
        .collect();
        // Check all address families before making changes; refuse to reuse an existing route table or priority.
        for (family, _, _) in &families {
            let rules: serde_json::Value = serde_json::from_str(&command(
                "ip",
                &args(&[family, "-N", "-j", "rule", "show"]),
                None,
            )?)
            .map_err(|error| error.to_string())?;
            if rules.as_array().unwrap().iter().any(|rule| {
                numeric(&rule["priority"]) == Some(config.settings.rule_priority as u64)
            }) {
                return Err(format!("policy routing priority {priority} is already in use"));
            }
            let routes: serde_json::Value = serde_json::from_str(&command(
                "ip",
                &args(&[family, "-N", "-j", "route", "show", "table", "all"]),
                None,
            )?)
            .map_err(|error| error.to_string())?;
            if routes
                .as_array()
                .unwrap()
                .iter()
                .any(|route| numeric(&route["table"]) == Some(config.settings.route_table as u64))
                || rules
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|rule| numeric(&rule["table"]) == Some(config.settings.route_table as u64))
            {
                return Err(format!("policy routing table {table} is already in use"));
            }
        }
        for (family, destination, _) in families {
            command(
                "ip",
                &args(&[
                    family,
                    "route",
                    "add",
                    "local",
                    destination,
                    "dev",
                    "lo",
                    "table",
                    &table,
                ]),
                None,
            )?;
            routing.undo.push((
                "ip",
                args(&[
                    family,
                    "route",
                    "del",
                    "local",
                    destination,
                    "dev",
                    "lo",
                    "table",
                    &table,
                ]),
            ));
            {
                let (program, args) = routing.undo.last().unwrap();
                crate::recovery::record_route(program, args)?;
            }
            command(
                "ip",
                &args(&[
                    family, "rule", "add", "priority", &priority, "fwmark", &mark, "lookup", &table,
                ]),
                None,
            )?;
            routing.undo.push((
                "ip",
                args(&[
                    family, "rule", "del", "priority", &priority, "fwmark", &mark, "lookup", &table,
                ]),
            ));
            {
                let (program, args) = routing.undo.last().unwrap();
                crate::recovery::record_route(program, args)?;
            }
        }
        let name = table_name();
        let rules = format!(
            "create table inet {name}\nadd chain inet {name} fragments {{ type filter hook prerouting priority mangle; policy accept; }}\n{}",
            fragment_rules(config)
        );
        // Single nft transaction; the TPROXY expression also enables IP fragment reassembly.
        command("nft", &args(&["-f", "-"]), Some(&rules))?;
        routing
            .undo
            .push(("nft", args(&["delete", "table", "inet", &name])));
        {
            let (program, args) = routing.undo.last().unwrap();
            crate::recovery::record_route(program, args)?;
        }
        Ok(routing)
    }

    /// Rewrite fragment rules in a single transaction when bypass ports change.
    pub(crate) fn update(&self, config: &ResolvedConfig) -> Result<(), String> {
        let name = table_name();
        let rules = format!("flush chain inet {name} fragments\n{}", fragment_rules(config));
        command("nft", &args(&["-f", "-"]), Some(&rules)).map(drop)
    }

    pub(crate) fn cleanup(&mut self) -> Vec<String> {
        let mut errors = Vec::new();
        while let Some((program, args)) = self.undo.pop() {
            if let Err(error) = command(program, &args, None) {
                errors.push(error);
            }
        }
        errors
    }
}

impl Drop for Routing {
    fn drop(&mut self) {
        for error in self.cleanup() {
            eprintln!("{error}");
        }
    }
}
