//! Persists resources created by this module; verifies TC program IDs and exact route predicates on recovery.
use crate::routing::command;
use serde::{Deserialize, Serialize};
use std::{
    fs::{File, OpenOptions},
    io::Write,
    os::{
        fd::AsFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::PathBuf,
    sync::{Mutex, OnceLock},
};

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
enum Entry {
    Tc {
        index: u32,
        priority: u32,
        egress: bool,
        program: u32,
    },
    Route {
        program: String,
        args: Vec<String>,
    },
}
struct Journal {
    path: PathBuf,
    entries: Vec<Entry>,
}
static JOURNAL: OnceLock<Mutex<Journal>> = OnceLock::new();

impl Journal {
    fn save(&self) -> Result<(), String> {
        let temporary = self
            .path
            .with_extension(format!("{}.tmp", std::process::id()));
        let result = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&temporary)
                .map_err(|e| e.to_string())?;
            file.write_all(&serde_json::to_vec(&self.entries).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
            file.sync_all().map_err(|e| e.to_string())?;
            std::fs::rename(&temporary, &self.path).map_err(|e| e.to_string())?;
            File::open("/run")
                .and_then(|file| file.sync_all())
                .map_err(|e| e.to_string())
        })();
        let _ = std::fs::remove_file(temporary);
        result
    }
}

pub(crate) fn initialize() -> Result<(), String> {
    let namespace = std::fs::metadata("/proc/self/ns/net")
        .map_err(|e| e.to_string())?
        .ino();
    let path = PathBuf::from(format!("/run/cage-linux-{namespace}.json"));
    let entries = match std::fs::symlink_metadata(&path) {
        Ok(metadata) => {
            if !metadata.is_file()
                || metadata.uid() != 0
                || metadata.mode() & 0o077 != 0
                || metadata.len() > 1024 * 1024
            {
                return Err("invalid capture recovery journal permissions".into());
            }
            serde_json::from_slice::<Vec<Entry>>(&std::fs::read(&path).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e.to_string()),
    };
    let mut pending = Vec::new();
    let mut errors = Vec::new();
    let mut entries: Vec<_> = entries.into_iter().rev().collect();
    entries.sort_by_key(|entry| !matches!(entry, Entry::Tc { .. }));
    for entry in entries {
        if let Err(error) = undo(&entry) {
            pending.push(entry);
            errors.push(error);
        }
    }
    pending.reverse();
    let journal = Journal {
        path,
        entries: pending,
    };
    journal.save()?;
    if !errors.is_empty() {
        return Err(errors.join("; "));
    }
    JOURNAL
        .set(Mutex::new(journal))
        .map_err(|_| "capture recovery already initialized".into())
}

pub(crate) fn clear() -> Result<(), String> {
    if let Some(journal) = JOURNAL.get() {
        let mut journal = journal.lock().unwrap();
        journal.entries.clear();
        journal.save()?;
    }
    Ok(())
}
fn record(entry: Entry) -> Result<(), String> {
    if let Some(journal) = JOURNAL.get() {
        let mut journal = journal.lock().unwrap();
        journal.entries.push(entry);
        journal.save()?;
    }
    Ok(())
}
pub(crate) fn record_tc(
    index: u32,
    priority: u32,
    egress: bool,
    program: u32,
) -> Result<(), String> {
    record(Entry::Tc {
        index,
        priority,
        egress,
        program,
    })
}
pub(crate) fn record_route(program: &str, args: &[String]) -> Result<(), String> {
    record(Entry::Route {
        program: program.into(),
        args: args.into(),
    })
}

fn number(value: &serde_json::Value) -> Option<u64> {
    value
        .as_u64()
        .or_else(|| value.as_str()?.parse().ok())
        .or_else(|| u64::from_str_radix(value.as_str()?.strip_prefix("0x")?, 16).ok())
}
fn undo(entry: &Entry) -> Result<(), String> {
    match entry {
        Entry::Tc {
            index,
            priority,
            egress,
            program,
        } => {
            let interfaces = crate::metadata::interfaces()?;
            let Some(interface) = interfaces
                .iter()
                .find(|interface| interface.index == *index)
            else {
                return Ok(());
            };
            // TC query returns EINVAL when no filter chain exists; check first whether this
            // priority is still present and treat only truly missing resources as recovered,
            // propagating all other query errors.
            let filters: serde_json::Value = serde_json::from_str(&command(
                "tc",
                &[
                    "-j".into(),
                    "filter".into(),
                    "show".into(),
                    "dev".into(),
                    interface.name.clone(),
                    if *egress { "egress" } else { "ingress" }.into(),
                ],
                None,
            )?)
            .map_err(|e| e.to_string())?;
            if !filters.as_array().is_some_and(|filters| {
                filters.iter().any(|filter| {
                    filter["kind"] == "bpf" && number(&filter["pref"]) == Some(u64::from(*priority))
                })
            }) {
                return Ok(());
            }
            let file = File::open("/dev/null").map_err(|e| e.to_string())?;
            let mut hook = libbpf_rs::TcHook::new(file.as_fd());
            hook.ifindex(*index as i32)
                .priority(*priority)
                .handle(1)
                .attach_point(if *egress {
                    libbpf_rs::TC_EGRESS
                } else {
                    libbpf_rs::TC_INGRESS
                });
            match hook.query() {
                Ok(current) if current == *program => hook.detach().map_err(|e| e.to_string()),
                Ok(_) => Ok(()), // Keep the current program if the original slot was replaced.
                Err(e) if e.kind() == libbpf_rs::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(format!("failed to verify leftover TC capture hook: {e}")),
            }
        }
        Entry::Route { program, args } => {
            if program == "nft"
                && args.len() == 4
                && args[..3] == ["delete", "table", "inet"]
                && args[3].starts_with("cage_ebpf_")
                && args[3][13..].bytes().all(|c| c.is_ascii_digit())
            {
                let tables: serde_json::Value = serde_json::from_str(&command(
                    "nft",
                    &["-j".into(), "list".into(), "tables".into()],
                    None,
                )?)
                .map_err(|e| e.to_string())?;
                if tables["nftables"].as_array().is_some_and(|tables| {
                    tables.iter().any(|item| {
                        item["table"]["family"] == "inet" && item["table"]["name"] == args[3]
                    })
                }) {
                    command(program, args, None)?;
                }
                return Ok(());
            }
            if program != "ip" || !matches!(args.first().map(String::as_str), Some("-4" | "-6")) {
                return Err("invalid capture recovery command".into());
            }
            let family = args[0].clone();
            let matches = if args.len() == 9
                && args[1..4] == ["rule", "del", "priority"]
                && args[5] == "fwmark"
                && args[7] == "lookup"
            {
                let values: serde_json::Value = serde_json::from_str(&command(
                    "ip",
                    &[
                        family,
                        "-N".into(),
                        "-j".into(),
                        "rule".into(),
                        "show".into(),
                    ],
                    None,
                )?)
                .map_err(|e| e.to_string())?;
                values.as_array().is_some_and(|values| {
                    values.iter().any(|value| {
                        number(&value["priority"]) == args[4].parse().ok()
                            && number(&value["fwmark"]) == args[6].parse().ok()
                            && number(&value["table"]) == args[8].parse().ok()
                    })
                })
            } else if args.len() == 9
                && args[1..4] == ["route", "del", "local"]
                && args[5..8] == ["dev", "lo", "table"]
            {
                let values: serde_json::Value = serde_json::from_str(&command(
                    "ip",
                    &[
                        family,
                        "-N".into(),
                        "-j".into(),
                        "route".into(),
                        "show".into(),
                        "table".into(),
                        "all".into(),
                    ],
                    None,
                )?)
                .map_err(|e| e.to_string())?;
                values.as_array().is_some_and(|values| {
                    values.iter().any(|value| {
                        number(&value["table"]) == args[8].parse().ok()
                            && (value["type"] == "local" || number(&value["type"]) == Some(2))
                            && value["dev"] == "lo"
                            && (value["dst"] == args[4] || value["dst"] == "default")
                    })
                })
            } else {
                return Err("invalid capture recovery command".into());
            };
            if matches {
                command(program, args, None)?;
            }
            Ok(())
        }
    }
}
