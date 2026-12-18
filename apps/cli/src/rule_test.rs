use crate::cli;
use engine::rule_test::Request;
use flow::Transport;
#[cfg(feature = "daemon")]
use runtime_api::{
    Action, RuntimeClient,
    rule_test::{Report, Source},
};
use std::fmt::Write;

#[cfg(not(feature = "daemon"))]
#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct Report {
    source: Source,
    revision: Option<u64>,
    #[serde(flatten)]
    report: engine::rule_test::Report,
}

#[cfg(not(feature = "daemon"))]
#[derive(Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
enum Source {
    File,
}

pub async fn run(args: cli::RuleTest) -> Result<(), String> {
    let request = Request {
        host: args.host,
        port: args.port,
        transport: if args.udp {
            Transport::Udp
        } else {
            Transport::Tcp
        },
        address: args.address,
        resolve: args.resolve,
        protocol: args.protocol,
        process: args.process,
    };
    request.validate()?;
    #[cfg(feature = "daemon")]
    let report = if let Some(path) = args.config {
        run_offline(&path, request).await?
    } else {
        tokio::task::spawn_blocking(move || {
            let client = RuntimeClient::resolve(args.endpoint).map_err(|e| e.to_string())?;
            if !client
                .status()
                .map_err(|e| e.to_string())?
                .capabilities
                .iter()
                .any(|c| c == "ruleTest")
            {
                return Err(
                    "running daemon does not support rule testing; please update the daemon".into(),
                );
            }
            let response = client
                .call(Action::RuleTest { request })
                .map_err(|e| e.to_string())?;
            serde_json::from_str::<Report>(
                response
                    .answer
                    .as_deref()
                    .ok_or("daemon returned no rule test report")?,
            )
            .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| e.to_string())??
    };
    #[cfg(not(feature = "daemon"))]
    let report = run_offline(&args.config, request).await?;
    if args.json {
        println!(
            "{}",
            serde_json::to_string(&report).map_err(|e| e.to_string())?
        );
    } else {
        print!("{}", render(&report));
    }
    Ok(())
}

async fn run_offline(path: &std::path::Path, request: Request) -> Result<Report, String> {
    geo::set_data_directory(crate::default_data_dir(path).join("geo"));
    let config: engine::ProxyConfig =
        serde_json::from_slice(&std::fs::read(path).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
    let exit = if request.resolve {
        config.dns_exit()?
    } else {
        outbound::Exit::default()
    };
    let engine = engine::Engine::new(&config)?;
    Ok(Report {
        source: Source::File,
        revision: None,
        report: engine.test_rule(request, exit).await?,
    })
}

fn render(report: &Report) -> String {
    let mut out = String::new();
    let request = &report.report.request;
    let host = if request.host.contains(':') {
        format!("[{}]", request.host)
    } else {
        request.host.clone()
    };
    let _ = writeln!(
        out,
        "{host}:{} · {}",
        request.port,
        if request.transport == Transport::Tcp {
            "TCP"
        } else {
            "UDP"
        }
    );
    let source = match report.source {
        #[cfg(feature = "daemon")]
        Source::Running => "running backend",
        #[cfg(feature = "daemon")]
        Source::Saved => "saved configuration (proxy stopped)",
        Source::File => "configuration file",
    };
    let _ = write!(out, "├─ Source: {source}");
    if let Some(revision) = report.revision {
        let _ = write!(out, " · revision {revision}");
    }
    out.push('\n');
    if let Some(protocol) = request.protocol {
        let _ = writeln!(out, "├─ Protocol: {}", protocol.name());
    }
    if let Some(process) = &request.process {
        let _ = writeln!(out, "├─ Process: {process}");
    }
    for result in &report.report.results {
        let _ = writeln!(
            out,
            "├─ {}{}",
            result
                .address
                .map_or_else(|| "No destination IP supplied".into(), |ip| ip.to_string()),
            if result.certain {
                ""
            } else {
                " · conditional"
            }
        );
        if !result.missing.is_empty() {
            let _ = writeln!(out, "│  ├─ Missing: {}", result.missing.join(", "));
        }
        for assignment in &result.tag_assignments {
            let label = if assignment.certain {
                "Tag"
            } else {
                "Possible tag"
            };
            let value = serde_json::to_string(&assignment.value).unwrap_or_default();
            let _ = writeln!(
                out,
                "│  ├─ {label}: {}={value} · {}",
                assignment.key, assignment.rule
            );
        }
        for (index, matched) in result.matches.iter().enumerate() {
            let branch = if index + 1 == result.matches.len() {
                "└"
            } else {
                "├"
            };
            let label = if result.certain {
                "Rule"
            } else {
                "Possible rule"
            };
            let rule = matched.rule.as_deref().unwrap_or("default");
            let mut route = matched.target.clone();
            if let Some(outbound) = &matched.outbound {
                if outbound != &route {
                    let _ = write!(route, " → {outbound}");
                }
            }
            if matched.route == "blocked" && matched.target != "REJECT" {
                route.push_str(" (blocked)");
            }
            if matched.route == "direct" && matched.target.eq_ignore_ascii_case("PASS") {
                route.push_str(" → DIRECT");
            }
            let continuation = if index + 1 == result.matches.len() {
                " "
            } else {
                "│"
            };
            let _ = writeln!(
                out,
                "│  {branch}─ {label}: {rule}\n│  {continuation}  └─ Route: {route}"
            );
        }
    }
    for (index, warning) in report.report.warnings.iter().enumerate() {
        let branch = if index + 1 == report.report.warnings.len() {
            "└"
        } else {
            "├"
        };
        let _ = writeln!(out, "{branch}─ Note: {warning}");
    }
    out
}
