use crate::{
    ProxyConfig,
    diagnostics::{Params, Report, Sample, Tool},
};
use std::{net::SocketAddr, time::Duration};

pub(crate) async fn run(
    config: Option<&ProxyConfig>,
    params: &Params,
    report: &mut Report,
    progress: &impl Fn(&Report),
) {
    let exit = config
        .ok_or_else(|| "Please save a proxy configuration first".to_owned())
        .and_then(|config| {
            let effective = config.effective()?;
            let mut exit = effective.dns_exit()?;
            exit.dscp = (effective.bypass_dscp != 0).then_some(effective.bypass_dscp);
            Ok(exit)
        });
    let exit = match exit {
        Ok(exit) => exit,
        Err(message) => {
            let mut sample = Sample::new(1);
            sample.error_kind = Some("exitUnavailable".into());
            sample.error = Some(message.into());
            report.samples.push(sample);
            return;
        }
    };
    let server = SocketAddr::new(
        report.selected_ip.expect("resolved server"),
        params.port.unwrap_or(stun::DEFAULT_PORT),
    );
    report.stage = "stunBinding".into();
    progress(report);
    let options = stun::Options {
        mode: if params.tool == Tool::Nat {
            stun::Mode::Nat
        } else {
            stun::Mode::Binding
        },
        timeout: Duration::from_millis(params.timeout_ms),
        attempts: params.attempts,
    };
    let result = stun::run(
        server,
        options,
        || outbound::bind_udp(exit, server.is_ipv6()),
        |snapshot| {
            report.stage = match snapshot.probes.last().map(|p| p.step) {
                Some(
                    stun::Step::ChangeIpAndPort
                    | stun::Step::ChangePort
                    | stun::Step::VerifyChangeIpAndPort
                    | stun::Step::VerifyChangePort,
                ) => "natFiltering",
                Some(
                    stun::Step::MappingAlternateIp
                    | stun::Step::MappingAlternatePort
                    | stun::Step::MappingPrimaryAlternatePort,
                ) => "natMapping",
                _ => "stunBinding",
            }
            .into();
            report.stun = Some(snapshot.clone());
            progress(report);
        },
    )
    .await;
    report.stun = Some(result);
}
