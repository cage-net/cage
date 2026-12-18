//! Rejects targets based on the address families reachable by a proxy outbound: IP targets unreachable by the outbound fail immediately instead of being sent to the proxy server.
//! Domain targets are resolved by the proxy server and are not restricted here.
use crate::TargetFamily;
use outbound::{
    BoxStream, Connected, Connecting, ConnectingWithInfo, Datagrams, Error, Exit, Io, Outbound,
    Target, UdpConnecting,
};
use std::{io, net::IpAddr, sync::Arc};

pub(crate) fn restrict(inner: Arc<dyn Outbound>, family: TargetFamily) -> Arc<dyn Outbound> {
    match family {
        TargetFamily::Dual => inner,
        family => Arc::new(Restricted { inner, family }),
    }
}

fn allowed(family: TargetFamily, target: &Target) -> bool {
    let host = target.host.trim_start_matches('[').trim_end_matches(']');
    host.parse::<IpAddr>().map_or(true, |address| family.allows(address))
}

struct Restricted {
    inner: Arc<dyn Outbound>,
    family: TargetFamily,
}

impl Outbound for Restricted {
    fn connect_tcp<'a>(&'a self, target: &'a Target, exit: Exit) -> Connecting<'a> {
        Box::pin(async move { Ok(self.connect_tcp_with_info(target, exit).await?.io) })
    }

    fn connect_tcp_with_info<'a>(
        &'a self,
        target: &'a Target,
        exit: Exit,
    ) -> ConnectingWithInfo<'a, BoxStream> {
        Box::pin(async move {
            if !allowed(self.family, target) {
                return Err(Error::Unsupported);
            }
            self.inner.connect_tcp_with_info(target, exit).await
        })
    }

    fn connect_tcp_with_initial<'a>(
        &'a self,
        target: &'a Target,
        exit: Exit,
        initial: &'a [u8],
    ) -> ConnectingWithInfo<'a, BoxStream> {
        Box::pin(async move {
            if !allowed(self.family, target) {
                return Err(Error::Unsupported);
            }
            self.inner.connect_tcp_with_initial(target, exit, initial).await
        })
    }

    fn connect_udp_target<'a>(
        &'a self, target: &'a Target, exit: Exit,
    ) -> ConnectingWithInfo<'a, Box<dyn Datagrams>> {
        Box::pin(async move {
            if !allowed(self.family, target) {
                return Err(Error::Unsupported);
            }
            self.inner.connect_udp_target(target, exit).await
        })
    }

    fn udp_session<'a>(&'a self, exit: Exit) -> UdpConnecting<'a> {
        Box::pin(async move { Ok(self.udp_session_with_info(exit).await?.io) })
    }

    fn udp_session_with_info<'a>(
        &'a self,
        exit: Exit,
    ) -> ConnectingWithInfo<'a, Box<dyn Datagrams>> {
        Box::pin(async move {
            let Connected { io, info } = self.inner.udp_session_with_info(exit).await?;
            Ok(Connected {
                io: Box::new(RestrictedDatagrams {
                    inner: io,
                    family: self.family,
                }) as Box<dyn Datagrams>,
                info,
            })
        })
    }

    fn notify_network_change<'a>(
        &'a self,
        exit: Exit,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>> {
        self.inner.notify_network_change(exit)
    }
}

struct RestrictedDatagrams {
    inner: Box<dyn Datagrams>,
    family: TargetFamily,
}

impl Datagrams for RestrictedDatagrams {
    fn supports_half_close(&self) -> bool {
        self.inner.supports_half_close()
    }
    fn shutdown_send(&self) -> Io<'_, ()> {
        self.inner.shutdown_send()
    }

    /// Unreachable targets fail the session immediately so the application switches to another address instead of waiting for a timeout.
    fn send_to<'a>(&'a self, target: &'a Target, payload: &'a [u8]) -> Io<'a, ()> {
        if !allowed(self.family, target) {
            let family = if self.family == TargetFamily::Ipv4 { "IPv6" } else { "IPv4" };
            return Box::pin(async move {
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("Proxy does not support {family} targets"),
                ))
            });
        }
        self.inner.send_to(target, payload)
    }

    fn recv_from(&self) -> Io<'_, (Target, Vec<u8>)> {
        self.inner.recv_from()
    }

    fn mtu(&self) -> Option<usize> {
        self.inner.mtu()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(host: &str) -> Target {
        Target {
            host: host.into(),
            port: 443,
        }
    }

    #[test]
    fn only_address_targets_of_the_unavailable_family_are_refused() {
        for (family, host, expected) in [
            (TargetFamily::Ipv4, "1.1.1.1", true),
            (TargetFamily::Ipv4, "2606:4700::1111", false),
            (TargetFamily::Ipv4, "[2606:4700::1111]", false),
            (TargetFamily::Ipv4, "::ffff:1.1.1.1", true),
            (TargetFamily::Ipv4, "example.com", true),
            (TargetFamily::Ipv6, "1.1.1.1", false),
            (TargetFamily::Ipv6, "2606:4700::1111", true),
            (TargetFamily::Ipv6, "example.com", true),
        ] {
            assert_eq!(allowed(family, &target(host)), expected, "{family:?} {host}");
        }
    }
}
