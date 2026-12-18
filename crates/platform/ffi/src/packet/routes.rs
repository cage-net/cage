//! Computes and exports capture routes, exclusion routes, and virtual DNS addresses for native VPNs.
use engine::{Engine, ProxyConfig};
use flow::Transport;
use std::ffi::c_void;

/// Computes IPv4/IPv6 capture ranges and native exclusion ranges from Core's normalized `bypassCidr`.
fn routes_json(config: &str, routes: &str) -> Option<String> {
    #[derive(serde::Deserialize)]
    struct Route {
        address: std::net::IpAddr,
        prefix: u8,
    }
    let config: ProxyConfig = serde_json::from_str(config).ok()?;
    let engine = Engine::new(&config).ok()?;
    engine
        .application_filter()
        .validate_backend(engine::BackendKind::Packet)
        .ok()?;
    let routes: Vec<Route> = serde_json::from_str(routes).ok()?;
    if routes.is_empty() {
        return None;
    }
    let included = routes
        .into_iter()
        .map(|route| ipnet::IpNet::new(route.address, route.prefix).map(|net| net.trunc()))
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    let included = ipnet::IpNet::aggregate(&included);
    // The intersection of two CIDRs is either empty or the more specific prefix.
    let intersect = |other: &[ipnet::IpNet]| {
        let nets = included
            .iter()
            .flat_map(|net| {
                other.iter().filter_map(move |candidate| {
                    if net.contains(candidate) {
                        Some(*candidate)
                    } else if candidate.contains(net) {
                        Some(*net)
                    } else {
                        None
                    }
                })
            })
            .collect::<Vec<_>>();
        ipnet::IpNet::aggregate(&nets)
    };
    let capture = [engine.capture_cidr(false), engine.capture_cidr(true)].concat();
    let inclusions = intersect(&capture)
        .into_iter()
        .flat_map(|net| {
            // A /0 route competes on metric with the physical default route; split into two /1s to ensure full capture.
            if let ipnet::IpNet::V4(v4) = net {
                if v4.prefix_len() == 0 {
                    return vec!["0.0.0.0/1".parse().unwrap(), "128.0.0.0/1".parse().unwrap()];
                }
            }
            vec![net]
        })
        .collect();
    // Only add exclusion routes for bypass targets inside the original capture range; leave other destinations unchanged.
    let exclusions = intersect(engine.bypass_cidr());
    let serialize = |nets: Vec<ipnet::IpNet>| {
        nets.into_iter().map(|net| {
            let bytes = match net.network() {
                std::net::IpAddr::V4(ip) => ip.octets().to_vec(),
                std::net::IpAddr::V6(ip) => ip.octets().to_vec(),
            };
            serde_json::json!({"address":net.network().to_string(), "prefix":net.prefix_len(), "bytes":bytes})
        }).collect::<Vec<_>>()
    };
    serde_json::to_string(&serde_json::json!({"inclusions":serialize(inclusions), "exclusions":serialize(exclusions)})).ok()
}

const DNS_V4: &str = "198.18.0.1";
const DNS_V6: &str = "fd00:6361:6765:1::1";

pub(super) fn tunnel_routes(engine: &Engine, ios: bool) -> serde_json::Value {
    fn subtract(net: ipnet::IpNet, host: ipnet::IpNet, result: &mut Vec<ipnet::IpNet>) {
        if host.contains(&net) {
            return;
        }
        if !net.contains(&host) {
            result.push(net);
            return;
        }
        let children: Vec<_> = match net {
            ipnet::IpNet::V4(net) => net
                .subnets(net.prefix_len() + 1)
                .unwrap()
                .map(ipnet::IpNet::V4)
                .collect(),
            ipnet::IpNet::V6(net) => net
                .subnets(net.prefix_len() + 1)
                .unwrap()
                .map(ipnet::IpNet::V6)
                .collect(),
        };
        for child in children {
            subtract(child, host, result);
        }
    }
    // Core only answers virtual DNS addresses when port 53 DNS capture is enabled.
    let dns = engine.dns().is_some_and(|dns| {
        dns.hijacks(Transport::Udp, 53) || dns.hijacks(Transport::Tcp, 53)
    });
    let hosts: Vec<ipnet::IpNet> = if dns {
        vec![
            format!("{DNS_V4}/32").parse().unwrap(),
            format!("{DNS_V6}/128").parse().unwrap(),
        ]
    } else {
        vec![]
    };
    let mut included = Vec::new();
    for (ipv6, root) in [(false, "0.0.0.0/0"), (true, "::/0")] {
        let root = root.parse::<ipnet::IpNet>().unwrap();
        if ios && !engine.bypass_cidr().contains(&root) {
            // Network Extension recognizes the default route and applies exclusions itself.
            included.push(root);
        } else {
            included.extend(engine.capture_cidr(ipv6));
        }
    }
    // Virtual DNS addresses must reach Core even if they fall inside a bypassed CIDR.
    included.extend(hosts.iter().copied());
    let mut excluded = engine.bypass_cidr().to_vec();
    for host in hosts {
        let mut next = Vec::new();
        for net in excluded {
            subtract(net, host, &mut next);
        }
        excluded = next;
    }
    let render = |nets: Vec<ipnet::IpNet>| {
        ipnet::IpNet::aggregate(&nets).into_iter().map(|net| {
            serde_json::json!({"address": net.network().to_string(), "prefix": net.prefix_len(), "ipv6": matches!(net, ipnet::IpNet::V6(_))})
        }).collect::<Vec<_>>()
    };
    serde_json::json!({"inclusions": render(included), "exclusions": render(excluded), "dns": if dns { vec![DNS_V4, DNS_V6] } else { vec![] }})
}

/// Dual-stack capture plan with virtual DNS addresses subtracted from exclusions. Free the returned string with `free_string`.
///
/// # Safety
/// `engine` must point to a valid engine.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn packet_tunnel_routes(engine: *const c_void) -> *mut std::ffi::c_char {
    if engine.is_null() {
        return std::ptr::null_mut();
    }
    let engine = unsafe { &*engine.cast::<Engine>() };
    std::ffi::CString::new(tunnel_routes(engine, cfg!(target_os = "ios")).to_string())
        .map_or(std::ptr::null_mut(), std::ffi::CString::into_raw)
}

/// Returns the route plan as JSON (free with `free_string`), or null if the configuration is invalid.
///
/// # Safety
/// `config` and `routes` must be readable for their given byte lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn packet_routes_json(
    config: *const u8,
    config_length: usize,
    routes: *const u8,
    routes_length: usize,
) -> *mut std::ffi::c_char {
    crate::utf8(config, config_length)
        .zip(crate::utf8(routes, routes_length))
        .and_then(|(config, routes)| routes_json(&config, &routes))
        .and_then(|json| std::ffi::CString::new(json).ok())
        .map_or(std::ptr::null_mut(), std::ffi::CString::into_raw)
}

#[cfg(target_os = "android")]
pub(super) fn android_tunnel_plan(engine: &Engine) -> serde_json::Value {
    let mut plan = tunnel_routes(engine, false);
    plan["applicationFilter"] = serde_json::to_value(engine.application_filter()).unwrap();
    plan
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tunnel_routes_keep_dns_inside_bypassed_ipv4_and_ipv6() {
        let config = serde_json::from_value::<ProxyConfig>(serde_json::json!({"dns":{"hijack":["udp:53","tcp:53"],"upstreams":[{"name":"test","type":"udp","server":"127.0.0.1"}]},"capture":{"bypass":{"cidrs":["0.0.0.0/0","::/0"]}}})).unwrap();
        let plan = tunnel_routes(&Engine::new(&config).unwrap(), true);
        let nets = |key: &str| {
            plan[key]
                .as_array()
                .unwrap()
                .iter()
                .map(|route| {
                    format!("{}/{}", route["address"].as_str().unwrap(), route["prefix"])
                        .parse::<ipnet::IpNet>()
                        .unwrap()
                })
                .collect::<Vec<_>>()
        };
        let included = nets("inclusions");
        let excluded = nets("exclusions");
        for dns in [DNS_V4, DNS_V6] {
            let host = dns.parse::<std::net::IpAddr>().unwrap();
            assert!(included.iter().any(|net| net.contains(&host)));
            assert!(!excluded.iter().any(|net| net.contains(&host)));
        }
        for address in ["1.1.1.1", "198.18.0.2", "2001:db8::1", "fd00:6361:6765:1::2"] {
            let host = address.parse::<std::net::IpAddr>().unwrap();
            assert!(!included.iter().any(|net| net.contains(&host)));
            assert!(excluded.iter().any(|net| net.contains(&host)));
        }
    }

    #[test]
    fn tunnel_routes_without_dns_preserve_bypass_and_both_families() {
        let config = serde_json::from_value::<ProxyConfig>(
            serde_json::json!({"capture":{"bypass":{"cidrs":["192.168.0.0/16","fc00::/7"]}}}),
        )
        .unwrap();
        let plan = tunnel_routes(&Engine::new(&config).unwrap(), false);
        assert!(plan["dns"].as_array().unwrap().is_empty());
        assert_eq!(plan["exclusions"].as_array().unwrap().len(), 2);
        assert!(
            plan["inclusions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|route| route["ipv6"] == true)
        );
        assert!(
            plan["inclusions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|route| route["ipv6"] == false)
        );
    }

    #[test]
    fn ios_tunnel_routes_install_defaults_and_preserve_exclusions() {
        let config = serde_json::from_value::<ProxyConfig>(serde_json::json!({"dns":{"hijack":["udp:53","tcp:53"],"upstreams":[{"name":"test","type":"udp","server":"1.1.1.1"}]},"capture":{"bypass":{"cidrs":["192.168.0.0/16","fc00::/7"]}}})).unwrap();
        let plan = tunnel_routes(&Engine::new(&config).unwrap(), true);
        assert_eq!(
            plan["inclusions"],
            serde_json::json!([
                {"address":"0.0.0.0", "prefix":0, "ipv6":false},
                {"address":"::", "prefix":0, "ipv6":true}
            ])
        );
        assert_eq!(plan["dns"], serde_json::json!([DNS_V4, DNS_V6]));
        let exclusions = plan["exclusions"].as_array().unwrap();
        let dns = DNS_V6.parse::<std::net::IpAddr>().unwrap();
        let local = "fd12::1".parse::<std::net::IpAddr>().unwrap();
        let nets = exclusions
            .iter()
            .map(|route| {
                format!("{}/{}", route["address"].as_str().unwrap(), route["prefix"])
                    .parse::<ipnet::IpNet>()
                    .unwrap()
            })
            .collect::<Vec<_>>();
        assert!(nets.contains(&"192.168.0.0/16".parse().unwrap()));
        assert!(nets.iter().any(|net| net.contains(&local)));
        assert!(!nets.iter().any(|net| net.contains(&dns)));
    }

    #[test]
    fn packet_tunnels_omit_virtual_dns_when_explicit_dns_capture_is_disabled() {
        let baseline = Engine::new(&serde_json::from_str::<ProxyConfig>("{}").unwrap()).unwrap();
        let config = serde_json::from_str::<ProxyConfig>(
            r#"{"dns":{"upstreams":[{"name":"test","type":"udp","server":"1.1.1.1"}]}}"#,
        )
        .unwrap();
        for ios in [true, false] {
            let engine = Engine::new_with_default_dns(&config, engine::DefaultDns::Packet).unwrap();
            assert!(engine.dns().is_some());
            assert_eq!(tunnel_routes(&engine, ios), tunnel_routes(&baseline, ios));
        }
    }

    #[test]
    fn default_packet_dns_keeps_tunnel_routes_stable_across_routing_modes() {
        let route_for = |mode: &str, ios: bool| {
            let config = serde_json::from_value::<ProxyConfig>(serde_json::json!({
                "proxies": [{"name":"p","type":"socks5","server":"127.0.0.1","port":1080}],
                "routing": {"mode": mode, "global": {"outbound": "p"}}
            }))
            .unwrap();
            let engine = Engine::new_with_default_dns(&config, engine::DefaultDns::Packet).unwrap();
            tunnel_routes(&engine, ios)
        };
        for ios in [true, false] {
            let global = route_for("global", ios);
            let rule = route_for("rule", ios);
            let direct = route_for("direct", ios);
            assert_eq!(global["dns"], serde_json::json!([DNS_V4, DNS_V6]));
            assert_eq!(global, rule);
            assert_eq!(rule, direct);
        }
    }

    #[test]
    fn routes_subtract_bypass_from_overlapping_inclusions() {
        let config = r#"{"capture":{"bypass":{"cidrs":["10.1.2.9/24","10.1.2.128/25","192.168.0.0/16","fc00::/7"]}}}"#;
        let requested = r#"[{"address":"10.1.0.9","prefix":16},{"address":"10.1.2.7","prefix":32},{"address":"192.168.1.1","prefix":32}]"#;
        let plan: serde_json::Value =
            serde_json::from_str(&routes_json(config, requested).unwrap()).unwrap();
        let nets = |key: &str| {
            plan[key]
                .as_array()
                .unwrap()
                .iter()
                .map(|route| {
                    format!("{}/{}", route["address"].as_str().unwrap(), route["prefix"])
                        .parse::<ipnet::IpNet>()
                        .unwrap()
                })
                .collect::<Vec<_>>()
        };
        let included = nets("inclusions");
        let excluded = nets("exclusions");
        for (address, capture, bypass) in [
            ("10.1.1.255", true, false),
            ("10.1.2.0", false, true),
            ("10.1.2.255", false, true),
            ("10.1.3.0", true, false),
            ("10.2.0.0", false, false),
            ("192.168.1.1", false, true),
            ("192.168.1.2", false, false),
        ] {
            let address = address.parse::<std::net::IpAddr>().unwrap();
            assert_eq!(
                included.iter().any(|net| net.contains(&address)),
                capture,
                "{address}"
            );
            assert_eq!(
                excluded.iter().any(|net| net.contains(&address)),
                bypass,
                "{address}"
            );
        }
        assert!(routes_json("{}", r#"[{"address":"10.0.0.0","prefix":33}]"#).is_none());
        assert!(routes_json("{}", "[]").is_none());
        let full: serde_json::Value = serde_json::from_str(
            &routes_json("{}", r#"[{"address":"0.0.0.0","prefix":0}]"#).unwrap(),
        )
        .unwrap();
        assert_eq!(full["inclusions"].as_array().unwrap().len(), 2);
        assert!(
            full["inclusions"]
                .as_array()
                .unwrap()
                .iter()
                .all(|route| route["prefix"] == 1)
        );

        assert!(routes_json(r#"{"capture":{"bypass":{"cidrs":["bad"]}}}"#, requested).is_none());
        let all: serde_json::Value = serde_json::from_str(
            &routes_json(
                r#"{"capture":{"bypass":{"cidrs":["0.0.0.0/0"]}}}"#,
                requested,
            )
            .unwrap(),
        )
        .unwrap();
        assert!(all["inclusions"].as_array().unwrap().is_empty());
        assert_eq!(all["exclusions"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn dual_stack_routes_preserve_family_and_ipv6_boundaries() {
        let requested = r#"[{"address":"10.0.0.9","prefix":24},{"address":"2001:db8::9","prefix":120},{"address":"fd00::1","prefix":128}]"#;
        let config =
            r#"{"capture":{"bypass":{"cidrs":["10.0.0.128/25","2001:db8::81/121","fd00::/8"]}}}"#;
        let plan: serde_json::Value =
            serde_json::from_str(&routes_json(config, requested).unwrap()).unwrap();
        let contains = |key: &str, ip: &str| {
            let ip: std::net::IpAddr = ip.parse().unwrap();
            plan[key].as_array().unwrap().iter().any(|route| {
                let net: ipnet::IpNet =
                    format!("{}/{}", route["address"].as_str().unwrap(), route["prefix"])
                        .parse()
                        .unwrap();
                net.contains(&ip)
            })
        };
        for (ip, capture, bypass) in [
            ("10.0.0.127", true, false),
            ("10.0.0.128", false, true),
            ("2001:db8::7f", true, false),
            ("2001:db8::80", false, true),
            ("2001:db8::ff", false, true),
            ("2001:db8::100", false, false),
            ("fd00::1", false, true),
            ("fd00::2", false, false),
        ] {
            assert_eq!(contains("inclusions", ip), capture, "{ip}");
            assert_eq!(contains("exclusions", ip), bypass, "{ip}");
        }
        for key in ["inclusions", "exclusions"] {
            for route in plan[key].as_array().unwrap() {
                let ip: std::net::IpAddr = route["address"].as_str().unwrap().parse().unwrap();
                let bytes = match ip {
                    std::net::IpAddr::V4(ip) => ip.octets().to_vec(),
                    std::net::IpAddr::V6(ip) => ip.octets().to_vec(),
                };
                assert_eq!(route["bytes"], serde_json::json!(bytes));
            }
        }
        assert!(routes_json("{}", r#"[{"address":"::1","prefix":129}]"#).is_none());
        let plan: serde_json::Value = serde_json::from_str(
            &routes_json(
                r#"{"capture":{"bypass":{"cidrs":["::/0"]}}}"#,
                r#"[{"address":"::","prefix":0}]"#,
            )
            .unwrap(),
        )
        .unwrap();
        assert!(plan["inclusions"].as_array().unwrap().is_empty());
        assert_eq!(plan["exclusions"][0]["prefix"], 0);
        assert_eq!(plan["exclusions"][0]["address"], "::");
        let plan: serde_json::Value = serde_json::from_str(
            &routes_json("{}", r#"[{"address":"2001:db8::1","prefix":128}]"#).unwrap(),
        )
        .unwrap();
        assert_eq!(plan["inclusions"].as_array().unwrap().len(), 1);
        assert_eq!(plan["inclusions"][0]["prefix"], 128);
    }
}
