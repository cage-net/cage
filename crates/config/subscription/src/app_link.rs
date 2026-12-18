use serde::Serialize;
use url::{Host, Url};

/// Optional Universal Links / App Links HTTPS host injected at build time via `CAGE_APP_LINK_HOST`.
pub fn web_host() -> Option<&'static str> {
    option_env!("CAGE_APP_LINK_HOST")
        .map(str::trim)
        .filter(|host| !host.is_empty())
}

/// Allowed `format` query parameter values for `cage://provider/add`.
pub const ALLOWED_FORMATS: &[&str] = &[
    "auto",
    "cage",
    "mihomo",
    "sing-box",
    "uri",
    "clash-domain",
    "clash-ipcidr",
    "clash-classical",
    "sing-box-json",
    "sing-box-srs",
];

#[derive(Clone, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum AppLink {
    Open,
    #[serde(rename_all = "camelCase")]
    AddProvider {
        url: String,
        host: String,
        name: Option<String>,
        id: Option<String>,
        format: Option<String>,
        interval: Option<u16>,
        auth_mode: Option<String>,
    },
    DiscoverProvider {
        host: String,
    },
}

impl AppLink {
    pub fn parse(input: &str) -> Option<Self> {
        Self::parse_with_host(input, web_host())
    }

    pub(crate) fn parse_with_host(input: &str, web_host: Option<&str>) -> Option<Self> {
        if input.len() > 16_384 || input.chars().any(char::is_control) {
            return None;
        }
        let url = Url::parse(input).ok()?;
        if !url.username().is_empty()
            || url.password().is_some()
            || url.port().is_some()
            || url.fragment().is_some()
        {
            return None;
        }
        let route = match (url.scheme(), url.host_str()?, url.path()) {
            ("cage", host, "" | "/") if host.eq_ignore_ascii_case("open") => "/open",
            ("cage", host, path) if host.eq_ignore_ascii_case("provider") => match path {
                "/add" => "/provider/add",
                "/discover" => "/provider/discover",
                _ => return None,
            },
            ("https", host, path)
                if web_host.is_some_and(|configured| host.eq_ignore_ascii_case(configured)) =>
            {
                path
            }
            _ => return None,
        };
        let params = url.query_pairs().collect::<Vec<_>>();
        let parameter = |name| {
            let mut values = params.iter().filter(|(key, _)| key == name);
            let first = values.next().map(|(_, value)| value.as_ref());
            values.next().is_none().then_some(first)
        };
        match route {
            "/open" => Some(Self::Open),
            "/provider/add" => {
                let value = parameter("url")??;
                let endpoint = subscription_url(value)?;
                let interval = match parameter("interval")? {
                    Some(value) => Some(value.parse::<u16>().ok().filter(|n| *n <= 8760)?),
                    None => None,
                };
                let auth_mode = match parameter("auth_mode")? {
                    Some(value @ ("url" | "bearer")) => Some(value.to_owned()),
                    Some(_) => return None,
                    None => None,
                };
                let format = match parameter("format")? {
                    Some(value) if ALLOWED_FORMATS.contains(&value) => Some(value.to_owned()),
                    Some(_) => return None,
                    None => None,
                };
                let id = match parameter("id")? {
                    Some(value) if value.chars().count() <= 64 => Some(value.to_owned()),
                    Some(_) => return None,
                    None => None,
                };
                Some(Self::AddProvider {
                    url: value.to_owned(),
                    host: endpoint.host_str()?.to_owned(),
                    name: parameter("name")?.map(str::to_owned),
                    id,
                    format,
                    interval,
                    auth_mode,
                })
            }
            "/provider/discover" => {
                let host = parameter("host")??;
                let Host::Domain(host) = Host::parse(host).ok()? else {
                    return None;
                };
                if !host.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && label
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                }) || host.len() > 253
                {
                    return None;
                }
                Some(Self::DiscoverProvider { host })
            }
            _ => None,
        }
    }
}

pub fn subscription_url(value: &str) -> Option<Url> {
    if value.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let parsed = Url::parse(value).ok()?;
    let prefix = match parsed.scheme() {
        "http" => "http://",
        "https" => "https://",
        _ => return None,
    };
    (value.get(..prefix.len())?.eq_ignore_ascii_case(prefix)
        && parsed.host().is_some()
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.fragment().is_none())
    .then_some(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_link_types_preserve_the_nested_subscription_url() {
        let query = "url=https%3A%2F%2Fservice.example%2Fsub%3Fa%3D%252B%26b%3Dtwo&interval=0";
        for base in [
            "cage://provider/add",
            "https://links.cage.example/provider/add",
        ] {
            let Some(AppLink::AddProvider { url, interval, .. }) =
                AppLink::parse_with_host(&format!("{base}?{query}"), Some("links.cage.example"))
            else {
                panic!("valid add link");
            };
            assert_eq!(url, "https://service.example/sub?a=%2B&b=two");
            assert_eq!(interval, Some(0));
        }
        // Without a configured host, HTTPS universal links are rejected while cage:// still works.
        assert!(
            AppLink::parse_with_host(
                &format!("https://links.cage.example/provider/add?{query}"),
                None
            )
            .is_none()
        );
        assert!(matches!(
            AppLink::parse_with_host(&format!("cage://provider/add?{query}"), None),
            Some(AppLink::AddProvider { .. })
        ));
    }

    #[test]
    fn only_public_routes_and_unambiguous_targets_are_accepted() {
        let host = Some("links.cage.example");
        assert!(matches!(
            AppLink::parse_with_host("cage://open", host),
            Some(AppLink::Open)
        ));
        assert!(
            matches!(AppLink::parse_with_host("https://links.cage.example/provider/discover?host=SERVICE.example", host), Some(AppLink::DiscoverProvider { host }) if host == "service.example")
        );
        for invalid in [
            "https://other.example/open",
            "cage://connect?host=service.example",
            "cage://provider/discover?host=service.example%3A8443",
            "cage://provider/discover?host=service.example%2Fpath",
            "cage://provider/discover?host=one.example&host=two.example",
            "cage://provider/add?url=https%3A%2F%2Fuser%40service.example%2Fsub",
            "cage://provider/add?url=https%3A%2F%2Fservice.example%2Fsub%23fragment",
            "cage://provider/add?url=https%3A%2F%2Fservice.example%2Fsub&interval=8761",
            "cage://provider/add?url=https%3A%2F%2Fservice.example%2Fsub&format=unknown",
            "cage://provider/add?url=https%3A%2F%2Fservice.example%2Fsub&auth_mode=oauth",
        ] {
            assert!(
                AppLink::parse_with_host(invalid, host).is_none(),
                "{invalid}"
            );
        }
        assert!(matches!(
            AppLink::parse_with_host(
                "cage://provider/add?url=https%3A%2F%2Fservice.example%2Fsub&format=cage&auth_mode=bearer",
                host
            ),
            Some(AppLink::AddProvider {
                format: Some(ref format),
                auth_mode: Some(ref auth_mode),
                ..
            }) if format == "cage" && auth_mode == "bearer"
        ));
        assert!(matches!(
            AppLink::parse_with_host(
                "cage://provider/add?url=http%3A%2F%2Fservice.example%2Fsub",
                host
            ),
            Some(AppLink::AddProvider { .. })
        ));
    }
}
