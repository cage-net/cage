use crate::app_link::{AppLink, subscription_url, web_host};
use serde::Serialize;
use url::Url;

/// Classifies QR code content without accessing the network or modifying configuration. Each feature retains its own import validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum ScanLink {
    Sync,
    Proxy,
    Subscription,
    AppLink,
}

impl ScanLink {
    pub fn classify(input: &str) -> Option<Self> {
        Self::classify_with_host(input, web_host())
    }

    pub(crate) fn classify_with_host(input: &str, web_host: Option<&str>) -> Option<Self> {
        let input = input.trim();
        if input.is_empty() || input.len() > 16_384 {
            return None;
        }
        let mut lines = input.lines().map(str::trim).filter(|line| !line.is_empty());
        let first = lines.next()?;
        if let Some(second) = lines.next() {
            return (is_proxy(first) && is_proxy(second) && lines.all(is_proxy))
                .then_some(Self::Proxy);
        }
        if input.chars().any(char::is_control) {
            return None;
        }
        if let Ok(url) = Url::parse(input) {
            match (url.scheme(), url.host_str()) {
                ("cage", Some("config-sync")) | ("https", Some("gist.github.com")) => {
                    return Some(Self::Sync);
                }
                ("cage", _) => {
                    return AppLink::parse_with_host(input, web_host).map(|_| Self::AppLink);
                }
                ("https", Some(host))
                    if web_host.is_some_and(|configured| host.eq_ignore_ascii_case(configured)) =>
                {
                    return AppLink::parse_with_host(input, web_host).map(|_| Self::AppLink);
                }
                _ => {}
            }
        }
        if is_proxy(input) {
            return Some(Self::Proxy);
        }
        subscription_url(input)
            .filter(|url| url.scheme() == "https")
            .map(|_| Self::Subscription)
    }
}

fn is_proxy(input: &str) -> bool {
    if input.chars().any(char::is_control) {
        return false;
    }
    if let Ok(url) = Url::parse(input)
        && matches!(url.scheme(), "http" | "https")
    {
        // HTTP(S) proxies and subscriptions share the same URL scheme. URLs with a path are
        // subscriptions, and HTTPS URLs with query parameters but no fragment or credentials
        // are preferentially treated as subscriptions.
        if url.path() != "/"
            || (url.scheme() == "https"
                && url.query().is_some()
                && url.fragment().is_none()
                && url.username().is_empty())
        {
            return false;
        }
    }
    proxy_uri::parse(input).is_ok()
}

#[cfg(test)]
mod tests {
    use super::ScanLink::*;
    use super::*;

    #[test]
    fn routes_supported_qr_content() {
        let host = Some("links.cage.example");
        for (input, kind) in [
            (
                "cage://config-sync?gist=https%3A%2F%2Fgist.github.com%2Fabc",
                Sync,
            ),
            ("https://gist.github.com/user/abc", Sync),
            (
                "cage://provider/add?url=https%3A%2F%2Fexample.com%2Fsub",
                AppLink,
            ),
            (
                "https://links.cage.example/provider/discover?host=example.com",
                AppLink,
            ),
            ("socks5://example.com:1080#node", Proxy),
            ("trojan://secret@example.com:443#node", Proxy),
            ("https://example.com:443#node", Proxy),
            ("http://example.com:8080", Proxy),
            ("socks5://example.com:1080\nhttp://example.com:8080", Proxy),
            ("https://example.com:8443/sub?token=123", Subscription),
            ("https://example.com:8443?token=123", Subscription),
            ("https://example.com/sub", Subscription),
        ] {
            assert_eq!(
                ScanLink::classify_with_host(input, host),
                Some(kind),
                "{input}"
            );
        }
        assert_eq!(
            ScanLink::classify_with_host(
                "https://links.cage.example/provider/discover?host=example.com",
                None
            ),
            Some(Subscription)
        );
    }

    #[test]
    fn rejects_unknown_and_mixed_content() {
        let host = Some("links.cage.example");
        for input in [
            "",
            "arbitrary text",
            "wifi://example",
            "cage://unknown",
            "https://links.cage.example/unknown",
            "http://example.com/sub",
            "https://example.com/sub\nsocks5://example.com:1080",
        ] {
            assert_eq!(ScanLink::classify_with_host(input, host), None, "{input}");
        }
    }
}
