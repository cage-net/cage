//! Subscription HTTP response header and file-header metadata parsing.
use crate::model::{SubscriptionMeta, UserInfo};
use proxy_uri::{base64_decode_flexible, percent_decode};

/// Raw HTTP header collection for parsing and format sniffing.
#[derive(Debug, Clone, Default)]
pub struct Headers {
    entries: Vec<(String, String)>,
}

impl Headers {
    pub fn from_pairs<'a>(pairs: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        let entries = pairs
            .into_iter()
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
            .collect();
        Self { entries }
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        let target = name.trim().to_ascii_lowercase();
        self.entries
            .iter()
            .rev()
            .find(|(k, _)| *k == target)
            .map(|(_, v)| v.as_str())
    }
}

/// Parses subscription metadata from HTTP response headers.
pub fn parse_headers(headers: &Headers) -> SubscriptionMeta {
    let mut meta = SubscriptionMeta::default();
    if let Some(raw) = headers.get("profile-title") {
        meta.title = decode_profile_title(raw);
    }
    if meta.title.is_none()
        && let Some(cd) = headers.get("content-disposition")
    {
        meta.title = parse_content_disposition_title(cd);
    }
    if let Some(raw) = headers.get("profile-update-interval") {
        meta.update_interval_hours = parse_positive_u64(raw);
    }
    if let Some(raw) = headers.get("profile-web-page-url") {
        meta.web_page_url = non_empty(raw);
    }
    if let Some(raw) = headers.get("support-url") {
        meta.support_url = non_empty(raw);
    }
    if let Some(raw) = headers.get("etag") {
        meta.etag = non_empty(raw);
    }
    if let Some(raw) = headers.get("subscription-userinfo") {
        meta.userinfo = parse_userinfo(raw);
    }
    meta
}

/// Extracts Hiddify / Shadowrocket-style comment directives from the top of a plain-text body and returns the remaining body.
pub fn extract_text_directives(text: &str) -> (SubscriptionMeta, &str) {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut meta = SubscriptionMeta::default();
    let mut offset = 0usize;

    for chunk in text.split_inclusive('\n') {
        let line = chunk.trim();
        if line.is_empty() {
            offset += chunk.len();
            continue;
        }
        if let Some(directive) = line.strip_prefix('#').or_else(|| line.strip_prefix("//")) {
            let trimmed = directive.trim();
            if let Some((key, value)) = trimmed.split_once(':') {
                apply_directive(&mut meta, key, value);
            }
            offset += chunk.len();
            continue;
        }
        if let Some(value) = line.strip_prefix("REMARKS=") {
            if meta.title.is_none() {
                meta.title = non_empty(value);
            }
            offset += chunk.len();
            continue;
        }
        if line.starts_with("STATUS=") {
            offset += chunk.len();
            continue;
        }
        break;
    }

    (meta, &text[offset..])
}

/// Merges metadata: primary source takes precedence, with missing fields falling back to the secondary source.
pub fn merge_meta(primary: SubscriptionMeta, fallback: SubscriptionMeta) -> SubscriptionMeta {
    SubscriptionMeta {
        title: primary.title.or(fallback.title),
        update_interval_hours: primary
            .update_interval_hours
            .or(fallback.update_interval_hours),
        web_page_url: primary.web_page_url.or(fallback.web_page_url),
        support_url: primary.support_url.or(fallback.support_url),
        etag: primary.etag.or(fallback.etag),
        userinfo: primary.userinfo.or(fallback.userinfo),
        provider: primary.provider.or(fallback.provider),
        account: primary.account.or(fallback.account),
        rule_set: primary.rule_set.or(fallback.rule_set),
    }
}

fn apply_directive(meta: &mut SubscriptionMeta, key: &str, value: &str) {
    let key = key.trim().to_ascii_lowercase();
    match key.as_str() {
        "profile-title" => {
            if let Some(title) = decode_profile_title(value) {
                meta.title = Some(title);
            }
        }
        "profile-update-interval" => {
            if let Some(hours) = parse_positive_u64(value) {
                meta.update_interval_hours = Some(hours);
            }
        }
        "profile-web-page-url" => meta.web_page_url = non_empty(value),
        "support-url" => meta.support_url = non_empty(value),
        "subscription-userinfo" => meta.userinfo = parse_userinfo(value),
        _ => {}
    }
}

/// Parses `Subscription-Userinfo: upload=1; download=2; total=3; expire=4`.
pub fn parse_userinfo(raw: &str) -> Option<UserInfo> {
    let mut info = UserInfo::default();
    let mut found = false;
    for part in raw.split(';') {
        let Some((key, val)) = part.split_once('=') else {
            continue;
        };
        let Ok(num) = val.trim().parse::<u64>() else {
            continue;
        };
        match key.trim().to_ascii_lowercase().as_str() {
            "upload" => {
                info.upload = Some(num);
                found = true;
            }
            "download" => {
                info.download = Some(num);
                found = true;
            }
            "total" => {
                info.total = Some(num);
                found = true;
            }
            "expire" => {
                info.expire = Some(num);
                found = true;
            }
            _ => {}
        }
    }
    found.then_some(info)
}

fn decode_profile_title(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(encoded) = trimmed
        .strip_prefix("base64:")
        .or_else(|| trimmed.strip_prefix("BASE64:"))
    {
        let bytes = base64_decode_flexible(encoded).ok()?;
        let decoded = String::from_utf8(bytes).ok()?;
        return non_empty(&decoded);
    }
    Some(trimmed.to_owned())
}

fn parse_content_disposition_title(raw: &str) -> Option<String> {
    let mut fallback = None;
    for part in raw.split(';').skip(1) {
        let trimmed = part.trim();
        let Some((key, val)) = trimmed.split_once('=') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let val = val.trim().trim_matches('"');
        if key == "filename*" {
            let encoded = val.split_once("''").map(|(_, rest)| rest).unwrap_or(val);
            if let Ok(decoded) = percent_decode(encoded)
                && let Some(clean) = strip_filename_ext(&decoded)
            {
                return Some(clean);
            }
        } else if key == "filename" && fallback.is_none() {
            fallback = strip_filename_ext(val);
        }
    }
    fallback
}

fn strip_filename_ext(name: &str) -> Option<String> {
    let trimmed = name.trim();
    let stem = trimmed
        .strip_suffix(".yaml")
        .or_else(|| trimmed.strip_suffix(".yml"))
        .or_else(|| trimmed.strip_suffix(".json"))
        .or_else(|| trimmed.strip_suffix(".txt"))
        .or_else(|| trimmed.strip_suffix(".conf"))
        .unwrap_or(trimmed);
    non_empty(stem)
}

fn parse_positive_u64(raw: &str) -> Option<u64> {
    raw.trim().parse::<u64>().ok().filter(|&v| v > 0)
}

fn non_empty(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}
