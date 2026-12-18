//! Plaintext and Base64-encoded proxy share URI subscription parser.
use crate::common::{UniqueNames, finalize_proxy, skipped};
use crate::headers::{extract_text_directives, merge_meta, parse_headers};
use crate::model::{FormatKind, ParseOptions, ParsedBundle, SectionKind};
use crate::{Format, Input, ParseError};
use proxy_uri::{base64_decode_flexible, percent_decode};

/// Share URI list subscription format parser (supports plaintext multiline lists and Base64-encoded payloads).
pub struct UriList;

impl Format for UriList {
    fn kind(&self) -> FormatKind {
        FormatKind::UriList
    }

    fn name(&self) -> &'static str {
        "URI List"
    }

    fn matches(&self, input: &Input<'_>) -> bool {
        let Ok(text) = std::str::from_utf8(input.body) else {
            return false;
        };
        let (_, body) = extract_text_directives(text);
        let trimmed = body.trim();
        if trimmed.is_empty() || trimmed.starts_with('{') || trimmed.starts_with('[') {
            return false;
        }
        decode_uri_lines_source(trimmed).is_some()
    }

    fn parse(&self, input: &Input<'_>, options: &ParseOptions) -> Result<ParsedBundle, ParseError> {
        let text = std::str::from_utf8(input.body)
            .map_err(|_| ParseError::new("Subscription content is not valid UTF-8"))?;
        let (header_meta, body) = extract_text_directives(text);
        let trimmed = body.trim();
        let decoded = decode_uri_lines_source(trimmed)
            .ok_or_else(|| ParseError::new("No valid proxy share links found"))?;

        let (inner_meta, clean_body) = extract_text_directives(&decoded);
        let meta = merge_meta(
            parse_headers(&input.headers),
            merge_meta(header_meta, inner_meta),
        );

        let mut names = UniqueNames::default();
        let mut proxies = Vec::new();
        let mut skipped_items = Vec::new();

        for raw_line in clean_body.lines() {
            let line = raw_line.trim();
            if line.is_empty()
                || line.starts_with('#')
                || line.starts_with("//")
                || line.starts_with("REMARKS=")
                || line.starts_with("STATUS=")
            {
                continue;
            }
            match proxy_uri::parse(line) {
                Ok(node) => {
                    let hint = node.name.clone();
                    match finalize_proxy(&options.namespace, node, None, &mut names) {
                        Ok(finalized) => proxies.push(finalized),
                        Err(reason) => {
                            skipped_items.push(skipped(SectionKind::Proxy, Some(&hint), reason))
                        }
                    }
                }
                Err(reason) => {
                    let hint = line
                        .split_once('#')
                        .map(|(_, frag)| frag)
                        .and_then(|f| percent_decode(f).ok());
                    skipped_items.push(skipped(SectionKind::Proxy, hint.as_deref(), reason));
                }
            }
        }

        if proxies.is_empty() && skipped_items.is_empty() {
            return Err(ParseError::new("Subscription contains no proxy links"));
        }

        Ok(ParsedBundle {
            format: FormatKind::UriList,
            namespace: options.namespace.clone(),
            meta,
            proxies,
            endpoints: Vec::new(),
            groups: Vec::new(),
            rule_sets: Vec::new(),
            scripts: Vec::new(),
            rules: Vec::new(),
            external_providers: Vec::new(),
            skipped: skipped_items,
        })
    }
}

fn decode_uri_lines_source(trimmed: &str) -> Option<String> {
    if trimmed.lines().map(str::trim).any(|line| {
        !line.is_empty()
            && !line.starts_with('#')
            && !line.starts_with("//")
            && line.contains("://")
    }) {
        return Some(trimmed.to_owned());
    }
    if !trimmed.contains("://")
        && let Ok(bytes) = base64_decode_flexible(trimmed)
        && let Ok(decoded) = String::from_utf8(bytes)
        && decoded.contains("://")
    {
        return Some(decoded);
    }
    None
}
