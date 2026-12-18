const RESERVED_POLICY_NAMES: [&str; 3] = ["PASS", "DIRECT", "REJECT"];
pub const MAX_NAME: usize = 64;

/// Common constraints for names and labels: non-empty, no leading/trailing whitespace, no control characters, and no rule delimiters `, ( )`.
pub fn label_error(label: &str, what: &str) -> Option<String> {
    let invalid = label.is_empty()
        || label.trim() != label
        || label.chars().count() > MAX_NAME
        || label
            .chars()
            .any(|c| c.is_control() || matches!(c, ',' | '(' | ')'));
    invalid.then(|| format!("Invalid {what} '{label}'"))
}

pub fn node_name_error(name: &str, what: &str) -> Option<String> {
    if let Some(error) = label_error(name, &format!("{what} name")) {
        return Some(error);
    }
    is_builtin_policy(name).then(|| format!("Reserved {what} name '{name}'"))
}

pub fn is_builtin_policy(name: &str) -> bool {
    RESERVED_POLICY_NAMES
        .iter()
        .any(|reserved| reserved.eq_ignore_ascii_case(name))
}

/// Sanitizes an external node or proxy group name so it satisfies Cage naming rules.
pub fn sanitize_name(raw: Option<&str>, fallback: &str) -> String {
    let cleaned: String = raw
        .unwrap_or_default()
        .chars()
        .filter(|c| !c.is_control())
        .map(|c| match c {
            ',' => ' ',
            '(' => '[',
            ')' => ']',
            other => other,
        })
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return truncate_chars(fallback, MAX_NAME);
    }
    let candidate = truncate_chars(trimmed, MAX_NAME);
    if node_name_error(&candidate, "node").is_none() {
        return candidate;
    }
    let prefixed = truncate_chars(&format!("Node {candidate}"), MAX_NAME);
    if node_name_error(&prefixed, "node").is_none() {
        return prefixed;
    }
    truncate_chars(fallback, MAX_NAME)
}

pub fn truncate_chars(value: &str, max_chars: usize) -> String {
    value.chars().take(max_chars).collect()
}
