//! 桌面端原生外壳（托盘、菜单栏、实时浮窗与本机授权弹窗）的轻量本地化。
//!
//! 偏好与前端共用语义（`system` / `en` / `zh-CN`），持久化于 `app_config_dir/locale`，
//! 以便主窗口隐藏冷启动时托盘与菜单栏即按正确语言展示；未匹配语言统一回退英文。

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU8, Ordering};
use tauri::Manager;

const EN_BACKEND_JSON: &str = include_str!("../../src/locales/en/backend.json");
const ZH_CN_BACKEND_JSON: &str = include_str!("../../src/locales/zh-CN/backend.json");

fn flatten_catalog(prefix: &str, value: &serde_json::Value, out: &mut HashMap<String, String>) {
    if let Some(map) = value.as_object() {
        for (key, child) in map {
            let full = if prefix.is_empty() {
                key.clone()
            } else {
                format!("{prefix}.{key}")
            };
            match child {
                serde_json::Value::String(text) => {
                    out.insert(full, text.clone());
                }
                serde_json::Value::Object(_) => flatten_catalog(&full, child, out),
                _ => panic!("unsupported backend locale value at {full}"),
            }
        }
    }
}

fn load_catalog(raw: &str) -> HashMap<String, String> {
    let parsed: serde_json::Value = serde_json::from_str(raw).expect("valid backend locale JSON");
    let mut out = HashMap::new();
    flatten_catalog("", &parsed, &mut out);
    out
}

fn catalog(locale: Locale) -> &'static HashMap<String, String> {
    static EN: OnceLock<HashMap<String, String>> = OnceLock::new();
    static ZH_CN: OnceLock<HashMap<String, String>> = OnceLock::new();
    match locale {
        Locale::En => EN.get_or_init(|| load_catalog(EN_BACKEND_JSON)),
        Locale::ZhCn => ZH_CN.get_or_init(|| load_catalog(ZH_CN_BACKEND_JSON)),
    }
}

fn interpolate(template: &str, params: &[(&str, &str)]) -> String {
    let mut rendered = template.to_owned();
    for (name, value) in params {
        rendered = rendered.replace(&format!("{{{{{name}}}}}"), value);
    }
    rendered
}

pub fn lookup(locale: Locale, key: &str) -> Option<&'static str> {
    catalog(locale)
        .get(key)
        .or_else(|| catalog(Locale::En).get(key))
        .map(String::as_str)
}

#[allow(dead_code)]
pub fn text_for(locale: Locale, key: &str) -> String {
    lookup(locale, key).unwrap_or(key).to_owned()
}

#[allow(dead_code)]
pub fn format_for(locale: Locale, key: &str, params: &[(&str, &str)]) -> String {
    match lookup(locale, key) {
        Some(template) => interpolate(template, params),
        None => key.to_owned(),
    }
}

#[allow(dead_code)]
pub fn text(key: &str) -> String {
    text_for(current(), key)
}

#[allow(dead_code)]
pub fn format(key: &str, params: &[(&str, &str)]) -> String {
    format_for(current(), key, params)
}

#[allow(dead_code)]
pub fn text_en(key: &str) -> String {
    text_for(Locale::En, key)
}

#[allow(dead_code)]
pub fn format_en(key: &str, params: &[(&str, &str)]) -> String {
    format_for(Locale::En, key, params)
}

#[allow(dead_code)]
pub fn render_code(
    code: Option<&str>,
    params: &BTreeMap<String, String>,
    fallback: &str,
) -> String {
    let Some(code) = code else {
        return fallback.to_owned();
    };
    let Some(template) = lookup(current(), code) else {
        return fallback.to_owned();
    };
    let pairs: Vec<(&str, &str)> = params
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    interpolate(template, &pairs)
}

#[allow(dead_code)]
pub fn render_status_message(status: &runtime::RuntimeStatus) -> String {
    render_code(
        status.message_code.as_deref(),
        &status.message_params,
        &status.message,
    )
}

#[allow(dead_code)]
pub fn render_coded_error(error: runtime::CodedError) -> String {
    render_code(error.code.as_deref(), &error.params, &error.message)
}

#[allow(dead_code)]
pub fn render_client_error(error: runtime_api::ClientError) -> String {
    let fallback = error.to_string();
    let empty = BTreeMap::new();
    render_code(error.code(), error.params().unwrap_or(&empty), &fallback)
}

#[allow(dead_code)]
pub fn unsupported_capability(feature_key: &str) -> String {
    let feature = text(&format!("capability.features.{feature_key}"));
    format("capability.unsupported", &[("feature", &feature)])
}

#[allow(dead_code)]
pub fn vpn_unsupported(feature_key: &str) -> String {
    let feature = text(&format!("capability.features.{feature_key}"));
    format("capability.vpnUnsupported", &[("feature", &feature)])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Locale {
    En = 0,
    ZhCn = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalePreference {
    System,
    En,
    ZhCn,
}

#[allow(dead_code)]
pub struct Strings {
    pub loading_status: &'static str,
    pub status_unavailable: &'static str,
    pub status_connecting: &'static str,
    pub status_disconnecting: &'static str,
    pub status_approval_required: &'static str,
    pub status_error: &'static str,
    pub status_not_available: &'static str,
    pub status_proxy_on: &'static str,
    pub status_proxy_off: &'static str,
    pub switching: &'static str,
    pub cannot_toggle: &'static str,
    pub proxy: &'static str,
    pub enable_proxy: &'static str,
    pub disable_proxy: &'static str,
    pub show_main_window: &'static str,
    pub show_live_rates: &'static str,
    pub show_traffic_panel: &'static str,
    pub quit_app: &'static str,
    pub upload: &'static str,
    pub download: &'static str,
    pub proxied_connections: &'static str,
    pub traffic_panel_title: &'static str,
    pub hide_panel: &'static str,
    pub status_summary_format: &'static str,
    pub pairing_title: &'static str,
    pub pairing_body_format: &'static str,
    pub deny: &'static str,
    pub allow: &'static str,
    pub toggle_failed_title: &'static str,
    pub ok: &'static str,
}

const EN_STRINGS: Strings = Strings {
    loading_status: "Checking status…",
    status_unavailable: "Status unavailable",
    status_connecting: "Starting…",
    status_disconnecting: "Stopping…",
    status_approval_required: "Approval required",
    status_error: "Error",
    status_not_available: "Unavailable",
    status_proxy_on: "Proxy On",
    status_proxy_off: "Proxy Off",
    switching: "Switching…",
    cannot_toggle: "Unable to toggle proxy right now",
    proxy: "Proxy",
    enable_proxy: "Turn On Proxy",
    disable_proxy: "Turn Off Proxy",
    show_main_window: "Show Main Window",
    show_live_rates: "Show Live Speed",
    show_traffic_panel: "Show Floating Panel",
    quit_app: "Quit Cage",
    upload: "Upload",
    download: "Download",
    proxied_connections: "Proxied",
    traffic_panel_title: "Cage Traffic",
    hide_panel: "Hide Panel",
    status_summary_format: "Cage, %@, Upload %@, Download %@",
    pairing_title: "Allow browser extension to connect to Cage?",
    pairing_body_format: "Request code: %@. Verify this code in the extension before allowing.",
    deny: "Deny",
    allow: "Allow",
    toggle_failed_title: "Failed to Toggle Proxy",
    ok: "OK",
};

const ZH_CN_STRINGS: Strings = Strings {
    loading_status: "正在读取状态",
    status_unavailable: "状态不可用",
    status_connecting: "正在开启",
    status_disconnecting: "正在关闭",
    status_approval_required: "等待系统批准",
    status_error: "状态异常",
    status_not_available: "不可用",
    status_proxy_on: "代理已开启",
    status_proxy_off: "代理已关闭",
    switching: "正在切换",
    cannot_toggle: "暂无法切换代理",
    proxy: "代理",
    enable_proxy: "开启代理",
    disable_proxy: "关闭代理",
    show_main_window: "显示主窗口",
    show_live_rates: "显示实时速率",
    show_traffic_panel: "显示实时浮窗",
    quit_app: "退出 Cage",
    upload: "上传",
    download: "下载",
    proxied_connections: "代理连接",
    traffic_panel_title: "Cage 实时浮窗",
    hide_panel: "隐藏浮窗",
    status_summary_format: "Cage，%@，上传 %@，下载 %@",
    pairing_title: "允许浏览器扩展连接本机 Cage？",
    pairing_body_format: "请求编号：%@。请核对扩展中显示的编号，再决定是否允许。",
    deny: "拒绝",
    allow: "允许",
    toggle_failed_title: "代理切换失败",
    ok: "确定",
};

static ACTIVE_LOCALE: AtomicU8 = AtomicU8::new(Locale::En as u8);

pub fn current() -> Locale {
    match ACTIVE_LOCALE.load(Ordering::Relaxed) {
        1 => Locale::ZhCn,
        _ => Locale::En,
    }
}

pub fn strings() -> &'static Strings {
    match current() {
        Locale::En => &EN_STRINGS,
        Locale::ZhCn => &ZH_CN_STRINGS,
    }
}

pub fn parse_preference(value: &str) -> LocalePreference {
    let normalized = value.trim().to_ascii_lowercase();
    if normalized == "en" || normalized.starts_with("en-") {
        LocalePreference::En
    } else if normalized == "zh" || normalized.starts_with("zh-") || normalized.starts_with("zh_") {
        LocalePreference::ZhCn
    } else {
        LocalePreference::System
    }
}

pub fn parse_locale_tag(tag: &str) -> Locale {
    let normalized = tag.trim().to_ascii_lowercase();
    if normalized == "zh" || normalized.starts_with("zh-") || normalized.starts_with("zh_") {
        Locale::ZhCn
    } else {
        Locale::En
    }
}

fn preference_str(preference: LocalePreference) -> &'static str {
    match preference {
        LocalePreference::System => "system",
        LocalePreference::En => "en",
        LocalePreference::ZhCn => "zh-CN",
    }
}

#[cfg(target_os = "macos")]
fn system_locale() -> Locale {
    unsafe extern "C" {
        fn system_preferred_language(buffer: *mut std::ffi::c_char, capacity: usize) -> bool;
    }
    let mut buffer = [0u8; 64];
    // SAFETY: Writes a NUL-terminated UTF-8 language identifier within `buffer.len()`.
    let ok = unsafe { system_preferred_language(buffer.as_mut_ptr().cast(), buffer.len()) };
    if ok
        && let Ok(cstr) = std::ffi::CStr::from_bytes_until_nul(&buffer)
        && let Ok(tag) = cstr.to_str()
    {
        return parse_locale_tag(tag);
    }
    Locale::En
}

#[cfg(target_os = "windows")]
fn system_locale() -> Locale {
    unsafe extern "system" {
        fn GetUserDefaultLocaleName(lp_locale_name: *mut u16, cch_locale_name: i32) -> i32;
    }
    let mut buffer = [0u16; 85];
    // SAFETY: Win32 API writes at most `buffer.len()` UTF-16 code units including NUL.
    let len = unsafe { GetUserDefaultLocaleName(buffer.as_mut_ptr(), buffer.len() as i32) };
    if len > 1 {
        let tag = String::from_utf16_lossy(&buffer[..(len as usize - 1)]);
        return parse_locale_tag(&tag);
    }
    Locale::En
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn system_locale() -> Locale {
    for key in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(value) = std::env::var(key)
            && !value.trim().is_empty()
            && value != "C"
            && value != "POSIX"
        {
            return parse_locale_tag(&value);
        }
    }
    Locale::En
}

fn resolve(preference: LocalePreference) -> Locale {
    match preference {
        LocalePreference::System => system_locale(),
        LocalePreference::En => Locale::En,
        LocalePreference::ZhCn => Locale::ZhCn,
    }
}

fn preference_path(app: &tauri::AppHandle) -> Option<PathBuf> {
    app.path().app_config_dir().ok().map(|dir| dir.join("locale"))
}

pub fn init(app: &tauri::AppHandle) -> Locale {
    let preference = preference_path(app)
        .and_then(|path| fs::read_to_string(path).ok())
        .map(|raw| parse_preference(&raw))
        .unwrap_or(LocalePreference::System);
    let resolved = resolve(preference);
    ACTIVE_LOCALE.store(resolved as u8, Ordering::Relaxed);
    resolved
}

pub fn set_preference(
    app: &tauri::AppHandle,
    preference: &str,
    resolved_hint: Option<&str>,
) -> Locale {
    let parsed = parse_preference(preference);
    if let Some(path) = preference_path(app) {
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(path, preference_str(parsed));
    }
    let resolved = match parsed {
        LocalePreference::System => resolved_hint
            .map(parse_locale_tag)
            .unwrap_or_else(system_locale),
        _ => resolve(parsed),
    };
    ACTIVE_LOCALE.store(resolved as u8, Ordering::Relaxed);
    resolved
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_preferences_and_tags_with_english_fallback() {
        assert_eq!(parse_preference("system"), LocalePreference::System);
        assert_eq!(parse_preference("en"), LocalePreference::En);
        assert_eq!(parse_preference("en-US"), LocalePreference::En);
        assert_eq!(parse_preference("zh-CN"), LocalePreference::ZhCn);
        assert_eq!(parse_preference("zh-Hans"), LocalePreference::ZhCn);
        assert_eq!(parse_preference("fr-FR"), LocalePreference::System);

        assert_eq!(parse_locale_tag("zh-Hans-CN"), Locale::ZhCn);
        assert_eq!(parse_locale_tag("en-GB"), Locale::En);
        assert_eq!(parse_locale_tag("ja-JP"), Locale::En);
    }

    #[test]
    fn backend_catalogs_match_keys_and_interpolate() {
        let en = catalog(Locale::En);
        let zh = catalog(Locale::ZhCn);
        assert!(!en.is_empty());
        assert_eq!(en.len(), zh.len());
        for (key, en_val) in en {
            let zh_val = zh
                .get(key)
                .unwrap_or_else(|| panic!("missing zh-CN key: {key}"));
            assert!(!en_val.trim().is_empty(), "empty en key: {key}");
            assert!(!zh_val.trim().is_empty(), "empty zh-CN key: {key}");
        }
        assert_eq!(
            format_for(Locale::En, "macos.enableFailedCode", &[("code", "7")]),
            "Failed to enable network extension (code 7)."
        );
        assert_eq!(
            format_for(Locale::ZhCn, "macos.enableFailedCode", &[("code", "7")]),
            "网络扩展启用失败（代码 7）。"
        );
        let mut params = BTreeMap::new();
        params.insert("minimumVersion".into(), "0.2.0".into());
        assert_eq!(
            render_code(Some("unknown.code"), &params, "Fallback text"),
            "Fallback text"
        );
        assert_eq!(
            format_for(
                Locale::En,
                "updater.versionTooOld",
                &[("minimumVersion", "0.2.0")]
            ),
            "Current version is too old (upgrade to 0.2.0 first). Download the latest installer manually."
        );
    }
}
