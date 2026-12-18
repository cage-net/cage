//! Native entry points for mobile configuration, provider resource caches, and subscriptions.
use crate::write_error_buffer;
use engine::{Engine, ProxyConfig};
#[cfg(target_os = "ios")]
use std::{ffi::c_void, sync::Arc};

const MAX_CACHED_PROFILE_SIZE: usize = 32 * 1024 * 1024;

/// # Safety
/// The input and error buffers must be valid for the given lengths. Free the result with `free_string`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mobile_app_link(
    input: *const u8,
    length: usize,
    error: *mut u8,
    capacity: usize,
) -> *mut std::ffi::c_char {
    let link = crate::utf8_with_limit(input, length, 16_384)
        .and_then(|input| subscription::app_link::AppLink::parse(&input));
    match link.and_then(|link| std::ffi::CString::new(serde_json::to_vec(&link).ok()?).ok()) {
        Some(json) => json.into_raw(),
        None => {
            write_error_buffer("Unable to open this Cage link.", error, capacity);
            std::ptr::null_mut()
        }
    }
}

/// # Safety
/// The input and error buffers must be valid for the given lengths. Free the result with `free_string`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mobile_scan_link(
    input: *const u8,
    length: usize,
    error: *mut u8,
    capacity: usize,
) -> *mut std::ffi::c_char {
    let kind = crate::utf8_with_limit(input, length, 16_384)
        .and_then(|input| subscription::scan_link::ScanLink::classify(&input));
    match kind.and_then(|kind| std::ffi::CString::new(serde_json::to_vec(&kind).ok()?).ok()) {
        Some(json) => json.into_raw(),
        None => {
            write_error_buffer("Unable to recognize this QR code.", error, capacity);
            std::ptr::null_mut()
        }
    }
}

/// # Safety
/// The input and error buffers must be valid for the given lengths. Free the result with `free_string`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn mobile_provider_discovery(
    input: *const u8,
    length: usize,
    error: *mut u8,
    capacity: usize,
) -> *mut std::ffi::c_char {
    let endpoint = crate::utf8_with_limit(input, length, 64 * 1024)
        .and_then(|input| subscription::parse_discovery(input.as_bytes()).ok())
        .and_then(|document| document.capabilities.nodes)
        .map(|nodes| nodes.endpoint)
        .filter(|url| {
            subscription::app_link::subscription_url(url).is_some_and(|url| url.scheme() == "https")
        });
    match endpoint.and_then(|endpoint| std::ffi::CString::new(endpoint).ok()) {
        Some(url) => url.into_raw(),
        None => {
            write_error_buffer("This provider does not offer an importable subscription.", error, capacity);
            std::ptr::null_mut()
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct CachedMobileProfile<'a> {
    #[serde(borrow)]
    config: Option<&'a serde_json::value::RawValue>,
    #[serde(borrow)]
    provider_resources: Option<&'a serde_json::value::RawValue>,
}

fn parse_mobile_config(bytes: &[u8]) -> Result<ProxyConfig, String> {
    if bytes.len() > MAX_CACHED_PROFILE_SIZE {
        return Err("Configuration exceeds the size limit".into());
    }
    let envelope: CachedMobileProfile =
        serde_json::from_slice(bytes).map_err(|_| "Invalid configuration")?;
    if let (Some(config), Some(resources)) = (envelope.config, envelope.provider_resources) {
        let mut config: ProxyConfig =
            serde_json::from_str(config.get()).map_err(|_| "Invalid local configuration")?;
        config.provider_resources =
            serde_json::from_str(resources.get()).map_err(|_| "Invalid provider resources")?;
        return Ok(config);
    }
    serde_json::from_slice(bytes).map_err(|_| "Invalid configuration".into())
}

pub(super) fn decode_mobile_config(
    config: *const u8,
    length: usize,
) -> Result<ProxyConfig, String> {
    if config.is_null() || length > MAX_CACHED_PROFILE_SIZE {
        return Err("Configuration is unreadable or exceeds the size limit".into());
    }
    parse_mobile_config(unsafe { std::slice::from_raw_parts(config, length) })
}

pub(super) fn mobile_engine(config: *const u8, length: usize) -> Result<Engine, String> {
    let mut config = decode_mobile_config(config, length)?;
    runtime::providers::prepare_mobile(&mut config)?;
    let config = config.into_effective()?;
    Engine::new_effective_mobile_packet(&config, cfg!(target_os = "android"))
}

#[cfg(target_os = "ios")]
fn active_catalog_profile(bytes: &[u8]) -> Option<&[u8]> {
    #[derive(serde::Deserialize)]
    struct Catalog<'a> {
        version: u32,
        #[serde(borrow)]
        profiles: Profiles<'a>,
    }
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Profiles<'a> {
        active_profile_id: String,
        #[serde(borrow)]
        profiles: Vec<Entry<'a>>,
    }
    #[derive(serde::Deserialize)]
    struct Entry<'a> {
        id: String,
        #[serde(borrow)]
        config: &'a serde_json::value::RawValue,
    }
    let catalog: Catalog = serde_json::from_slice(bytes).ok()?;
    if catalog.version != 1 {
        return None;
    }
    catalog
        .profiles
        .profiles
        .into_iter()
        .find(|entry| entry.id == catalog.profiles.active_profile_id)
        .map(|entry| entry.config.get().as_bytes())
}

/// The catalog is mapped read-only for this call. Probes retain only outbound settings.
/// # Safety
/// Input must be readable for length bytes and probes must be a writable output pointer.
/// Release the returned engine and output string with their corresponding FFI destructors.
/// On engine validation failure the output string contains the error instead of probe settings.
#[cfg(target_os = "ios")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ios_prepare_engine(
    bytes: *const u8,
    length: usize,
    catalog: bool,
    probes: *mut *mut std::ffi::c_char,
) -> *mut c_void {
    if bytes.is_null() || probes.is_null() {
        return std::ptr::null_mut();
    }
    unsafe { *probes = std::ptr::null_mut() };
    let input = unsafe { std::slice::from_raw_parts(bytes, length) };
    let profile = if catalog {
        active_catalog_profile(input)
    } else {
        Some(input)
    };
    let prepared = (|| {
        let mut config = parse_mobile_config(profile.ok_or("Active profile not found")?)?;
        runtime::providers::prepare_mobile(&mut config)?;
        let effective = config.into_effective()?;
        let engine = Engine::new_effective_mobile_packet(&effective, false)?;
        Ok::<_, String>((effective, engine))
    })();
    let (mut config, engine) = match prepared {
        Ok(prepared) => prepared,
        Err(error) => {
            if let Ok(error) = std::ffi::CString::new(error) {
                unsafe { *probes = error.into_raw() };
            }
            return std::ptr::null_mut();
        }
    };
    config.rule_sets.clear();
    config.classifier.clear();
    config.rules.clear();
    config.scripts.clear();
    config.routing = None;
    config.provider_resources.clear();
    let Ok(text) = serde_json::to_vec(&config) else {
        return std::ptr::null_mut();
    };
    let Ok(text) = std::ffi::CString::new(text) else {
        return std::ptr::null_mut();
    };
    unsafe { *probes = text.into_raw() };
    Arc::into_raw(Arc::new(engine)).cast_mut().cast()
}

fn prepare_mobile_config(text: &str) -> Result<ProxyConfig, String> {
    let mut config: ProxyConfig = serde_json::from_str(text).map_err(|_| "Invalid configuration")?;
    runtime::providers::prepare_mobile(&mut config)?;
    Ok(config)
}

/// Load the referenced sources before committing an Android profile.
/// # Safety
/// The input and error buffers must be valid for the given lengths.
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn android_prepare_profile(
    config: *const u8,
    length: usize,
    error: *mut u8,
    capacity: usize,
) -> *mut std::ffi::c_char {
    let result = (|| -> Result<std::ffi::CString, String> {
        let text = crate::utf8_with_limit(config, length, profile::cloud_sync::MAX_CONFIG_SIZE)
            .ok_or("Configuration is unreadable or exceeds the size limit")?;
        let config = prepare_mobile_config(&text)?;
        let json = serde_json::to_string(&config.provider_resources)
            .map_err(|_| "Unable to save provider resources")?;
        std::ffi::CString::new(json).map_err(|_| "Unable to save provider resources".into())
    })();
    match result {
        Ok(json) => json.into_raw(),
        Err(message) => {
            write_error_buffer(&message, error, capacity);
            std::ptr::null_mut()
        }
    }
}

/// Return an iOS profile containing the original configuration and its source cache.
/// # Safety
/// The input and error buffers must be valid for the given lengths.
#[cfg(target_os = "ios")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ios_prepare_profile(
    config: *const u8,
    length: usize,
    error: *mut u8,
    capacity: usize,
) -> *mut std::ffi::c_char {
    let result = (|| -> Result<std::ffi::CString, String> {
        let text = crate::utf8_with_limit(config, length, profile::share::MAX_CONFIG_SIZE)
            .ok_or("Configuration is unreadable or exceeds the size limit")?;
        let config = prepare_mobile_config(&text)?;
        let document: serde_json::Value =
            serde_json::from_str(&text).map_err(|_| "Invalid configuration")?;
        let profile = serde_json::json!({
            "config": document,
            "providerResources": config.provider_resources,
        })
        .to_string();
        if profile.len() > MAX_CACHED_PROFILE_SIZE {
            return Err("Configuration and provider resources exceed the size limit".into());
        }
        mobile_engine(profile.as_ptr(), profile.len())
            .map_err(|_| "This configuration cannot be used on this device; please check its contents")?;
        std::ffi::CString::new(profile).map_err(|_| "Unable to save configuration".into())
    })();
    match result {
        Ok(profile) => profile.into_raw(),
        Err(message) => {
            write_error_buffer(&message, error, capacity);
            std::ptr::null_mut()
        }
    }
}

/// Converts a node subscription into a runnable Android configuration; writes to `error` on failure. Free the result with `free_string`.
/// # Safety
/// `input` and `error` must point to valid buffers of the given lengths.
#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn android_subscription(
    input: *const u8,
    length: usize,
    error: *mut u8,
    capacity: usize,
) -> *mut std::ffi::c_char {
    subscription_config(input, length, error, capacity)
}

/// Converts a node subscription into a runnable iOS configuration; returns null on failure. Free the result with `free_string`.
/// # Safety
/// `input` must point to a valid buffer of the given length.
#[cfg(target_os = "ios")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn ios_subscription(
    input: *const u8,
    length: usize,
) -> *mut std::ffi::c_char {
    subscription_config(input, length, std::ptr::null_mut(), 0)
}

fn subscription_config(
    input: *const u8,
    length: usize,
    error: *mut u8,
    capacity: usize,
) -> *mut std::ffi::c_char {
    let result = (|| -> Result<std::ffi::CString, String> {
        let text = crate::utf8(input, length).ok_or("Subscription must be UTF-8 encoded")?;
        let bundle = subscription::parse(
            &subscription::Input::new(text.as_bytes()),
            &subscription::ParseOptions::default(),
        )
        .map_err(|error| error.to_string())?;
        let first = bundle.proxies.first().ok_or("No usable proxies found in subscription")?;
        let config = serde_json::json!({"routing":{"mode":"global","global":{"outbound":first.name}},"proxies":bundle.proxies})
        .to_string();
        let _engine = mobile_engine(config.as_ptr(), config.len())?;
        std::ffi::CString::new(config).map_err(|error| error.to_string())
    })();
    match result {
        Ok(json) => json.into_raw(),
        Err(message) => {
            write_error_buffer(&message, error, capacity);
            std::ptr::null_mut()
        }
    }
}
