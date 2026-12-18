//! Benchmark environment: CPU, instruction-set extensions, OS, and build metadata.
use serde::Serialize;

#[derive(Serialize)]
pub struct Environment {
    pub cpu: String,
    pub cores: usize,
    pub max_frequency_mhz: Option<u64>,
    pub governor: Option<String>,
    pub features: Vec<&'static str>,
    pub os: String,
    pub target: String,
    pub version: &'static str,
    pub release: bool,
}

pub fn detect() -> Environment {
    Environment {
        cpu: cpu().unwrap_or_else(|| std::env::consts::ARCH.into()),
        cores: crate::cores(),
        max_frequency_mhz: max_frequency(),
        governor: governor(),
        features: features(),
        os: os(),
        target: format!(
            "{}-{}{}",
            std::env::consts::ARCH,
            std::env::consts::OS,
            if cfg!(target_env = "musl") {
                "-musl"
            } else if cfg!(target_env = "gnu") {
                "-gnu"
            } else if cfg!(target_env = "msvc") {
                "-msvc"
            } else {
                ""
            }
        ),
        version: env!("CARGO_PKG_VERSION"),
        release: crate::release_build(),
    }
}

#[cfg(target_os = "linux")]
fn cpu() -> Option<String> {
    let info = std::fs::read_to_string("/proc/cpuinfo").ok()?;
    let field = |line: &str, name: &str| {
        let (key, value) = line.split_once(':')?;
        (key.trim() == name).then(|| value.trim().to_string())
    };
    // ARM model names are often a generic "ARMv8 Processor", so identify cores by part number and group big/little cores in order of appearance.
    let mut groups: Vec<(String, usize)> = Vec::new();
    for part in info.lines().filter_map(|line| field(line, "CPU part")) {
        let name = arm_part(&part).map_or_else(|| format!("ARM {part}"), str::to_string);
        match groups.iter_mut().find(|(known, _)| *known == name) {
            Some((_, count)) => *count += 1,
            None => groups.push((name, 1)),
        }
    }
    if groups.is_empty() {
        return info.lines().find_map(|line| field(line, "model name"));
    }
    Some(
        groups
            .iter()
            .map(|(name, count)| format!("{name} ×{count}"))
            .collect::<Vec<_>>()
            .join(" + "),
    )
}

#[cfg(target_os = "linux")]
fn arm_part(part: &str) -> Option<&'static str> {
    Some(match part.to_ascii_lowercase().as_str() {
        "0xd03" => "Cortex-A53",
        "0xd04" => "Cortex-A35",
        "0xd05" => "Cortex-A55",
        "0xd07" => "Cortex-A57",
        "0xd08" => "Cortex-A72",
        "0xd09" => "Cortex-A73",
        "0xd0a" => "Cortex-A75",
        "0xd0b" => "Cortex-A76",
        "0xd0c" => "Neoverse N1",
        "0xd0d" => "Cortex-A77",
        "0xd40" => "Neoverse V1",
        "0xd41" => "Cortex-A78",
        "0xd46" => "Cortex-A510",
        "0xd47" => "Cortex-A710",
        "0xd49" => "Neoverse N2",
        "0xd4d" => "Cortex-A715",
        "0xd4f" => "Neoverse V2",
        "0xd80" => "Cortex-A520",
        "0xd81" => "Cortex-A720",
        _ => return None,
    })
}

#[cfg(target_os = "macos")]
fn cpu() -> Option<String> {
    let name = c"machdep.cpu.brand_string";
    let mut size = 0usize;
    // SAFETY: Query the required length with a null buffer first, then write into an exclusive buffer of that exact size.
    unsafe {
        if libc::sysctlbyname(
            name.as_ptr(),
            std::ptr::null_mut(),
            &mut size,
            std::ptr::null_mut(),
            0,
        ) != 0
        {
            return None;
        }
        let mut buffer = vec![0u8; size];
        if libc::sysctlbyname(
            name.as_ptr(),
            buffer.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        ) != 0
        {
            return None;
        }
        let text = std::ffi::CStr::from_bytes_until_nul(&buffer).ok()?;
        Some(text.to_string_lossy().into_owned())
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn cpu() -> Option<String> {
    std::env::var("PROCESSOR_IDENTIFIER").ok()
}

#[cfg(target_os = "linux")]
fn max_frequency() -> Option<u64> {
    std::fs::read_dir("/sys/devices/system/cpu")
        .ok()?
        .filter_map(|entry| {
            let path = entry.ok()?.path().join("cpufreq/cpuinfo_max_freq");
            std::fs::read_to_string(path)
                .ok()?
                .trim()
                .parse::<u64>()
                .ok()
        })
        .max()
        .map(|khz| khz / 1000)
}

#[cfg(not(target_os = "linux"))]
fn max_frequency() -> Option<u64> {
    None
}

#[cfg(target_os = "linux")]
fn governor() -> Option<String> {
    let text =
        std::fs::read_to_string("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor").ok()?;
    Some(text.trim().to_string())
}

#[cfg(not(target_os = "linux"))]
fn governor() -> Option<String> {
    None
}

fn features() -> Vec<&'static str> {
    let mut found = Vec::new();
    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("aes") {
            found.push("aes");
        }
        if std::arch::is_aarch64_feature_detected!("pmull") {
            found.push("pmull");
        }
        if std::arch::is_aarch64_feature_detected!("sha2") {
            found.push("sha2");
        }
        if std::arch::is_aarch64_feature_detected!("sha3") {
            found.push("sha3");
        }
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("aes") {
            found.push("aes");
        }
        if std::arch::is_x86_feature_detected!("pclmulqdq") {
            found.push("pclmulqdq");
        }
        if std::arch::is_x86_feature_detected!("sha") {
            found.push("sha");
        }
        if std::arch::is_x86_feature_detected!("avx2") {
            found.push("avx2");
        }
        if std::arch::is_x86_feature_detected!("avx512f") {
            found.push("avx512f");
        }
    }
    found
}

#[cfg(unix)]
fn os() -> String {
    let mut name = std::mem::MaybeUninit::<libc::utsname>::uninit();
    // SAFETY: Exclusive, properly sized utsname output buffer.
    if unsafe { libc::uname(name.as_mut_ptr()) } != 0 {
        return std::env::consts::OS.into();
    }
    let name = unsafe { name.assume_init() };
    let text = |field: &[libc::c_char]| {
        // SAFETY: uname writes NUL-terminated strings.
        unsafe { std::ffi::CStr::from_ptr(field.as_ptr()) }
            .to_string_lossy()
            .into_owned()
    };
    format!("{} {}", text(&name.sysname), text(&name.release))
}

#[cfg(not(unix))]
fn os() -> String {
    std::env::consts::OS.into()
}
