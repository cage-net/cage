//! Per-process resource sampling using native platform APIs, keeping lifetime peak separate from current resident memory.
use serde::Serialize;
use std::{io, time::Instant};

#[derive(Serialize)]
pub struct Resources {
    pub monotonic_seconds: f64,
    pub user_seconds: f64,
    pub system_seconds: f64,
    pub resident_bytes: Option<u64>,
    pub peak_lifetime_resident_bytes: u64,
    pub collector: &'static str,
}

#[cfg(unix)]
pub fn snapshot(started: Instant) -> io::Result<Resources> {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::uninit();
    // SAFETY: Exclusive, properly sized rusage output buffer.
    if unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let usage = unsafe { usage.assume_init() };
    let seconds = |t: libc::timeval| t.tv_sec as f64 + t.tv_usec as f64 / 1e6;
    Ok(Resources {
        monotonic_seconds: started.elapsed().as_secs_f64(),
        user_seconds: seconds(usage.ru_utime),
        system_seconds: seconds(usage.ru_stime),
        resident_bytes: current_resident(),
        peak_lifetime_resident_bytes: usage.ru_maxrss as u64 * if cfg!(target_os = "linux") { 1024 } else { 1 },
        collector: if cfg!(target_os = "linux") { "linux-getrusage-proc-v1" } else { "macos-getrusage-mach-v1" },
    })
}

#[cfg(target_os = "linux")]
fn current_resident() -> Option<u64> {
    std::fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:")?.split_whitespace().next()?.parse::<u64>().ok())
        .map(|kib| kib * 1024)
}

#[cfg(target_os = "macos")]
#[allow(deprecated)]
fn current_resident() -> Option<u64> {
    let mut info = std::mem::MaybeUninit::<libc::mach_task_basic_info>::uninit();
    let mut count = libc::MACH_TASK_BASIC_INFO_COUNT;
    // SAFETY: Queries the current task with a buffer and count matching MACH_TASK_BASIC_INFO.
    let result = unsafe {
        libc::task_info(libc::mach_task_self(), libc::MACH_TASK_BASIC_INFO, info.as_mut_ptr().cast(), &mut count)
    };
    (result == libc::KERN_SUCCESS).then(|| unsafe { info.assume_init() }.resident_size)
}

#[cfg(windows)]
pub fn snapshot(started: Instant) -> io::Result<Resources> {
    use windows_sys::Win32::{
        Foundation::FILETIME,
        System::{
            ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS},
            Threading::{GetCurrentProcess, GetProcessTimes},
        },
    };
    let zero = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
    let mut memory: PROCESS_MEMORY_COUNTERS = unsafe { std::mem::zeroed() };
    memory.cb = std::mem::size_of_val(&memory) as u32;
    // SAFETY: Uses the current-process pseudo-handle and exclusive valid output buffers.
    unsafe {
        let process = GetCurrentProcess();
        if GetProcessTimes(process, &mut created, &mut exited, &mut kernel, &mut user) == 0
            || GetProcessMemoryInfo(process, &mut memory, memory.cb) == 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    let seconds = |t: FILETIME| ((u64::from(t.dwHighDateTime) << 32) | u64::from(t.dwLowDateTime)) as f64 / 1e7;
    Ok(Resources {
        monotonic_seconds: started.elapsed().as_secs_f64(),
        user_seconds: seconds(user),
        system_seconds: seconds(kernel),
        resident_bytes: Some(memory.WorkingSetSize as u64),
        peak_lifetime_resident_bytes: memory.PeakWorkingSetSize as u64,
        collector: "windows-process-times-working-set-v1",
    })
}
