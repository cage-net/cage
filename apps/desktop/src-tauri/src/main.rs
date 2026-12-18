// Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    #[cfg(windows)]
    {
        let args: Vec<_> = std::env::args().collect();
        if args.get(1).is_some_and(|arg| arg == "--netfilter-worker") {
            std::process::exit(maintenance::windows::netfilter::run_worker(&args));
        }
    }
    #[cfg(target_os = "macos")]
    if std::env::args_os().nth(1).is_some_and(|arg| arg == "ctl") {
        desktop_lib::ctl(std::env::args_os().skip(1));
    }
    desktop_lib::run();
}
