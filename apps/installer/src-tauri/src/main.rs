#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#[cfg(windows)]
mod bootstrap;
#[cfg(target_os = "macos")]
mod macos;
mod maintenance;

fn main() {
    #[cfg(target_os = "macos")]
    {
        let args: Vec<_> = std::env::args().collect();
        if args.get(1).is_some_and(|s| s == "--privileged-swap") {
            let code = match args.as_slice() {
                [_, _, candidate, installed, cdhash] => {
                    match ::maintenance::macos::privileged_swap(
                        std::path::Path::new(candidate),
                        std::path::Path::new(installed),
                        cdhash,
                    ) {
                        Ok(()) => 0,
                        Err(err) => {
                            eprintln!("privileged swap failed: {err}");
                            1
                        }
                    }
                }
                _ => 2,
            };
            std::process::exit(code);
        }
        if args.get(1).is_some_and(|s| s == "--privileged-restore") {
            let code = match args.as_slice() {
                [_, _, installed, previous] => {
                    match ::maintenance::macos::privileged_restore(
                        std::path::Path::new(installed),
                        std::path::Path::new(previous),
                    ) {
                        Ok(()) => 0,
                        Err(err) => {
                            eprintln!("privileged restore failed: {err}");
                            1
                        }
                    }
                }
                _ => 2,
            };
            std::process::exit(code);
        }
    }
    #[cfg(windows)]
    {
        let args: Vec<_> = std::env::args().collect();
        if args.get(1).is_some_and(|s| s == "--maintenance-worker") {
            std::process::exit(maintenance::worker(&args));
        }
        if args.get(1).is_some_and(|arg| arg == "--open-uri") {
            if let [_, _, uri] = args.as_slice() {
                maintenance::launch_installed(Some(uri));
            }
            return;
        }
        if args.len() == 1 && maintenance::launch_installed(None) {
            return;
        }
        if !bootstrap::ensure(maintenance::webview_bootstrapper().as_deref()) {
            return;
        }
    }
    tauri::Builder::default()
        .manage(maintenance::State::default())
        .invoke_handler(tauri::generate_handler![
            maintenance::maintenance_context,
            maintenance::maintenance_start,
            maintenance::maintenance_cancel,
            maintenance::maintenance_progress
        ])
        .run(tauri::generate_context!())
        .expect("failed to launch Cage installer window");
}
