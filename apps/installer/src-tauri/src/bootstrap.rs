//! Pre-WebView bootstrap within the downloaded Setup. The Microsoft runtime
//! installer supplies its own progress UI; no console/scripting host is involved.
use ::windows::{
    Win32::{
        System::Com::CoTaskMemFree,
        UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW},
    },
    core::{PCWSTR, PWSTR},
};
use std::{
    fs,
    io::Write,
    os::windows::{fs::OpenOptionsExt, process::CommandExt},
    process::Command,
    time::{Duration, Instant},
};
use webview2_com::Microsoft::Web::WebView2::Win32::GetAvailableCoreWebView2BrowserVersionString;

fn available() -> bool {
    let mut version = PWSTR::null();
    let result =
        unsafe { GetAvailableCoreWebView2BrowserVersionString(PCWSTR::null(), &mut version) };
    let present = result.is_ok() && !version.is_null();
    if !version.is_null() {
        unsafe {
            CoTaskMemFree(Some(version.0.cast()));
        }
    }
    present
}

pub fn ensure(bytes: Option<&[u8]>) -> bool {
    if available() {
        return true;
    }
    let result = (|| -> maintenance::Result<()> {
        let bytes = bytes
            .ok_or_else(|| maintenance::Error("embedded WebView2 bootstrapper missing".into()))?;
        let directory = std::env::temp_dir().join(format!("Cage-runtime-{}", uuid::Uuid::new_v4()));
        maintenance::inspect_directory(&directory)?;
        fs::create_dir(&directory)?;
        let executable = directory.join("MicrosoftEdgeWebview2Setup.exe");
        let mut output = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&executable)?;
        output.write_all(bytes)?;
        output.sync_all()?;
        drop(output);
        // Deny writes/deletion throughout signature validation and process creation.
        let locked = fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&executable)?;
        maintenance::windows::verify_authenticode(&executable)?;
        let mut child = Command::new(&executable)
            .arg("/install")
            .creation_flags(0x08000000)
            .spawn()?;
        drop(locked);
        let deadline = Instant::now() + Duration::from_secs(300);
        loop {
            if let Some(status) = child.try_wait()? {
                if !status.success() || !available() {
                    return Err(maintenance::Error(
                        "WebView2 installation was not completed".into(),
                    ));
                }
                break;
            }
            if Instant::now() >= deadline {
                return Err(maintenance::Error("WebView2 setup is still running".into()));
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        let _ = fs::remove_file(&executable);
        let _ = fs::remove_dir(directory);
        Ok(())
    })();
    if result.is_err() {
        let zh = prefer_chinese();
        let body = if zh {
            ::windows::core::w!(
                "尚未完成运行环境准备。请检查网络连接，完成 Microsoft Edge WebView2 安装后重新打开 Cage 安装程序。"
            )
        } else {
            ::windows::core::w!(
                "Could not prepare the runtime environment. Check your internet connection, install Microsoft Edge WebView2, and reopen the Cage installer."
            )
        };
        let title = if zh {
            ::windows::core::w!("Cage 安装")
        } else {
            ::windows::core::w!("Cage Installer")
        };
        unsafe {
            MessageBoxW(None, body, title, MB_OK | MB_ICONERROR);
        }
        return false;
    }
    true
}

fn prefer_chinese() -> bool {
    if let Some(appdata) = std::env::var_os("APPDATA") {
        let path = std::path::PathBuf::from(appdata)
            .join("rs.cage.desktop")
            .join("locale");
        if let Ok(raw) = fs::read_to_string(path)
            && let Some(explicit) = crate::maintenance::parse_explicit_locale(&raw)
        {
            return explicit == "zh-CN";
        }
    }
    unsafe extern "system" {
        fn GetUserDefaultLocaleName(lp_locale_name: *mut u16, cch_locale_name: i32) -> i32;
    }
    let mut buffer = [0u16; 85];
    // SAFETY: Win32 writes at most `buffer.len()` UTF-16 code units including the trailing NUL.
    let len = unsafe { GetUserDefaultLocaleName(buffer.as_mut_ptr(), buffer.len() as i32) };
    if len > 1 {
        let tag = String::from_utf16_lossy(&buffer[..(len as usize - 1)]);
        return crate::maintenance::parse_explicit_locale(&tag) == Some("zh-CN");
    }
    false
}
