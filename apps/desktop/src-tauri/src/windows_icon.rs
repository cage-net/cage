use base64::{Engine, engine::general_purpose::STANDARD};
use std::path::{Component, Path, Prefix};
use windows::{
    Win32::{
        Foundation::RPC_E_CHANGED_MODE,
        Graphics::Imaging::{
            CLSID_WICImagingFactory, GUID_WICPixelFormat32bppRGBA, IWICImagingFactory,
            WICConvertBitmapSource,
        },
        Storage::FileSystem::GetDriveTypeW,
        System::Com::{
            CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
            CoUninitialize,
        },
        System::WindowsProgramming::{DRIVE_FIXED, DRIVE_RAMDISK, DRIVE_REMOVABLE},
        UI::{Shell::SHDefExtractIconW, WindowsAndMessaging::HICON},
    },
    core::{HSTRING, Owned},
};

// AppIcon also passes identifiers when a process path is unavailable. Never
// search for bare filenames or ask the shell to resolve UNC/device paths.
pub fn load(path: &str) -> Option<String> {
    let path = path.strip_prefix(r"\\?\").unwrap_or(path);
    let file = Path::new(path);
    let Component::Prefix(prefix) = file.components().next()? else {
        return None;
    };
    let Prefix::Disk(letter) = prefix.kind() else {
        return None;
    };
    if !file.is_absolute() || path.contains('\0') || !file.extension()?.eq_ignore_ascii_case("exe")
    {
        return None;
    }

    // Drive letters can also point to network shares.
    let root = HSTRING::from(format!("{}:\\", char::from(letter)));
    if !matches!(
        unsafe { GetDriveTypeW(&root) },
        DRIVE_FIXED | DRIVE_REMOVABLE | DRIVE_RAMDISK
    ) {
        return None;
    }
    let (width, height, pixels) = read_icon(&HSTRING::from(path))?;
    let mut png = Vec::new();
    let mut encoder = png::Encoder::new(&mut png, width, height);
    encoder.set_color(png::ColorType::Rgba);
    let mut writer = encoder.write_header().ok()?;
    writer.write_image_data(&pixels).ok()?;
    writer.finish().ok()?;
    Some(STANDARD.encode(png))
}

struct ComGuard;

impl Drop for ComGuard {
    fn drop(&mut self) {
        unsafe { CoUninitialize() }
    }
}

fn read_icon(path: &HSTRING) -> Option<(u32, u32, Vec<u8>)> {
    // The blocking worker may already belong to an STA. Only balance our own
    // successful initialization, after all WIC objects have been released.
    unsafe {
        let result = CoInitializeEx(None, COINIT_MULTITHREADED);
        if result.is_err() && result != RPC_E_CHANGED_MODE {
            return None;
        }
        let _com = result.is_ok().then(|| ComGuard);
        let mut icon = HICON::default();
        SHDefExtractIconW(path, 0, 0, Some(&mut icon), None, 64)
            .ok()
            .ok()?;
        if icon.is_invalid() {
            return None;
        }
        let icon = Owned::new(icon);
        let factory: IWICImagingFactory =
            CoCreateInstance(&CLSID_WICImagingFactory, None, CLSCTX_INPROC_SERVER).ok()?;
        let bitmap = factory.CreateBitmapFromHICON(*icon).ok()?;
        let source = WICConvertBitmapSource(&GUID_WICPixelFormat32bppRGBA, &bitmap).ok()?;
        let (mut width, mut height) = (0, 0);
        source.GetSize(&mut width, &mut height).ok()?;
        let mut pixels = vec![0; (width * height * 4) as usize];
        source
            .CopyPixels(std::ptr::null(), width * 4, &mut pixels)
            .ok()?;
        Some((width, height, pixels))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_visible_rgba_png() {
        let path = std::env::var("SystemRoot").unwrap() + r"\explorer.exe";
        let png = STANDARD.decode(load(&path).unwrap()).unwrap();
        let mut reader = png::Decoder::new(std::io::Cursor::new(png))
            .read_info()
            .unwrap();
        let mut pixels = vec![0; reader.output_buffer_size().unwrap()];
        let info = reader.next_frame(&mut pixels).unwrap();
        assert_eq!(info.color_type, png::ColorType::Rgba);
        assert!(pixels.chunks_exact(4).any(|pixel| pixel[3] != 0));
    }

    #[test]
    fn ignores_identifiers_and_invalid_paths() {
        for path in [
            "",
            "app.exe",
            r"C:app.exe",
            r"\\server\share\app.exe",
            r"C:\missing\app.exe",
            "C:\\app.exe\0.exe",
        ] {
            assert!(load(path).is_none());
        }
    }
}
