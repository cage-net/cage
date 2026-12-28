# Application Icons

- `icon.svg`: Default light app icon source (variant 1 — pure white rounded background with dark charcoal `#141720` 45° slanted triple-bar mark).
- `icon-dark.svg`: Dark app icon source (dark charcoal rounded background with pure white triple-bar mark).
- `tray.svg`: Transparent neutral-gray tray icon source matching the app mark.
- `icon-bars.svg` / `icon-bars-dark.svg` / `tray-bars.svg`: Alternate icon set (equal-width vertical bars with wider spacing and subtle rounded corners).
- `icon-core.svg` / `icon-core-dark.svg` / `tray-core.svg`: Alternate icon set (variant 1 with a centered `6.4×6.4` 45° blue diamond core).
- `tray.png`: 32 × 32 monochrome alpha mask used on Windows, tinted dynamically in `apps/desktop/src-tauri/src/windows_tray.rs` by proxy state and taskbar theme to match macOS.
- The macOS menu bar icon is drawn directly as vector paths in `apps/macos/host/MenuBar.m` using system text, secondary text, and error colors. Keep it in sync when changing `tray.svg`.

Run `bun run icons` in `apps/desktop` to regenerate desktop icons, tray assets, and web favicons from the SVGs without building the application.
