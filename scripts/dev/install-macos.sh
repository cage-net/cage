#!/bin/zsh
# Build and install Cage, then activate its macOS network extension.
set -euo pipefail

# Run from any directory. Supply a configuration file to start transparent proxying after installation.
workspace_dir=${0:A:h:h:h}
config_path=''
if [[ $# -eq 1 && ( "$1" == '--help' || "$1" == '-h' ) ]]; then
  print 'Usage: scripts/dev/install-macos.sh [config.json]'
  print 'Builds, installs, and opens Cage. A configuration file also starts transparent proxying.'
  exit 0
fi
if [[ $# -gt 1 ]]; then
  print -u2 'Usage: scripts/dev/install-macos.sh [config.json]'
  exit 2
fi
if [[ $# -eq 1 ]]; then
  config_path=${1:A}
  [[ -f "$config_path" && -r "$config_path" ]] || { print -u2 'The configuration file is missing or unreadable.'; exit 2; }
fi
[[ $(uname -s) == Darwin ]] || { print -u2 'This script requires macOS.'; exit 1; }
[[ $EUID -ne 0 ]] || { print -u2 'Run as the logged-in user without sudo.'; exit 1; }
for tool in bun node cargo rustc clang swiftc xcrun codesign ditto osascript pgrep open systemextensionsctl; do
  command -v "$tool" >/dev/null || { print -u2 "Required command not found: $tool"; exit 1; }
done
xcrun --find swiftc >/dev/null
[[ -w /Applications ]] || { print -u2 'Installation canceled because /Applications is not writable.'; exit 1; }

product_name=$(node -p 'require(process.argv[1]).productName' "$workspace_dir/apps/desktop/src-tauri/tauri.conf.json")
app_name="$product_name.app"
installed="/Applications/$app_name"
extension_name=rs.cage.desktop.network-extension.systemextension
source_plist="$workspace_dir/apps/macos/extension/Info.plist"
installed_plist="$installed/Contents/Library/SystemExtensions/$extension_name/Contents/Info.plist"
bundle="$workspace_dir/target/release/bundle/macos/$app_name"
stamp=$(date +%Y%m%d-%H%M%S)-$$
staged="/Applications/.Cage-install-$stamp.app"
backup="$workspace_dir/build/install-backups/Cage-$stamp.app"
lock_dir="$workspace_dir/build/macos-install.lock"
old_moved=0
replacement_verified=0

[[ ! -L "$installed" ]] || { print -u2 'Installation canceled because the destination is a symbolic link.'; exit 1; }
mkdir -p "$workspace_dir/build"
mkdir "$lock_dir" 2>/dev/null || {
  print -u2 "Another installation is active or left a lock directory: $lock_dir"
  exit 1
}

cleanup() {
  local result=$?
  trap - EXIT
  if (( old_moved && ! replacement_verified )); then
    print -u2 'Installation did not finish. Restoring the previous application.'
    if [[ -e "$installed" ]]; then
      mv "$installed" "$workspace_dir/build/install-backups/Cage-failed-$stamp.app" || {
        print -u2 "Could not restore the previous application. Backup: $backup"
        exit 1
      }
    fi
    mv "$backup" "$installed" || {
      print -u2 "Could not restore the previous application. Backup: $backup"
      exit 1
    }
  fi
  [[ ! -d "$staged" ]] || rm -rf "$staged"
  rmdir "$lock_dir" || true
  exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

version=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$source_plist")
[[ "$version" == <-> ]] || { print -u2 'The extension build number must be a nonnegative integer.'; exit 1; }
if [[ -f "$installed_plist" ]]; then
  installed_version=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$installed_plist")
  [[ "$installed_version" == <-> ]] || { print -u2 'The installed extension build number must be a nonnegative integer.'; exit 1; }
  (( installed_version <= version )) || version=$installed_version
fi
version=$((version + 1))
/usr/libexec/PlistBuddy -c "Set :CFBundleVersion $version" "$source_plist"
print "Building Cage (extension build $version)"
bun install --cwd "$workspace_dir/apps/desktop" --frozen-lockfile
bun install --cwd "$workspace_dir/apps/installer" --frozen-lockfile
node "$workspace_dir/scripts/release/package-local.mjs" macos --app-only
codesign --verify --deep --strict "$bundle"
ditto "$bundle" "$staged"
codesign --verify --deep --strict "$staged"

proxy_enabled=0
if [[ -d "$installed" ]]; then
  print 'Stopping the background service and quitting the previous application'
  [[ "$("$installed/Contents/MacOS/desktop" ctl status)" != *'"phase":"connected"'* ]] || proxy_enabled=1
  # Shutdown preserves the proxy setting. Use stop to turn off proxying on older versions without shutdown.
  stop_result=$("$installed/Contents/MacOS/desktop" ctl shutdown 2>/dev/null) ||
    stop_result=$("$installed/Contents/MacOS/desktop" ctl stop)
  print -r -- "$stop_result"
  [[ "$stop_result" != *'"phase":"connecting"'* &&
     "$stop_result" != *'"phase":"connected"'* &&
     "$stop_result" != *'"phase":"disconnecting"'* ]] || {
    print -u2 'Installation canceled because proxying is still running.'
    exit 1
  }
  if pgrep -fx "$installed/Contents/MacOS/desktop" >/dev/null; then
    previous_id=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$installed/Contents/Info.plist")
    osascript -e 'on run argv' -e 'tell application id (item 1 of argv) to quit' -e 'end run' "$previous_id"
  fi
  for attempt in {1..40}; do
    pgrep -fx "$installed/Contents/MacOS/desktop" >/dev/null || break
    sleep 0.25
  done
  if pgrep -fx "$installed/Contents/MacOS/desktop" >/dev/null; then
    print -u2 'Installation canceled because Cage is still running.'
    exit 1
  fi
  mkdir -p "${backup:h}"
  mv "$installed" "$backup"
  old_moved=1
  print "Previous application backed up to: $backup"
fi

print 'Installing Cage'
mv "$staged" "$installed"
codesign --verify --deep --strict "$installed"
replacement_verified=1
print 'Activating the network extension'
if ! "$installed/Contents/MacOS/desktop" ctl activate; then
  open "$installed"
  print -u2 'Cage is installed, but extension activation is pending. If macOS requests approval, approve the extension in System Settings and try again.'
  print -u2 "Retry with: ${(q)installed}/Contents/MacOS/desktop ctl activate"
  exit 1
fi
extension_state=$(systemextensionsctl list)
print -r -- "$extension_state"
extension_ready=0
for extension_line in ${(f)extension_state}; do
  if [[ "$extension_line" == *'rs.cage.desktop.network-extension ('*"/$version)"*'[activated enabled]'* ]]; then
    extension_ready=1
    break
  fi
done
if (( ! extension_ready )); then
  open "$installed"
  print -u2 "Cage is installed, but extension build $version is not enabled. Check System Settings for approval or restart requirements."
  exit 1
fi
if [[ -n "$config_path" ]]; then
  print 'Starting transparent proxying'
  "$installed/Contents/MacOS/desktop" ctl start -c "$config_path"
elif (( proxy_enabled )); then
  print 'Restoring the background service'
  "$installed/Contents/MacOS/desktop" ctl restore
fi
open "$installed"
"$installed/Contents/MacOS/desktop" ctl status
print 'Build and installation complete. Cage is open.'
