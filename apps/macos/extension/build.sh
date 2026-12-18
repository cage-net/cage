#!/bin/zsh
set -euo pipefail

source_dir=${0:A:h}
workspace_dir=${source_dir:h:h:h}
output_dir="$workspace_dir/build/macos"
extension="$output_dir/rs.cage.desktop.network-extension.systemextension"

mkdir -p "$extension/Contents/MacOS" "$extension/Contents/Resources"
# The extension is staged in place during local builds.
rm -rf "$extension/Contents/Resources/geo" "$extension/Contents/Resources/en.lproj" "$extension/Contents/Resources/zh-Hans.lproj"
cp -R "$source_dir/l10n/en.lproj" "$source_dir/l10n/zh-Hans.lproj" "$extension/Contents/Resources/"
cp "$source_dir/Info.plist" "$extension/Contents/Info.plist"
version=$(/usr/libexec/PlistBuddy -c "Print :CFBundleVersion" "$extension/Contents/Info.plist")
/usr/libexec/PlistBuddy -c "Set :NetworkExtension:NEMachServiceName group.rs.cage.desktop.logs.$version" "$extension/Contents/Info.plist"
ffi_features=$(<"$workspace_dir/release/profiles/ffi-macos.txt")
if [[ -n "${CAGE_FEATURES:-}" ]]; then
  for feature in ${(s:,:)CAGE_FEATURES// /,}; do
    if [[ "$feature" == "mimalloc" || "$feature" == "jemalloc" ]]; then
      ffi_features="$ffi_features,$feature"
    fi
  done
fi
MACOSX_DEPLOYMENT_TARGET=15.0 cargo build --locked --manifest-path "$workspace_dir/Cargo.toml" -p ffi --release --no-default-features --features "$ffi_features"
node "$workspace_dir/scripts/release/build-macos-extension.mjs" "$extension/Contents/MacOS/CageNetworkExtension"
codesign --force --sign - --timestamp=none --entitlements "$source_dir/extension.entitlements" "$extension"
codesign --verify --strict "$extension"
print "Built $extension"
