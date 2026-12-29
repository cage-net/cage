#!/usr/bin/env bash
# Stage 2 (isolated credentials, zero hooks/tests): Verify OpenWrt staging receipt,
# evaluate release/signing-policy.json (fail-closed), optionally sign the APK v3 package
# inside the pinned Alpine image using `apk adbsign` and strictly verify with `apk verify`
# (NEVER `--allow-untrusted` on signed packages), and write receipt-<platform>.json.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"

staging=
output=
index_output=
channel=${CAGE_RELEASE_CHANNEL:-dry-run}

usage() {
  echo 'Usage: sign-openwrt.sh --staging DIR --output DIR [--index-output DIR] [--channel stable|prerelease|dry-run]'
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --staging|--output|--index-output|--channel)
      [[ $# -ge 2 && -n $2 ]] || { usage >&2; exit 1; }
      case "$1" in
        --staging) staging=$2 ;;
        --output) output=$2 ;;
        --index-output) index_output=$2 ;;
        --channel) channel=$2 ;;
      esac
      shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 1 ;;
  esac
done

[[ -n $staging && -n $output ]] || { usage >&2; exit 1; }
staging=$(cd "$staging" && pwd)

# Validate staging receipt, exact file set, SHA-256, and resolve policy-driven signing mode.
meta=$(node --input-type=module -e "
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { resolveOpenWrtSigning } from './scripts/release/lib/signing.mjs';

const stagingDir = process.argv[1];
const channel = process.argv[2];
const receiptPath = path.join(stagingDir, 'staging-receipt.json');
if (!fs.existsSync(receiptPath)) throw new Error('Missing OpenWrt staging-receipt.json');
const receipt = JSON.parse(fs.readFileSync(receiptPath, 'utf8'));
if (receipt.schema !== 1 || receipt.stage !== 'build') throw new Error('Invalid OpenWrt staging receipt');
if (!['openwrt-aarch64', 'openwrt-x86_64'].includes(receipt.platform)) {
  throw new Error('Unexpected OpenWrt platform: ' + receipt.platform);
}
if (process.env.GITHUB_SHA && receipt.commit && receipt.commit !== process.env.GITHUB_SHA) {
  throw new Error('Staging receipt commit mismatch');
}
const actual = fs.readdirSync(stagingDir).filter(n => n !== 'staging-receipt.json' && n !== 'SHA256SUMS').sort();
if (!Array.isArray(receipt.files) || receipt.files.length !== 1) throw new Error('OpenWrt staging must contain exactly one APK file');
const entry = receipt.files[0];
if (actual.length !== 1 || actual[0] !== entry.path || !/^cage-openwrt-[0-9A-Za-z._~+-]+_(aarch64_cortex-a53|x86_64)\.apk$/.test(entry.path)) {
  throw new Error('Unexpected file set in OpenWrt staging: ' + JSON.stringify(actual));
}
const expectedArch = receipt.platform === 'openwrt-x86_64' ? 'x86_64' : 'aarch64_cortex-a53';
if (receipt.arch !== expectedArch || entry.path !== 'cage-openwrt-' + receipt.apkVersion + '_' + expectedArch + '.apk') {
  throw new Error('OpenWrt staging receipt version or architecture mismatch');
}
const full = path.join(stagingDir, entry.path);
const stat = fs.lstatSync(full);
if (!stat.isFile() || stat.isSymbolicLink()) throw new Error('OpenWrt APK must be a regular file');
const sha256 = crypto.createHash('sha256').update(fs.readFileSync(full)).digest('hex');
if (sha256 !== entry.sha256) throw new Error('OpenWrt staging APK SHA-256 mismatch');
const signing = resolveOpenWrtSigning(process.env, { platform: receipt.platform, channel });
console.log(JSON.stringify({
  platform: receipt.platform,
  target: receipt.target,
  arch: receipt.arch,
  version: receipt.version,
  apkVersion: receipt.apkVersion,
  commit: receipt.commit,
  file: entry.path,
  osSigning: signing.osSigning,
}));
" "$staging" "$channel")

platform=$(node -e "console.log(JSON.parse(process.argv[1]).platform)" "$meta")
target=$(node -e "console.log(JSON.parse(process.argv[1]).target)" "$meta")
arch=$(node -e "console.log(JSON.parse(process.argv[1]).arch)" "$meta")
version=$(node -e "console.log(JSON.parse(process.argv[1]).version)" "$meta")
apk_version=$(node -e "console.log(JSON.parse(process.argv[1]).apkVersion)" "$meta")
commit=$(node -e "console.log(JSON.parse(process.argv[1]).commit)" "$meta")
package=$(node -e "console.log(JSON.parse(process.argv[1]).file)" "$meta")
os_signing=$(node -e "console.log(JSON.parse(process.argv[1]).osSigning)" "$meta")

make_index=no
if [[ $channel == stable && -n $index_output ]]; then
  [[ $os_signing == apk-signed ]] || { echo 'Stable feed requires signed APKs' >&2; exit 1; }
  make_index=yes
fi

rm -rf "$output"
mkdir -p "$output"
output=$(cd "$output" && pwd)

if [[ $os_signing == 'apk-signed' ]]; then
  image=${CAGE_APK_IMAGE:-$(node -e "const fs=require('node:fs'); console.log(JSON.parse(fs.readFileSync('release/vendor-inputs.json','utf8')).openwrtApkImage)")}
  [[ $image == *@sha256:* ]] || { echo "OpenWrt APK image must be pinned by @sha256 digest: $image" >&2; exit 1; }
  command -v docker >/dev/null || { echo 'Docker is required to sign the OpenWrt APK' >&2; exit 1; }
  docker info >/dev/null

  work=$(mktemp -d "${TMPDIR:-/tmp}/cage-apk-sign.XXXXXX")
  container=
  cleanup() {
    [[ -z $container ]] || docker rm -f "$container" >/dev/null 2>&1 || true
    rm -rf "$work"
  }
  trap cleanup EXIT

  mkdir -p "$work/keys"
  cp "$staging/$package" "$work/$package"
  umask 077
  printf '%s\n' "$OPENWRT_APK_PUBLIC_KEY" > "$work/keys/cage.pub"
  umask 022

  cat > "$work/sign.sh" <<'EOF'
#!/bin/sh
set -eu
package=$1
umask 077
cat > /tmp/sign-key.pem
umask 022
# Stage 1 supplies an unsigned APK checked against its receipt above. Only
# adbsign may read an unsigned input. The output must pass strict verification.
apk adbsign --allow-untrusted --reset-signatures --sign-key /tmp/sign-key.pem "/work/$package"
apk verify --keys-dir /work/keys "/work/$package"
mkdir -p /out
cp "/work/$package" "/out/$package"
if [ "$2" = yes ]; then
  cd /out
  apk mkndx --keys-dir /work/keys --sign-key /tmp/sign-key.pem -o Packages.adb "$package"
  apk verify --keys-dir /work/keys Packages.adb
  apk adbdump --format json Packages.adb > index.json
  sha256sum "$package" Packages.adb > SHA256SUMS
fi
EOF

  # Isolated signing container: NEVER executes package scripts or hooks.
  container=$(docker create -i --network none --tmpfs /tmp "$image" sh /work/sign.sh "$package" "$make_index")
  docker cp "$work/." "$container:/work"
  printf '%s\n' "$OPENWRT_APK_SIGN_KEY" | docker start -ai "$container"
  if [[ $make_index == yes ]]; then
    docker cp "$container:/out/index.json" "$work/index.json"
    node - "$work/index.json" "$arch" "$apk_version" <<'JS'
const { packages } = JSON.parse(require('node:fs').readFileSync(process.argv[2], 'utf8'))
const [entry] = packages
if (packages.length !== 1 || entry.name !== 'cage' || entry.arch !== process.argv[3] || entry.version !== process.argv[4]) {
  throw new Error('Signed index does not match the expected Cage APK')
}
JS
    mkdir -p "$index_output"
    docker cp "$container:/out/Packages.adb" "$index_output/Packages.adb"
    docker cp "$container:/out/SHA256SUMS" "$index_output/SHA256SUMS"
  fi
  docker cp "$container:/out/$package" "$output/$package"
else
  cp "$staging/$package" "$output/$package"
fi

node -e "
const fs = require('node:fs');
const crypto = require('node:crypto');
const path = require('node:path');
const outDir = process.argv[1];
const file = process.argv[2];
const bytes = fs.readFileSync(path.join(outDir, file));
const sha256 = crypto.createHash('sha256').update(bytes).digest('hex');
const osSigning = process.argv[9];
const receipt = {
  schema: 1,
  stage: 'sign',
  platform: process.argv[3],
  target: process.argv[4],
  arch: process.argv[5],
  version: process.argv[6],
  apkVersion: process.argv[7],
  channel: process.argv[8],
  commit: process.argv[10],
  osSigning,
  assets: [{
    file,
    size: bytes.length,
    sha256,
    role: 'openwrt-apk',
    updatable: false,
    osSigning,
  }],
};
fs.writeFileSync(path.join(outDir, 'receipt-' + receipt.platform + '.json'), JSON.stringify(receipt, null, 2) + '\n', 'utf8');
fs.writeFileSync(path.join(outDir, 'SHA256SUMS'), sha256 + '  ' + file + '\n', 'utf8');
" "$output" "$package" "$platform" "$target" "$arch" "$version" "$apk_version" "$channel" "$os_signing" "$commit"

printf 'OpenWrt Stage 2 complete: %s/%s (osSigning=%s)\n' "$output" "$package" "$os_signing"
