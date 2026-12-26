#!/usr/bin/env bash
# Stage 1 (zero secrets): Build an unsigned OpenWrt APK inside the pinned Alpine
# container, run lifecycle hook tests and byte-for-byte extraction verification,
# and write staging-receipt.json + SHA256SUMS.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"

arch=aarch64_cortex-a53
output=
version=
binary=
features_file=
project_url=${CAGE_PROJECT_URL:-}
if [[ -z $project_url && -n ${GITHUB_SERVER_URL:-} && -n ${GITHUB_REPOSITORY:-} ]]; then
  project_url="$GITHUB_SERVER_URL/$GITHUB_REPOSITORY"
fi

usage() {
  echo 'Usage: build-openwrt.sh [--arch aarch64_cortex-a53|x86_64] [--version APK_VERSION] [--output DIR] [--binary EXECUTABLE [--features-file FILE]]'
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --arch|--version|--output|--binary|--features-file)
      [[ $# -ge 2 && -n $2 ]] || { usage >&2; exit 1; }
      case "$1" in
        --arch) arch=$2 ;;
        --version) version=$2 ;;
        --output) output=$2 ;;
        --binary) binary=$2 ;;
        --features-file) features_file=$2 ;;
      esac
      shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; exit 1 ;;
  esac
done

case "$arch" in
  aarch64_cortex-a53)
    platform=openwrt-aarch64
    target=aarch64-unknown-linux-musl
    machine='ARM aarch64'
    ;;
  x86_64)
    platform=openwrt-x86_64
    target=x86_64-unknown-linux-musl
    machine='x86-64'
    ;;
  *)
    echo "Unsupported OpenWrt architecture: $arch" >&2
    usage >&2
    exit 1
    ;;
esac

output=${output:-"$root/build/staging/$platform"}
image=${CAGE_APK_IMAGE:-$(node -e "const fs=require('node:fs'); console.log(JSON.parse(fs.readFileSync('release/vendor-inputs.json','utf8')).openwrtApkImage)")}
[[ $image == *@sha256:* ]] || { echo "OpenWrt APK image must be pinned by @sha256 digest: $image" >&2; exit 1; }

command -v docker >/dev/null || { echo 'Docker is required to build the APK' >&2; exit 1; }
docker info >/dev/null

commit=$(git rev-parse HEAD)
epoch=${SOURCE_DATE_EPOCH:-$(date -u +%s)}
[[ $epoch =~ ^[0-9]+$ ]] || { echo 'Invalid SOURCE_DATE_EPOCH' >&2; exit 1; }

repo_version=$(node --input-type=module -e "import { loadCargoVersions } from './scripts/ci/check-release-contracts.mjs'; console.log(loadCargoVersions(process.cwd()).get('cli'))")
[[ -n $repo_version ]] || { echo 'Could not read workspace CLI version via cargo metadata' >&2; exit 1; }
core_version=${repo_version%%-*}
version=${version:-${core_version}_git${epoch}~${commit:0:12}-r0}
[[ $version =~ ^[0-9][0-9A-Za-z._~+-]*$ ]] || { echo "Invalid APK version: $version" >&2; exit 1; }

dirty=false
[[ -z $(git status --porcelain --untracked-files=normal) ]] || dirty=true

if [[ -z $binary ]]; then
  [[ -z $features_file ]] || { usage >&2; exit 1; }
  features=$(<release/profiles/openwrt.txt)
elif [[ -n $features_file ]]; then
  [[ -f $features_file ]] || { echo 'Build feature list not found' >&2; exit 1; }
  features=$(<"$features_file")
else
  features=$(<release/profiles/openwrt.txt)
fi
[[ $features =~ ^[a-zA-Z0-9_-]+(,[a-zA-Z0-9_-]+)*$ ]] || { echo 'Invalid build feature list' >&2; exit 1; }

if [[ -z $binary ]]; then
  command -v bun >/dev/null
  cargo zigbuild --help >/dev/null
  (
    cd apps/desktop
    bun install --frozen-lockfile
    bun run build:web
  )
  cargo zigbuild --locked --release -p cli --bin cage --no-default-features --features "$features" --target "$target"
  binary="$root/target/$target/release/cage"
fi
[[ -f $binary ]] || { echo 'Executable not found' >&2; exit 1; }

# Verify the executable before packaging so a host binary cannot be installed on the router.
description=$(file -b "$binary")
[[ $description == *'ELF 64-bit LSB'* && $description == *"$machine"* &&
   ( $description == *'statically linked'* || $description == *'static-pie linked'* ) ]] || {
  echo "Provide a statically linked $arch ELF executable" >&2
  exit 1
}

rm -rf "$output"
mkdir -p "$output"
output=$(cd "$output" && pwd)

work=$(mktemp -d "${TMPDIR:-/tmp}/cage-apk-build.XXXXXX")
container=
cleanup() {
  [[ -z $container ]] || docker rm -f "$container" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

package="cage-openwrt-${version}_${arch}.apk"
stage="$work/root"
mkdir -p "$stage/usr/bin" "$stage/usr/libexec" "$stage/etc/init.d" "$stage/etc/config" \
  "$stage/usr/share/cage/examples" \
  "$stage/usr/share/nftables.d/chain-pre/input" \
  "$stage/lib/upgrade/keep.d" "$stage/lib/apk/packages"

install -m 755 "$binary" "$stage/usr/bin/cage"
install -m 755 packaging/openwrt/cage.init "$stage/etc/init.d/cage"
install -m 644 packaging/openwrt/cage.config "$stage/etc/config/cage"
for name in cage-run cage-tproxy; do
  install -m 755 "packaging/openwrt/$name" "$stage/usr/libexec/$name"
done
install -m 644 packaging/openwrt/config.example.json "$stage/usr/share/cage/examples/config.json"
install -m 644 packaging/openwrt/tproxy.nft "$stage/usr/share/cage/examples/tproxy.nft"
install -m 644 packaging/openwrt/cage-input-bypass.nft "$stage/usr/share/nftables.d/chain-pre/input/10-cage-tproxy.nft"
printf '/etc/cage/\n' > "$stage/lib/upgrade/keep.d/cage"
printf '/etc/config/cage\n/etc/cage/config.json\n/etc/cage/tproxy.nft\n' > "$stage/lib/apk/packages/cage.conffiles"

features_json=\"${features//,/\",\"}\"
cat > "$stage/usr/share/cage/build-info.json" <<EOF
{"version":"$version","commit":"$commit","sourceDirty":$dirty,"buildTime":$epoch,"target":"$target","arch":"$arch","features":[$features_json]}
EOF

cp packaging/openwrt/apk-build.sh "$work/build.sh"
cp packaging/openwrt/pre-install packaging/openwrt/post-install packaging/openwrt/pre-deinstall packaging/openwrt/test-lifecycle.sh "$work/"

# Use docker cp for remote Docker compatibility; Stage 1 container NEVER holds signing keys.
container=$(docker create "$image" sh /work/build.sh "$version" "$arch" "$commit" "$epoch" "$package" "$project_url")
docker cp "$work/." "$container:/work"
docker start -a "$container"
docker cp "$container:/out/$package" "$output/$package"

node -e "
const fs = require('node:fs');
const crypto = require('node:crypto');
const path = require('node:path');
const file = process.argv[1];
const outDir = process.argv[2];
const bytes = fs.readFileSync(path.join(outDir, file));
const sha256 = crypto.createHash('sha256').update(bytes).digest('hex');
const receipt = {
  schema: 1,
  stage: 'build',
  platform: process.argv[3],
  target: process.argv[4],
  arch: process.argv[5],
  version: process.argv[6],
  apkVersion: process.argv[7],
  commit: process.argv[8],
  runId: process.env.GITHUB_RUN_ID || '',
  runAttempt: process.env.GITHUB_RUN_ATTEMPT || '',
  files: [{ path: file, size: bytes.length, sha256 }],
};
fs.writeFileSync(path.join(outDir, 'staging-receipt.json'), JSON.stringify(receipt, null, 2) + '\n', 'utf8');
fs.writeFileSync(path.join(outDir, 'SHA256SUMS'), sha256 + '  ' + file + '\n', 'utf8');
" "$package" "$output" "$platform" "$target" "$arch" "$repo_version" "$version" "$commit"

printf 'OpenWrt Stage 1 staging ready: %s/%s\n' "$output" "$package"
