#!/usr/bin/env bash
set -euo pipefail

# Use throwaway keys and an unsigned APK in the same format as Stage 1.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/staging"
image=$(node -p "require('./release/vendor-inputs.json').openwrtApkImage")
file=cage-openwrt-1.0.0-r0_x86_64.apk
docker run --rm --network none "$image" sh -ec '
  mkdir /payload
  echo fixture > /payload/test
  apk mkpkg --compat 3.0.0_pre1 --compression deflate:9 --info name:cage \
    --info version:1.0.0-r0 --info arch:x86_64 --files /payload --output /test.apk >&2
  cat /test.apk
' > "$tmp/staging/$file"
sha=$(sha256sum "$tmp/staging/$file" | cut -d' ' -f1)
cat > "$tmp/staging/staging-receipt.json" <<EOF
{"schema":1,"stage":"build","platform":"openwrt-x86_64","arch":"x86_64",
 "target":"x86_64-unknown-linux-musl","commit":"${GITHUB_SHA:-}","version":"1.0.0",
 "apkVersion":"1.0.0-r0","files":[{"path":"$file","sha256":"$sha"}]}
EOF

OPENWRT_APK_SIGN_KEY=$(openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1)
OPENWRT_APK_PUBLIC_KEY=$(openssl pkey -pubout <<< "$OPENWRT_APK_SIGN_KEY")
export OPENWRT_APK_SIGN_KEY OPENWRT_APK_PUBLIC_KEY
sign=(bash scripts/release/sign-openwrt.sh --channel stable --staging "$tmp/staging")
"${sign[@]}" --output "$tmp/good"
test -s "$tmp/good/$file"
OPENWRT_APK_PUBLIC_KEY=$(openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 | openssl pkey -pubout)
if "${sign[@]}" --output "$tmp/bad" > "$tmp/log" 2>&1; then
  echo 'Unexpected success with a different public key' >&2
  exit 1
fi
grep -q 'UNTRUSTED signature' "$tmp/log"
test ! -e "$tmp/bad/$file"
