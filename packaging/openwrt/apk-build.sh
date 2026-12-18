#!/bin/sh
set -eu
version=$1 arch=$2 commit=$3 epoch=$4 package=$5 project_url=${6:-}
sh /work/test-lifecycle.sh /work
apk version --check "$version"
mkdir -p /out
chown -R 0:0 /work/root
find /work/root -exec touch -h -d "@$epoch" {} +
cd /work/root
find . -type f | sed 's|^\.|/|; s|^//|/|' | sort > /work/list
cp /work/list lib/apk/packages/cage.list
printf '/lib/apk/packages/cage.list\n' >> lib/apk/packages/cage.list
# Follow OpenWrt's compatibility format, preserving the root and all parent directory entries.
set -- apk mkpkg --compat 3.0.0_pre1 --compression deflate:9 \
  --info 'name:cage' --info "version:$version" --info "arch:$arch" \
  --info 'description:Cage proxy runtime' --info 'license:Apache-2.0' \
  --info 'origin:cage' \
  --info "repo-commit:$commit" --info "build-time:$epoch" \
  --info 'depends:ca-bundle procd ip-full nftables kmod-nft-tproxy jsonfilter resolveip' \
  --script pre-install:/work/pre-install --script pre-upgrade:/work/pre-install \
  --script post-install:/work/post-install --script post-upgrade:/work/post-install \
  --script pre-deinstall:/work/pre-deinstall \
  --files /work/root --output "/out/$package"
if [ -n "$project_url" ]; then set -- "$@" --info "url:$project_url"; fi
SOURCE_DATE_EPOCH=$epoch "$@"
apk verify --allow-untrusted "/out/$package"
mkdir -p /verify
apk extract --allow-untrusted --destination /verify "/out/$package"
find /work/root -type f | while IFS= read -r path; do
  cmp "/verify${path#/work/root}" "$path"
done
