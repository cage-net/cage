#!/bin/sh
# Verify package scripts inside an isolated chroot within an Alpine container; never touches the host or router.
set -eu
hooks=${1:-/work}
testroot=$(mktemp -d)
trap 'rm -rf "$testroot"' EXIT
mkdir -p "$testroot/bin" "$testroot/lib" "$testroot/dev" "$testroot/etc/init.d" "$testroot/usr/bin" "$testroot/usr/libexec"
touch "$testroot/dev/null"
cp /bin/busybox "$testroot/bin/busybox"
cp /lib/ld-musl-*.so.1 "$testroot/lib/"
chroot "$testroot" /bin/busybox --install -s /bin
for hook in pre-install post-install pre-deinstall; do cp "$hooks/$hook" "$testroot/$hook"; done
cat > "$testroot/etc/init.d/cage" <<'EOF'
#!/bin/sh
case "$1" in
  enabled) test -f /enabled ;;
  running) test -f /running ;;
  stop) rm -f /running; echo stop >> /events ;;
  start) touch /running; echo start >> /events ;;
  enable) touch /enabled ;;
  disable) rm -f /enabled ;;
  *) exit 1 ;;
esac
EOF
chmod 755 "$testroot/etc/init.d/cage"
cp "$testroot/etc/init.d/cage" "$testroot/service.stub"
rm "$testroot/bin/pidof"
printf '#!/bin/sh\nexit 1\n' > "$testroot/bin/pidof"
printf '#!/bin/sh\ntest -f /running\n' > "$testroot/bin/nft"
chmod 755 "$testroot/bin/pidof" "$testroot/bin/nft"

# Online upgrade backs up the binary and config, and restores prior running and boot-enabled states.
mkdir "$testroot/etc/cage"
echo 'original-config' > "$testroot/etc/cage/config.json"
echo 'original-rules' > "$testroot/etc/cage/tproxy.nft"
echo 'old-binary' > "$testroot/usr/bin/cage"
touch "$testroot/enabled" "$testroot/running"
chroot "$testroot" /bin/sh /pre-install
test ! -f "$testroot/running"
backup=$(sed -n '1p' "$testroot/etc/cage/.apk-state")
cmp "$testroot/usr/bin/cage" "$testroot$backup/usr/bin/cage"
echo 'new-binary' > "$testroot/usr/bin/cage"
chroot "$testroot" /bin/sh /post-install
test -f "$testroot/running"
test -f "$testroot/enabled"
test ! -f "$testroot/etc/cage/.apk-state"
cmp "$testroot/etc/cage/config.json" "$testroot$backup/etc/cage/config.json"
cmp "$testroot/etc/cage/tproxy.nft" "$testroot$backup/etc/cage/tproxy.nft"
test "$(cat "$testroot/events")" = "$(printf 'stop\nstart')"

# When the service was stopped and disabled, upgrade does not start or enable it.
rm "$testroot/running" "$testroot/enabled" "$testroot/events"
chroot "$testroot" /bin/sh /pre-install
chroot "$testroot" /bin/sh /post-install
test ! -f "$testroot/running"
test ! -f "$testroot/enabled"
test ! -f "$testroot/events"

# Fresh install does not write live config files or start the service automatically.
rm "$testroot/etc/init.d/cage"
rm -rf "$testroot/etc/cage"
chroot "$testroot" /bin/sh /pre-install
chroot "$testroot" /bin/sh /post-install
test ! -f "$testroot/etc/cage/config.json"
test ! -f "$testroot/running"

# Offline image builds skip service and configuration actions.
rm -rf "$testroot/etc/cage"
IPKG_INSTROOT=/offline chroot "$testroot" /bin/sh /pre-install
test ! -d "$testroot/etc/cage"

# Uninstall stops and disables the service while preserving live config files.
cp "$testroot/service.stub" "$testroot/etc/init.d/cage"
mkdir -p "$testroot/etc/cage"
echo 'retained-config' > "$testroot/etc/cage/config.json"
touch "$testroot/running" "$testroot/enabled"
chroot "$testroot" /bin/sh /pre-deinstall
test ! -f "$testroot/running"
test ! -f "$testroot/enabled"
test "$(cat "$testroot/etc/cage/config.json")" = retained-config
echo 'APK upgrade scripts verified'
