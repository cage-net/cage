#!/usr/bin/env bash
# Verify systemd hooks using sysctls confined to the test network namespace.
set -euo pipefail
[[ $EUID == 0 ]] || { echo 'This test requires root privileges' >&2; exit 1; }
binary=$(realpath "${1:?Specify the backend executable}")
scripts=$(cd "$(dirname "$0")" && pwd)
ops_dir=$(cd "$scripts/../ops" && pwd)
temporary=$(mktemp -d /tmp/cage-network-test.XXXXXX)
namespace=cage-network-test-$$
namespace_id=''
units=()
host_value=$(sysctl -n net.ipv4.conf.lo.accept_local)
cleanup() {
  for unit in "${units[@]}"; do
    systemctl stop "$unit" >/dev/null 2>&1 || true
    systemctl reset-failed "$unit" >/dev/null 2>&1 || true
    rm -f -- "/run/systemd/system/$unit.service"
  done
  systemctl daemon-reload
  ip netns del "$namespace" || true
  if [[ -n $namespace_id ]]; then
    rm -f -- "/run/cage-network/$namespace_id.json" "/run/cage-network/$namespace_id.lock"
    rm -f -- "/run/cage-linux-$namespace_id.lock"
    rmdir /run/cage-network 2>/dev/null || true
  fi
  rm -rf -- "$temporary"
}
trap cleanup EXIT
ip netns add "$namespace"
namespace_id=$(ip netns exec "$namespace" stat -Lc %i /proc/self/ns/net)
install -m 0755 "$ops_dir/linux-service-network.py" "$temporary/network.py"
printf '{"capture":{"ebpf":{"inbound":"lan","destinations":[],"local":true}}}\n' > "$temporary/local.json"
printf '{"capture":{"ebpf":{"inbound":"lan","destinations":[],"local":false}}}\n' > "$temporary/gateway.json"
printf '{}\n' > "$temporary/listeners.json"
printf '{"capture":{"ebpf":{"inbound":"lan","destinations":[],"local":true}}}\n' > "$temporary/implicit.json"
printf '{"platforms":{"linux":{"capture":{"ebpf":{"inbound":"lan","destinations":[],"local":true}}},"windows":{"inbounds":[]}}}\n' > "$temporary/platform-local.json"
printf '{"capture":{"ebpf":{"inbound":"lan","destinations":[],"local":true}},"platforms":{"linux":{"capture":{"ebpf":{"enabled":false}}}}}\n' > "$temporary/platform-listeners.json"
value() { ip netns exec "$namespace" sysctl -n net.ipv4.conf.lo.accept_local; }
set_value() { ip netns exec "$namespace" sysctl -qw "net.ipv4.conf.lo.accept_local=$1"; }
make_unit() {
  local name=$1 configuration=$2 command=${3:-/usr/bin/true} runtime_binary=${4:-$binary} unit_type=${5:-oneshot}
  units+=("$name")
  cat > "/run/systemd/system/$name.service" <<UNIT
[Service]
Type=$unit_type
RemainAfterExit=yes
NetworkNamespacePath=/run/netns/$namespace
RuntimeDirectory=$name
UMask=0077
ExecStartPre=$temporary/network.py prepare $runtime_binary $temporary/$configuration.json /run/$name/accept-local.lease
ExecStart=$command
ExecStopPost=$temporary/network.py cleanup $runtime_binary $temporary/$configuration.json /run/$name/accept-local.lease
TimeoutStartSec=10
TimeoutStopSec=10
UNIT
  systemctl daemon-reload
}

first=cage-network-first-$$
second=cage-network-second-$$
make_unit "$first" local
make_unit "$second" local
set_value 0
systemctl start "$first"
[[ $(value) == 1 ]]
systemctl start "$second"
systemctl restart "$first"
[[ $(value) == 1 ]]
systemctl stop "$first"
[[ $(value) == 1 ]]
systemctl stop "$second"
[[ $(value) == 0 ]]

# Keep the original value of 1 on service exit.
set_value 1
systemctl start "$first"
systemctl stop "$first"
[[ $(value) == 1 ]]

# Preserve changes made later by another administrator.
systemctl start "$first"
set_value 0
systemctl stop "$first"
[[ $(value) == 0 ]]

# ExecStopPost must restore settings even if the main process fails to start.
failed=cage-network-failed-$$
make_unit "$failed" local /usr/bin/false
if systemctl start "$failed"; then echo 'systemd did not report the startup failure' >&2; exit 1; fi
[[ $(value) == 0 ]]

# Restore sysctls even if restoring capture resources fails.
recover_failed=cage-network-recover-$$
cat > "$temporary/recover" <<'RECOVER'
#!/bin/sh
test ! -f "$0.fail"
RECOVER
chmod 0755 "$temporary/recover"
make_unit "$recover_failed" local /usr/bin/true "$temporary/recover"
systemctl start "$recover_failed"
[[ $(value) == 1 ]]
touch "$temporary/recover.fail"
systemctl stop "$recover_failed" || true
[[ $(value) == 0 ]]

# Capture modes other than native capture leave the settings alone.
for mode in gateway listeners platform-listeners; do
  name=cage-network-$mode-$$
  make_unit "$name" "$mode"
  systemctl start "$name"
  [[ $(value) == 0 ]]
  systemctl stop "$name"
done

# An eBPF declaration enables capture by default when enabled is omitted.
implicit=cage-network-implicit-$$
make_unit "$implicit" implicit
systemctl start "$implicit"
[[ $(value) == 1 ]]
systemctl stop "$implicit"
[[ $(value) == 0 ]]

# Prepare and restore native capture settings in the Linux section without parsing other platforms.
platform_local=cage-network-platform-$$
make_unit "$platform_local" platform-local
systemctl start "$platform_local"
[[ $(value) == 1 ]]
systemctl stop "$platform_local"
[[ $(value) == 0 ]]

# systemd must run the stop hook even if the main process is forcibly terminated.
killed=cage-network-killed-$$
make_unit "$killed" local '/usr/bin/sleep infinity' "$binary" exec
systemctl start "$killed"
[[ $(value) == 1 ]]
systemctl kill --kill-whom=main --signal=KILL "$killed"
for attempt in {1..100}; do
  [[ $(value) != 0 ]] || break
  sleep 0.05
done
[[ $(value) == 0 ]]

# A configuration corrupted before shutdown must still allow restoration.
systemctl start "$first"
printf '{broken' > "$temporary/local.json"
systemctl stop "$first" || true
[[ $(value) == 0 ]]
[[ $(sysctl -n net.ipv4.conf.lo.accept_local) == "$host_value" ]]
printf '{"result":"passed","isolatedNamespace":true,"sharedServices":true,"restart":true,"restoreOriginal":true,"preserveExternalChange":true,"failedStartCleanup":true,"failedRecoveryCleanup":true,"killedProcessCleanup":true,"invalidConfigCleanup":true,"defaultBackend":true,"gatewayUnchanged":true,"listenersUnchanged":true,"hostUnchanged":true}\n'
