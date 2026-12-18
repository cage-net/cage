#!/usr/bin/env bash
# Install, update, or manage Cage as a systemd service.
set -euo pipefail
action=${1:-status}
service_name=${CAGE_SERVICE_NAME:-cage}
[[ $service_name =~ ^[a-zA-Z0-9_-]+$ ]] || { echo 'Invalid service name' >&2; exit 1; }
control_group=${CAGE_CONTROL_GROUP:-cage}
root=${CAGE_INSTALL_ROOT:-/opt/cage}
state=${CAGE_STATE_ROOT:-/var/lib/cage}
config=${CAGE_CONFIG_ROOT:-/etc/$service_name}
unit=/etc/systemd/system/$service_name.service
endpoint=/run/$service_name/control.sock
scripts=$(cd "$(dirname "$0")" && pwd)
network_helper=$root/service-network.py
network_lease=/run/$service_name/accept-local.lease
case "$action" in
  status) systemctl status "$service_name" --no-pager; "$root/cage" ctl --endpoint "$endpoint" status; exit ;;
  start|stop) [[ $EUID == 0 ]] || { echo 'Managing the service requires root privileges' >&2; exit 1; }; systemctl "$action" "$service_name"; exit ;;
  uninstall) [[ $EUID == 0 ]] || exit 1; systemctl disable --now "$service_name"; rm -f -- "$unit"; systemctl daemon-reload; echo 'Service removed. The executable, configuration, and backups were kept.'; exit ;;
  install|update) ;;
  *) echo 'Usage: linux-service.sh install <binary> <control-user> [capture-config.json] | update <binary> | start | stop | status | uninstall' >&2; exit 1 ;;
esac
[[ $EUID == 0 ]] || { echo 'Managing the service requires root privileges' >&2; exit 1; }
source=$(realpath "${2:?Specify the backend executable}")
[[ -f $scripts/linux-service-network.py ]] || { echo 'The service network helper is missing' >&2; exit 1; }
[[ -f $source && -x $source ]] || { echo 'Invalid backend executable' >&2; exit 1; }
version=$("$source" version --json)
python3 -c 'import json,sys; assert json.loads(sys.argv[1])["protocolVersion"] == 1' "$version"
[[ $action != update || -f $unit ]] || { echo 'The background service is not installed' >&2; exit 1; }
[[ $action != install || ! -f $unit ]] || { echo 'The service is already installed. Use update.' >&2; exit 1; }
install -d -m 0755 "$root"
install -d -m 0700 "$state" "$state/backups" "$config"
stamp=$(date +%Y%m%d-%H%M%S-%N)
backup="$state/backups/$stamp"
install -d -m 0700 "$backup"
staged="$root/.cage-$stamp"
install -m 0755 "$source" "$staged"
cmp "$source" "$staged"
was_running=false
systemctl is-active --quiet "$service_name" && was_running=true
# Drop outgoing TCP and UDP in the capture scope while switching backends to prevent direct egress.
# Apply the rule only while proxying is enabled. It survives unexpected interruption and must then be removed manually.
gap_table=cage_gap
gap=false
gap_on() {
  local rules
  rules=$(python3 - "$scripts/linux-service-network.py" "$config/config.json" "$state/state.json" "$gap_table" <<'PY'
import importlib.util, json, sys
from pathlib import Path

helper, configuration, saved, table = sys.argv[1:]
spec = importlib.util.spec_from_file_location("network", helper)
network = importlib.util.module_from_spec(spec)
spec.loader.exec_module(network)
config = json.loads(Path(configuration).read_text())
settings = config.get("platforms", {}).get("linux")
if isinstance(settings, dict):
    config = network.merge_settings(config, settings)
capture = network.linux_capture(config)
bypass = config.get("capture", {}).get("bypass", {})
enabled = Path(saved).exists() and json.loads(Path(saved).read_text()).get("enabled")
if not enabled or capture is None:
    sys.exit()

def items(values):
    return ", ".join(str(value) for value in values)

def by_family(networks):
    return [n for n in networks if ":" not in n], [n for n in networks if ":" in n]

# Match eBPF capture: TCP and UDP only, excluding DHCP, local, link-local, and multicast destinations.
common = [
    "meta l4proto != { tcp, udp } accept",
    "udp sport { 67, 68 } udp dport { 67, 68 } accept",
    "udp sport { 546, 547 } udp dport { 546, 547 } accept",
    "ip daddr { 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/3 } accept",
    "ip6 daddr { ::/127, fe80::/10, ff00::/8 } accept",
]
for family, networks in zip(("ip", "ip6"), by_family(bypass.get("cidrs") or [])):
    common += [f"{family} daddr {network} accept" for network in networks]
if bypass_ports := bypass.get("ports") or []:
    # Allow replies from local services by source port, such as SSH.
    common += [f"th dport {{ {items(bypass_ports)} }} accept", f"th sport {{ {items(bypass_ports)} }} accept"]
if ports := capture.get("ports") or []:
    common.append(f"th dport != {{ {items(ports)} }} accept")
for family, networks in zip(("ip", "ip6"), by_family(capture.get("destinations") or [])):
    common += [f"{family} daddr {network} drop" for network in networks]

local = ['oifname "lo" accept']
inbound = next((item for item in config.get("inbounds", []) if item.get("name") == capture.get("inbound")), {})
if inbound.get("bypassMark") is not None:
    local.append(f"meta mark {inbound['bypassMark']} accept")
if uids := capture.get("bypassUids") or []:
    local.append(f"meta skuid {{ {items(uids)} }} accept")
chains = []
if capture.get("local"):
    chains.append(("output", local + common))
if interfaces := capture.get("interfaces") or []:
    names = items(json.dumps(name) for name in interfaces)
    chains.append(("forward", [f"iifname != {{ {names} }} accept"] + common))
if not chains:
    sys.exit()
print(f"table inet {table} {{}}\ndelete table inet {table}\ntable inet {table} {{")
for hook, rules in chains:
    print(f"  chain {hook} {{\n    type filter hook {hook} priority filter; policy accept;")
    print("\n".join(f"    {rule}" for rule in rules))
    print("  }")
print("}")
PY
  ) || return 1
  [[ -n $rules ]] || return 0
  nft -f - <<<"$rules" || return 1
  gap=true
}
gap_off() {
  $gap || return 0
  if nft delete table inet "$gap_table"; then
    gap=false
  else
    echo "Could not remove the temporary capture block. Run nft delete table inet $gap_table" >&2
  fi
}
if $was_running; then
  gap_on || { rm -f -- "$staged"; echo 'Update canceled because the temporary capture block could not be installed' >&2; exit 1; }
fi
if [[ -f $unit ]]; then systemctl stop "$service_name"; fi
for path in "$root/cage" "$network_helper" "$config/config.json" "$state/state.json" "$unit"; do
  [[ ! -f $path ]] || cp -p "$path" "$backup/$(basename "$path")"
done
rollback() {
  local code=$?
  trap - ERR
  systemctl stop "$service_name" || true
  if [[ -f $backup/$service_name.service ]]; then
    for path in "$root/cage" "$network_helper" "$config/config.json" "$state/state.json" "$unit"; do
      [[ ! -f $backup/$(basename "$path") ]] || cp -p "$backup/$(basename "$path")" "$path"
    done
    [[ -f $backup/service-network.py ]] || rm -f -- "$network_helper"
    systemctl daemon-reload
    if $was_running && systemctl start "$service_name"; then gap_off; fi
  else
    systemctl disable "$service_name" 2>/dev/null || true
    rm -f -- "$unit"
    systemctl daemon-reload
  fi
  echo "Service installation failed. Backup: $backup" >&2
  if $gap; then echo "The capture block is still active. Run nft delete table inet $gap_table after restoring the service." >&2; fi
  exit "$code"
}
trap rollback ERR
install -m 0755 "$scripts/linux-service-network.py" "$network_helper"
network_lines="ExecStartPre=$network_helper prepare $root/cage $config/config.json $network_lease
ExecStopPost=$network_helper cleanup $root/cage $config/config.json $network_lease"
if [[ $action == install ]]; then
  control_user=${3:?Specify the control user}
  id "$control_user" >/dev/null
  getent group "$control_group" >/dev/null || groupadd --system "$control_group"
  if [[ " $(id -nG "$control_user") " != *" $control_group "* ]]; then usermod -a -G "$control_group" "$control_user"; fi
  capture=${4:-}
  if [[ -n $capture ]]; then
    python3 -c 'import json,sys; assert "ebpf" in json.loads(sys.argv[1]).get("features", []), "The backend was built without eBPF support"' "$version"
  fi
  # Update the capture backend and scope while preserving other settings.
  if [[ -n $capture ]]; then
    python3 - "$config/config.json" "$capture" <<'PY'
import json, sys
from pathlib import Path
config, capture = Path(sys.argv[1]), Path(sys.argv[2])
current = json.loads(config.read_text()) if config.exists() else {}
driver = json.loads(capture.read_text())
if not isinstance(driver, dict):
    raise ValueError('Linux capture configuration must be an object')
layer = current
if 'platforms' in current:
    platforms = current['platforms']
    if not isinstance(platforms, dict) or not isinstance(platforms.get('linux', {}), dict):
        raise ValueError('Linux platform configuration must be an object')
    layer = platforms.setdefault('linux', {})
layer.setdefault('capture', {})['ebpf'] = driver
config.write_text(json.dumps(current, indent=2, ensure_ascii=False) + '\n')
PY
    chmod 0600 "$config/config.json"
  elif [[ ! -f $config/config.json ]]; then
    # Without an enabled driver, the configuration selects regular listeners.
    printf '{}\n' > "$config/config.json"
    chmod 0600 "$config/config.json"
  fi
  cat > "$unit" <<UNIT
[Unit]
Description=Cage runtime
After=network.target
StartLimitIntervalSec=120
StartLimitBurst=5

[Service]
Type=notify
NotifyAccess=main
User=root
Group=$control_group
UMask=0027
RuntimeDirectory=$service_name
RuntimeDirectoryMode=0750
ExecStart=$root/cage daemon --config $config/config.json --state $state/state.json --endpoint $endpoint
$network_lines
# Send SIGTERM to the main process first. The guard cleans up capture when its pipe closes.
KillMode=mixed
TimeoutStartSec=40
TimeoutStopSec=40
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
UNIT
else
  # Migrate older services to the shared hooks while preserving other unit settings and custom hooks.
  python3 - "$unit" "$root/cage" "$network_helper" "$network_lines" <<'PY'
import sys
from pathlib import Path

unit, binary, helper, hooks = sys.argv[1:]
path = Path(unit)
lines = path.read_text().splitlines()
legacy = {f'ExecStartPre={binary} linux recover', f'ExecStopPost={binary} linux recover'}
lines = [line for line in lines if line not in legacy
         and not line.startswith((f'ExecStartPre={helper} ', f'ExecStopPost={helper} '))]
position = lines.index('[Service]') + 1
lines[position:position] = hooks.splitlines()
path.write_text('\n'.join(lines) + '\n')
PY
fi
mv -f "$staged" "$root/cage"
systemctl daemon-reload
systemctl start "$service_name"
reply=$("$root/cage" ctl --endpoint "$endpoint" status)
python3 - "$reply" "$version" "$state/state.json" <<'PY'
import json,sys
from pathlib import Path
status=json.loads(sys.argv[1])['status']
assert status['backendVersion']==json.loads(sys.argv[2])['version']
path=Path(sys.argv[3])
if path.exists():
    saved=json.loads(path.read_text())
    assert status['enabled']==saved['enabled'] and status['revision']==saved['revision']
PY
gap_off
trap - ERR
echo "Background service is ready. Backup: $backup"
if [[ $action == install ]]; then echo 'The control user gains access after signing in again. Run systemctl enable cage to start the service at boot.'; fi
