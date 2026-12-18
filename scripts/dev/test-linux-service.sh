#!/usr/bin/env bash
# Test systemd install, upgrade, and rollback using an isolated service and directory without transparent proxying.
set -euo pipefail
[[ $EUID == 0 ]] || { echo 'This test requires root privileges' >&2; exit 1; }
binary=$(realpath "${1:?Specify the backend executable}")
control_user=${2:?Specify the control user}
scripts=$(cd "$(dirname "$0")" && pwd)
ops_dir=$(cd "$scripts/../ops" && pwd)
stamp=$(date +%s)-$$
export CAGE_SERVICE_NAME=cage-validation-$stamp
export CAGE_INSTALL_ROOT=/opt/cage-validation-$stamp
export CAGE_STATE_ROOT=/var/lib/cage-validation-$stamp
export CAGE_CONFIG_ROOT=/etc/cage-validation-$stamp
export CAGE_CONTROL_GROUP
CAGE_CONTROL_GROUP=$(id -gn "$control_user")
endpoint=/run/$CAGE_SERVICE_NAME/control.sock
temporary=$(mktemp -d /tmp/cage-service-test.XXXXXX)
cleanup() {
  bash "$ops_dir/linux-service.sh" uninstall >/dev/null 2>&1 || true
  # Remove only the verified directory created for this test.
  [[ $(realpath "$CAGE_INSTALL_ROOT") == /opt/cage-validation-* ]] && rm -rf -- "$CAGE_INSTALL_ROOT"
  [[ $(realpath "$CAGE_STATE_ROOT") == /var/lib/cage-validation-* ]] && rm -rf -- "$CAGE_STATE_ROOT"
  [[ $(realpath "$CAGE_CONFIG_ROOT") == /etc/cage-validation-* ]] && rm -rf -- "$CAGE_CONFIG_ROOT"
  [[ $(realpath "$temporary") == /tmp/cage-service-test.* ]] && rm -rf -- "$temporary"
}
trap cleanup EXIT
bash "$ops_dir/linux-service.sh" install "$binary" "$control_user"
installed=$CAGE_INSTALL_ROOT/cage
runuser -u "$control_user" -- "$installed" ctl --endpoint "$endpoint" status >/dev/null
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
printf '{"inbounds":[{"name":"local","type":"mixed","listen":"127.0.0.1:%s"}],"rules":["MATCH,DIRECT"]}\n' "$port" > "$temporary/config.json"
"$installed" ctl --endpoint "$endpoint" start -c "$temporary/config.json" >/dev/null
first_pid=$(systemctl show "$CAGE_SERVICE_NAME" -p MainPID --value)
systemctl restart "$CAGE_SERVICE_NAME"
reply=$("$installed" ctl --endpoint "$endpoint" status)
python3 -c 'import json,sys; s=json.loads(sys.argv[1])["status"]; assert s["enabled"] and s["revision"]==1' "$reply"
second_pid=$(systemctl show "$CAGE_SERVICE_NAME" -p MainPID --value)
[[ $first_pid != "$second_pid" ]]
# Simulate a legacy restore hook and verify update migration preserves custom settings.
unit=/etc/systemd/system/$CAGE_SERVICE_NAME.service
python3 - "$unit" "$installed" <<'PY'
import sys
from pathlib import Path

path, binary = Path(sys.argv[1]), sys.argv[2]
lines = path.read_text().splitlines()
lines = [f'ExecStartPre={binary} linux recover' if line.startswith('ExecStartPre=')
         else f'ExecStopPost={binary} linux recover' if line.startswith('ExecStopPost=')
         else line for line in lines]
lines.insert(lines.index('[Service]') + 1, 'Environment=CAGE_SERVICE_TEST=preserved')
path.write_text('\n'.join(lines) + '\n')
PY
bash "$ops_dir/linux-service.sh" update "$binary"
python3 - "$unit" <<'PY'
import sys
from pathlib import Path

lines = Path(sys.argv[1]).read_text().splitlines()
assert sum(line.startswith('ExecStartPre=') and 'service-network.py prepare ' in line for line in lines) == 1
assert sum(line.startswith('ExecStopPost=') and 'service-network.py cleanup ' in line for line in lines) == 1
assert 'Environment=CAGE_SERVICE_TEST=preserved' in lines
PY
before=$(sha256sum "$installed" | cut -d' ' -f1)
helper_before=$(sha256sum "$CAGE_INSTALL_ROOT/service-network.py" | cut -d' ' -f1)
cat > "$temporary/broken" <<'BROKEN'
#!/bin/sh
if [ "$1" = version ]; then printf '{"version":"0.1.0","protocolVersion":1}\n'; exit 0; fi
exit 77
BROKEN
chmod 0755 "$temporary/broken"
if bash "$ops_dir/linux-service.sh" update "$temporary/broken"; then echo 'A failed upgrade did not trigger rollback' >&2; exit 1; fi
[[ $(sha256sum "$installed" | cut -d' ' -f1) == "$before" ]]
[[ $(sha256sum "$CAGE_INSTALL_ROOT/service-network.py" | cut -d' ' -f1) == "$helper_before" ]]
reply=$("$installed" ctl --endpoint "$endpoint" status)
python3 -c 'import json,sys; s=json.loads(sys.argv[1])["status"]; assert s["enabled"] and s["revision"]==1' "$reply"
"$installed" ctl --endpoint "$endpoint" stop >/dev/null
systemctl restart "$CAGE_SERVICE_NAME"
reply=$("$installed" ctl --endpoint "$endpoint" status)
python3 -c 'import json,sys; assert not json.loads(sys.argv[1])["status"]["enabled"]' "$reply"
printf '{"result":"passed","systemdLifecycle":true,"controlUserAccess":true,"upgradeBackup":true,"failedUpgradeRollback":true,"enabledStateRestore":true,"legacyHooksMigrated":true,"customUnitSettingsPreserved":true,"networkHelperRollback":true}\n'
