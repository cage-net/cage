#!/usr/bin/python3
"""Prepare and restore network settings in the systemd service network namespace."""
from __future__ import annotations

import fcntl
import json
from pathlib import Path
import subprocess
import sys


def accept_local(action: str, lease: Path) -> None:
    namespace = str(Path("/proc/self/ns/net").stat().st_ino)
    if lease.exists() and lease.read_text().strip() != namespace:
        raise ValueError("Saved network settings do not match the current service environment")
    if action == "cleanup" and not lease.exists():
        return

    directory = Path("/run/cage-network")
    directory.mkdir(mode=0o700, exist_ok=True)
    setting = Path("/proc/sys/net/ipv4/conf/lo/accept_local")
    state = directory / f"{namespace}.json"
    # Keep the lock file so waiting processes and new callers lock the same inode.
    with (directory / f"{namespace}.lock").open("a+") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        record = json.loads(state.read_text()) if state.exists() else {
            "original": setting.read_text().strip(), "owners": [],
        }
        if record["original"] not in ("0", "1"):
            raise ValueError("Saved network settings are invalid")
        owners = [owner for owner in record["owners"] if Path(owner).exists()]
        if action == "prepare":
            lease.write_text(namespace + "\n")
            if str(lease) not in owners:
                owners.append(str(lease))
        else:
            owners = [owner for owner in owners if owner != str(lease)]

        if owners:
            record["owners"] = owners
            temporary = state.with_suffix(".tmp")
            temporary.write_text(json.dumps(record) + "\n")
            temporary.replace(state)
            if action == "prepare":
                # Save the restore record first so ExecStopPost can undo the registration if writing fails.
                setting.write_text("1\n")
        else:
            # Preserve changes made by another administrator.
            if setting.read_text().strip() == "1" and record["original"] == "0":
                setting.write_text("0\n")
            state.unlink(missing_ok=True)
        if action == "cleanup":
            lease.unlink(missing_ok=True)


def merge_settings(base: dict, patch: dict) -> dict:
    """Merge objects field by field, replacing arrays and scalars."""
    result = dict(base)
    for name, value in patch.items():
        if isinstance(value, dict):
            inherited = result.get(name)
            result[name] = merge_settings(inherited if isinstance(inherited, dict) else {}, value)
        else:
            result[name] = value
    return result


def linux_capture(config: dict) -> dict | None:
    """Return the enabled Linux driver section; absence or false means listeners only."""
    capture = config.get("capture", {})
    if not isinstance(capture, dict):
        raise ValueError("Capture configuration must be an object")
    if "ebpf" not in capture:
        return None
    driver = capture["ebpf"]
    if not isinstance(driver, dict) or not isinstance(driver.get("enabled", True), bool):
        raise ValueError("Invalid Linux capture configuration")
    return driver if driver.get("enabled", True) else None


def main() -> None:
    action, binary, configuration, marker = sys.argv[1:]
    if action not in ("prepare", "cleanup"):
        raise ValueError("Invalid service network action")
    lease = Path(marker)
    capture_marker = lease.with_suffix(".capture")
    namespace = str(Path("/proc/self/ns/net").stat().st_ino)
    if action == "cleanup":
        try:
            # Restore from the startup record because the configuration may have changed or become invalid.
            if capture_marker.exists():
                if capture_marker.read_text().strip() != namespace:
                    raise ValueError("Saved capture settings do not match the current service environment")
                subprocess.run([binary, "linux", "recover"], check=True)
        finally:
            accept_local(action, lease)
        capture_marker.unlink(missing_ok=True)
        return

    path = Path(configuration)
    config = json.loads(path.read_text()) if path.exists() else {}
    if not isinstance(config, dict):
        raise ValueError("Service configuration must be an object")
    platforms = config.get("platforms", {})
    if not isinstance(platforms, dict):
        raise ValueError("Platform configuration must be an object")
    if "linux" in platforms:
        settings = platforms["linux"]
        if not isinstance(settings, dict):
            raise ValueError("Linux platform configuration must be an object")
        config = merge_settings(config, settings)
    capture = linux_capture(config)
    if capture is not None:
        capture_marker.write_text(namespace + "\n")
        subprocess.run([binary, "linux", "recover"], check=True)
        if capture.get("local", False):
            accept_local(action, lease)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"Could not apply service network settings: {error}", file=sys.stderr)
        raise SystemExit(1)
