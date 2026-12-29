"""Validate and assemble the stable feed from the two Stage 2 artifacts per architecture."""
import hashlib
from pathlib import Path
import re
import shutil

PLATFORMS = {"x86_64": "x86_64", "aarch64_cortex-a53": "aarch64"}
ARCHES = tuple(PLATFORMS)


def version_key(version):
    match = re.fullmatch(r"([0-9]+)\.([0-9]+)\.([0-9]+)-r([0-9]+)", version)
    if not match:
        raise ValueError("Expected a stable APK version")
    return tuple(map(int, match.groups()))


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def assemble(artifacts: Path, output: Path, version: str):
    version_key(version)
    for arch, platform in PLATFORMS.items():
        package = artifacts / f"stage2-openwrt-{platform}" / f"cage-openwrt-{version}_{arch}.apk"
        index = artifacts / f"stage2-openwrt-index-{platform}" / "Packages.adb"
        for path in (package, index):
            if not path.is_file() or path.is_symlink() or not path.stat().st_size:
                raise ValueError(f"Missing or invalid artifact: {path.name}")
        apk_sum = f"{digest(package)}  {package.name}"
        if package.with_name("SHA256SUMS").read_text().splitlines() != [apk_sum]:
            raise ValueError(f"Stage 2 APK checksum mismatch for {arch}")
        # This second inventory binds the index to the exact APK used by mkndx.
        expected = [apk_sum, f"{digest(index)}  Packages.adb"]
        if index.with_name("SHA256SUMS").read_text().splitlines() != expected:
            raise ValueError(f"Stage 2 index checksum mismatch for {arch}")
        dest = output / arch
        dest.mkdir(parents=True)
        shutil.copyfile(package, dest / f"cage-{version}.apk")
        shutil.copyfile(index, dest / index.name)
