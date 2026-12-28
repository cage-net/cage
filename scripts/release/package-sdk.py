"""Combine native CI artifacts into versioned release downloads on macOS."""
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

ARCHES = {
    "linux": ("x86_64", "aarch64"),
    "windows": ("x86_64", "aarch64"),
    "macos": ("x86_64", "aarch64"),
    "android": ("arm64-v8a", "x86_64"),
    "ios": ("",),
}


def digest(path):
    sha = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            sha.update(block)
    return sha.hexdigest()


def copy(src, dest):
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dest)


def assemble(platform, inputs, root, version, commit):
    sources = {}
    for arch in ARCHES[platform]:
        target = platform + ("-" + arch if arch else "")
        src = inputs / f"libcage-{target}-{commit}"
        if (src / "REVISION").read_text().strip() != commit:
            raise ValueError(f"Wrong revision for {target}")
        sources[arch] = src
    base = next(iter(sources.values()))
    for name in ("README.md", "example.c", "LICENSE", "REVISION"):
        copy(base / name, root / name)
    shutil.copytree(base / "include", root / "include")
    for src in sources.values():
        for h in (root / "include").rglob("*.h"):
            if h.read_text() != (src / h.relative_to(root)).read_text():
                raise ValueError(f"Inconsistent SDK header {h.name}")
    (root / "VERSION").write_text(version + "\n")
    header = (root / "include/cage.h").read_text()
    abi = re.search(r"^#define CAGE_ABI_VERSION (\d+)$", header, re.M)[1]
    (root / "ABI").write_text(abi + "\n")
    lib = root / "lib"
    lib.mkdir()
    if platform == "ios":
        framework = Path("lib/Cage.xcframework")
        if not (base / framework / "Info.plist").is_file():
            raise ValueError("Missing XCFramework metadata")
        for slice_id in ("ios-arm64", "ios-arm64_x86_64-simulator"):
            if not (base / framework / slice_id / "libcage.a").is_file():
                raise ValueError(f"Missing XCFramework slice {slice_id}")
        shutil.copytree(base / framework, root / framework)
    elif platform == "macos":
        for name in ("libcage.a", "libcage.dylib"):
            subprocess.run(["xcrun", "lipo", "-create", *(s / "lib" / name for s in sources.values()),
                            "-output", lib / name], check=True)
            subprocess.run(["xcrun", "lipo", lib / name, "-verify_arch", "arm64", "x86_64"], check=True)
        copy(base / "lib/native.rsp", lib / "native.rsp")
        for arch in ("arm64", "x86_64"):
            subprocess.run(["cc", "-arch", arch, "-Iinclude", "example.c", "lib/libcage.a",
                            "@lib/native.rsp", "-lbsm", "-lc++", "-o", "../static-" + arch],
                           cwd=root, check=True)
    else:
        for arch, src in sources.items():
            if platform == "windows":
                copy(src / "bin/cage.dll", root / "bin" / arch / "cage.dll")
                names = ("cage.lib", "cage_static.lib", "native.rsp")
            else:
                names = ("libcage.a", "libcage.so")
            for name in names:
                copy(src / "lib" / name, lib / arch / name)


def package(platform, inputs, output, version, commit):
    tar = platform in ("linux", "macos")
    name = f"libcage-v{version}-{platform}." + ("tar.gz" if tar else "zip")
    path = output / name
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "sdk"
        assemble(platform, inputs, root, version, commit)
        if tar:
            with tarfile.open(path, "w:gz", compresslevel=6) as archive:
                for child in sorted(root.iterdir()):
                    archive.add(child, arcname=child.name)
        else:
            with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
                for child in sorted(root.rglob("*")):
                    if child.is_file():
                        archive.write(child, child.relative_to(root))
    return dict(file=name, size=path.stat().st_size, sha256=digest(path),
                osSigning="none", updatable=False, role="sdk")


def main(inputs, output, commit):
    version = re.search(r'^version = "([^"]+)"', Path("Cargo.toml").read_text(), re.M)[1]
    output.mkdir(parents=True)
    assets = [package(p, inputs, output, version, commit) for p in ARCHES]
    receipt = dict(schema=1, platform="sdk", version=version, commit=commit, assets=assets)
    (output / "receipt-sdk.json").write_text(json.dumps(receipt, indent=2) + "\n")
    (output / "SHA256SUMS").write_text("".join(f"{digest(p)}  {p.name}\n" for p in sorted(output.iterdir())))


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3])
