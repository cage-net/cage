import json
import unittest
import os
from pathlib import Path
import subprocess
import tempfile

from openwrt_index import ARCHES, PLATFORMS, assemble, digest


def test_signed_index():
    image = json.loads(Path("release/vendor-inputs.json").read_text())["openwrtApkImage"]
    key = subprocess.check_output(["openssl", "genpkey", "-algorithm", "EC", "-pkeyopt",
                                   "ec_paramgen_curve:prime256v1"])
    pub = subprocess.check_output(["openssl", "pkey", "-pubout"], input=key)
    os.environ["OPENWRT_APK_SIGN_KEY"] = key.decode()
    os.environ["OPENWRT_APK_PUBLIC_KEY"] = pub.decode()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for arch, platform in PLATFORMS.items():
            staging = root / platform
            staging.mkdir()
            apk = staging / f"cage-openwrt-1.0.0-r0_{arch}.apk"
            apk.write_bytes(subprocess.check_output([
                "docker", "run", "--rm", "--network", "none", image, "sh", "-ec",
                """
                mkdir /payload
                echo test >/payload/file
                apk mkpkg --compat 3.0.0_pre1 --info name:cage --info version:1.0.0-r0 \
                  --info arch:$1 --files /payload --output /a.apk >&2
                cat /a.apk
                """, "fixture", arch
            ]))
            (staging / "staging-receipt.json").write_text(json.dumps({
                "schema": 1, "stage": "build", "platform": f"openwrt-{platform}", "arch": arch,
                "target": f"{platform}-unknown-linux-musl", "commit": os.getenv("GITHUB_SHA", ""),
                "version": "1.0.0", "apkVersion": "1.0.0-r0",
                "files": [{"path": apk.name, "sha256": digest(apk)}],
            }))
            release = root / f"stage2-openwrt-{platform}"
            index = root / f"stage2-openwrt-index-{platform}"
            subprocess.run([
                "bash", "scripts/release/sign-openwrt.sh", "--channel", "stable",
                "--staging", staging, "--output", release, "--index-output", index
            ], check=True)
            assert {p.name for p in release.iterdir()} == {
                apk.name, "SHA256SUMS", f"receipt-openwrt-{platform}.json"
            }
            assert {p.name for p in index.iterdir()} == {"Packages.adb", "SHA256SUMS"}

        repo = root / "repo"
        assemble(root, repo, "1.0.0-r0")
        for arch, platform in PLATFORMS.items():
            original = root / f"stage2-openwrt-{platform}" / f"cage-openwrt-1.0.0-r0_{arch}.apk"
            assert digest(repo / arch / "cage-1.0.0-r0.apk") == digest(original)
        bad = root / "stage2-openwrt-index-x86_64" / "Packages.adb"
        bad.write_bytes((repo / "aarch64_cortex-a53/Packages.adb").read_bytes())
        with unittest.TestCase().assertRaisesRegex(ValueError, "index checksum mismatch"):
            assemble(root, root / "bad", "1.0.0-r0")
        (repo / "keys").mkdir()
        (repo / "keys/cage.pem").write_bytes(pub)
        container = subprocess.check_output([
            "docker", "create", "--network", "none", image, "sh", "-ec",
            """
            echo 'v3 /repo' >/tmp/repos
            for arch in "$@"; do
              apk --arch "$arch" --keys-dir /repo/keys --repositories-file /tmp/repos fetch --stdout cage > /tmp/file
              cmp /tmp/file "/repo/$arch/cage-1.0.0-r0.apk"
            done
            """, "client", *ARCHES
        ], text=True).strip()
        try:
            subprocess.run(["docker", "cp", f"{repo}/.", f"{container}:/repo"], check=True)
            subprocess.run(["docker", "start", "-a", container], check=True)
        finally:
            subprocess.run(["docker", "rm", "-f", container], check=True)


if __name__ == "__main__":
    test_signed_index()
