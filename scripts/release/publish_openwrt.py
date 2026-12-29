"""Publish only the two stable OpenWrt feeds. Credentials are supplied at runtime."""
import hashlib
import os
from pathlib import Path
import sys
import tempfile
from urllib.parse import urlsplit

from openwrt_index import ARCHES, assemble, digest, version_key

PREFIX = "openwrt/25.12/stable"
KEYS = ("S3_ENDPOINT", "S3_REGION", "S3_BUCKET", "S3_ACCESS_KEY_ID", "S3_SECRET_ACCESS_KEY")


def configured(env):
    missing = [key for key in KEYS if not env.get(key, "").strip()]
    if len(missing) == len(KEYS):
        print("S3 is not configured; skipping OpenWrt repository publication.")
        return False
    if missing:
        raise ValueError("Incomplete S3 configuration. Missing: " + ", ".join(missing))
    endpoint = urlsplit(env["S3_ENDPOINT"])
    if endpoint.scheme != "https" or not endpoint.hostname or endpoint.username or endpoint.query or endpoint.fragment:
        raise ValueError("Expected an HTTPS S3 endpoint without credentials or query")
    return True


def connect(env):
    import boto3
    from botocore.config import Config
    return boto3.client(
        "s3", endpoint_url=env["S3_ENDPOINT"], region_name=env["S3_REGION"],
        aws_access_key_id=env["S3_ACCESS_KEY_ID"],
        aws_secret_access_key=env["S3_SECRET_ACCESS_KEY"],
        config=Config(signature_version="s3v4", s3={"addressing_style": "path"},
                      request_checksum_calculation="when_required",
                      response_checksum_validation="when_required")
    )


def head(client, bucket, key):
    try:
        return client.head_object(Bucket=bucket, Key=key)
    except Exception as exc:
        if getattr(exc, "response", {}).get("Error", {}).get("Code") in ("404", "NoSuchKey"):
            return None
        raise


def digest_bytes(client, bucket, key):
    body = client.get_object(Bucket=bucket, Key=key)["Body"]
    try:
        checksum = hashlib.sha256()
        while chunk := body.read(1024 * 1024):
            checksum.update(chunk)
        return checksum.hexdigest()
    finally:
        body.close()


def verify(client, bucket, key, path):
    if digest_bytes(client, bucket, key) != digest(path):
        raise ValueError(f"Stored bytes differ for {key}")


def publish(client, bucket, root, version):
    target = version_key(version)
    package = f"cage-{version}.apk"
    indexes = {}
    # Preflight both feeds before writing either. Unknown indexes are never replaced.
    for arch in ARCHES:
        for name in (package, "Packages.adb"):
            path = root / arch / name
            if not path.is_file() or path.is_symlink() or not path.stat().st_size:
                raise ValueError(f"Missing or invalid {arch}/{name}")
        key = f"{PREFIX}/{arch}/Packages.adb"
        previous = head(client, bucket, key)
        if previous and version_key(previous["Metadata"]["version"]) > target:
            raise ValueError(f"Refusing to downgrade {arch}")
        indexes[arch] = previous

    for arch in ARCHES:
        key = f"{PREFIX}/{arch}/{package}"
        path = root / arch / package
        if not head(client, bucket, key):
            with path.open("rb") as stream:
                client.put_object(Bucket=bucket, Key=key, Body=stream, IfNoneMatch="*",
                                  CacheControl="public, max-age=31536000, immutable",
                                  ContentType="application/octet-stream")
        verify(client, bucket, key, path)

    for arch, previous in indexes.items():
        key = f"{PREFIX}/{arch}/Packages.adb"
        path = root / arch / "Packages.adb"
        # Re-signing can produce different signature bytes for the same immutable package.
        if previous and previous["Metadata"]["version"] == version:
            if previous["Metadata"]["package-sha256"] != digest(root / arch / package):
                raise ValueError(f"Conflicting package for {arch}")
            if previous["Metadata"]["sha256"] != digest_bytes(client, bucket, key):
                raise ValueError(f"Corrupt existing index for {arch}")
            continue
        condition = {"IfMatch": previous["ETag"]} if previous else {"IfNoneMatch": "*"}
        client.put_object(Bucket=bucket, Key=key, Body=path.read_bytes(), **condition,
                          ContentType="application/octet-stream", CacheControl="public, max-age=60",
                          Metadata={"version": version, "sha256": digest(path),
                                    "package-sha256": digest(root / arch / package)})
        verify(client, bucket, key, path)
        print(f"Published {key} for {version}")


if __name__ == "__main__":
    enabled = configured(os.environ)
    if sys.argv[1:] == ["--check"]:
        with open(os.environ["GITHUB_OUTPUT"], "a") as output:
            print(f"enabled={str(enabled).lower()}", file=output)
    elif enabled:
        with tempfile.TemporaryDirectory() as tmp:
            assemble(Path(sys.argv[1]), Path(tmp), sys.argv[2])
            publish(connect(os.environ), os.environ["S3_BUCKET"], Path(tmp), sys.argv[2])
