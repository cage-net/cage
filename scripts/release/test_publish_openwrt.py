import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import boto3
from botocore.exceptions import ClientError
from moto import mock_aws

from publish_openwrt import ARCHES, KEYS, PREFIX, configured, publish


class FeedTests(unittest.TestCase):
    def test_configuration(self):
        self.assertFalse(configured({}))
        self.assertFalse(configured(dict.fromkeys(KEYS, "")))
        with self.assertRaisesRegex(ValueError, "Missing: S3_REGION"):
            configured({"S3_ENDPOINT": "https://s3.example.org"})
        self.assertTrue(configured(dict(dict.fromkeys(KEYS, "test"), S3_ENDPOINT="https://s3.example.org")))

    def setUp(self):
        mock = mock_aws()
        mock.start()
        self.addCleanup(mock.stop)
        self.client = boto3.client("s3", region_name="us-east-1")
        self.bucket = "test-feed"
        self.client.create_bucket(Bucket=self.bucket)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for arch in ARCHES:
            (self.root / arch).mkdir()

    def send(self, version="1.0.0-r0", content=b"apk"):
        for arch in ARCHES:
            (self.root / arch / f"cage-{version}.apk").write_bytes(content + arch.encode())
            (self.root / arch / "Packages.adb").write_bytes(os.urandom(32))
        publish(self.client, self.bucket, self.root, version)

    def test_order_retry_upgrade_and_downgrade(self):
        with patch.object(self.client, "put_object", wraps=self.client.put_object) as put:
            self.send()
            self.send()
            self.assertEqual([call.kwargs["Key"].split(".")[-1] for call in put.call_args_list],
                             ["apk", "apk", "adb", "adb"])
            with self.assertRaisesRegex(ValueError, "Stored bytes differ"):
                self.send(content=b"different")
            self.send("1.0.10-r0")
            with self.assertRaisesRegex(ValueError, "downgrade"):
                self.send("1.0.9-r0")
            self.assertEqual(put.call_count, 8)
            self.assertIn("IfMatch", put.call_args_list[-1].kwargs)

    def test_interrupted_publication(self):
        original = self.client.put_object
        for name in ("cage-1.0.0-r0.apk", "Packages.adb"):
            def fail(**kwargs):
                if kwargs["Key"].endswith(f"{ARCHES[1]}/{name}"):
                    raise OSError("interrupted")
                return original(**kwargs)

            with patch.object(self.client, "put_object", side_effect=fail):
                with self.assertRaises(OSError):
                    self.send()
            keys = self.client.list_objects_v2(Bucket=self.bucket)["Contents"]
            self.assertEqual(len(keys), 1 if name.endswith("apk") else 3)
        self.send()
        self.assertEqual(self.client.list_objects_v2(Bucket=self.bucket)["KeyCount"], 4)

    def test_concurrent_index_change(self):
        self.send()
        original = self.client.put_object
        key = f"{PREFIX}/{ARCHES[0]}/Packages.adb"

        def race(**kwargs):
            if kwargs["Key"] == key:
                original(Bucket=self.bucket, Key=key, Body=b"newer")
            return original(**kwargs)

        with patch.object(self.client, "put_object", side_effect=race):
            with self.assertRaises(ClientError) as failure:
                self.send("1.1.0-r0")
        self.assertEqual(failure.exception.response["ResponseMetadata"]["HTTPStatusCode"], 412)


if __name__ == "__main__":
    unittest.main()
