"""Verify platform capture settings and startup preparation without changing system networking."""
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch


network = runpy.run_path(str(Path(__file__).with_name("linux-service-network.py")))


class PlatformSettingsTests(unittest.TestCase):
    def test_nested_inheritance_and_explicit_values(self) -> None:
        base = {"capture": {"ebpf": {"local": True, "interfaces": ["eth0"], "inbound": "lan"}}}
        merged = network["merge_settings"](base, {
            "capture": {"ebpf": {"local": False, "interfaces": [], "enabled": False}},
            "egress": {"dscp": 0},
        })
        self.assertEqual(merged, {
            "capture": {"ebpf": {"local": False, "interfaces": [], "inbound": "lan", "enabled": False}},
            "egress": {"dscp": 0},
        })
        self.assertTrue(base["capture"]["ebpf"]["local"])
        self.assertIsNone(network["linux_capture"](merged))
        self.assertIsNone(network["linux_capture"]({"capture": {"apps": {"mode": "all"}}}))
        self.assertIsNotNone(network["linux_capture"]({"capture": {"ebpf": {"enabled": True}}}))

    def test_prepare_inherits_local_capture_when_only_interfaces_are_overridden(self) -> None:
        main = network["main"]
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "config.json"
            lease = Path(directory) / "network.lease"
            config.write_text('''{
                "capture":{"ebpf":{"inbound":"lan","destinations":[],"local":true}},
                "platforms":{"linux":{"capture":{"ebpf":{"interfaces":[]}}}}
            }''')
            accept = Mock()
            with (
                patch.object(sys, "argv", ["network.py", "prepare", "/usr/bin/true", str(config), str(lease)]),
                patch.dict(main.__globals__, {"accept_local": accept}),
            ):
                main()
            accept.assert_called_once_with("prepare", lease)
            self.assertTrue(lease.with_suffix(".capture").exists())


if __name__ == "__main__":
    unittest.main()
