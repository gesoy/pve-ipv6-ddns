# -*- coding: utf-8 -*-
import os
import sys
import tempfile
import tomllib
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from ipv6sync import config as cfggo


class TestConfig(unittest.TestCase):
    def _sample(self):
        return {
            "WAN_IF": "vmbr0",
            "GATEWAY_OFFSET": 1,
            "DNS_SERVERS": ["2400:3200::1", "240c::6666"],
            "PREFERRED_LIFETIME": 120,
            "VALID_LIFETIME": 300,
            "RENEW_TIMER": 60,
            "KEA_CONFIG": "/etc/kea/kea-dhcp6.conf",
            "RADVD_CONFIG": "/etc/radvd.conf",
            "STATE_FILE": "/var/lib/ipv6sync/state.json",
            "DDNS_CONFIG": "/etc/ipv6sync/ddns.json",
            "AUTO_DDNS": True,
            "DDNS_DELAY": 25,
            "SEGMENTS": [
                {"interface": "vmbr1", "subnet_index": 1, "pool_start": 2, "pool_end": 50,
                 "reservations": {"bc:24:11:11:22:33": 10}},
                {"interface": "vmbr2", "subnet_index": 2, "pool_start": 2, "pool_end": 254,
                 "reservations": {}},
            ],
        }

    def test_toml_roundtrip(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "config.toml")
            cfg = self._sample()
            cfggo.write_config_toml(p, cfg)
            with open(p, "rb") as f:
                raw = f.read()
            data = tomllib.loads(raw.decode("utf-8"))
            self.assertEqual(data["wan_interface"], "vmbr0")
            self.assertEqual(len(data["segments"]), 2)
            self.assertEqual(data["segments"][0]["reservations"]["bc:24:11:11:22:33"], 10)

            loaded = cfggo.load_sync_config(p)
            self.assertEqual(loaded["WAN_IF"], "vmbr0")
            self.assertEqual(loaded["SEGMENTS"][0]["interface"], "vmbr1")
            self.assertEqual(loaded["SEGMENTS"][0]["subnet_index"], 1)
            self.assertEqual(loaded["DNS_SERVERS"], ["2400:3200::1", "240c::6666"])

    def test_legacy_py_migration(self):
        with tempfile.TemporaryDirectory() as d:
            legacy = os.path.join(d, "config.py")
            with open(legacy, "w", encoding="utf-8") as f:
                f.write('WAN_IF = "vmbr0"\nSEGMENTS = [{"interface": "vmbr1", "subnet_index": 1}]\n')
            loaded = cfggo.load_sync_config(legacy)
            self.assertEqual(loaded["WAN_IF"], "vmbr0")
            self.assertEqual(loaded["SEGMENTS"][0]["subnet_index"], 1)
            self.assertTrue(os.path.exists(os.path.join(d, "config.toml")))

    def test_defaults_when_omitted(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "config.toml")
            with open(p, "w", encoding="utf-8") as f:
                f.write('wan_interface = "vmbr0"\n[[segments]]\ninterface = "vmbr1"\nsubnet_index = 1\n')
            loaded = cfggo.load_sync_config(p)
            self.assertEqual(loaded["GATEWAY_OFFSET"], 1)
            self.assertEqual(loaded["PREFERRED_LIFETIME"], 120)
            self.assertEqual(loaded["SEGMENTS"][0]["pool_end"], 254)


if __name__ == "__main__":
    unittest.main()
