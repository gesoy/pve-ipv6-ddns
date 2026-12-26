import os
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from ipv6sync.diagnostics import check_resolution, observe_prefix
from ipv6sync.panel import DemoBackend


class TestDiagnostics(unittest.TestCase):
    def test_prefix_transition(self):
        state = {}
        for i, value in enumerate(["", "bad", "fd00::/64", "240e::/72", "240e::/64",
                                   "240e:0::/64", None, "240f::/64", "240e::/64"]):
            observe_prefix(state, value, i)
        self.assertEqual([r["time"] for r in state["prefix_history"]], [8, 7, 4])
        for i in range(50):
            observe_prefix(state, f"240e:{i}::/64", i)
        self.assertEqual(len(state["prefix_history"]), 32)

    def test_prefix_persistence(self):
        with tempfile.TemporaryDirectory() as tmp:
            demo = DemoBackend(tmp)
            with patch("ipv6sync.panel.time.sleep"):
                demo.mgr.sync_ddns()
                demo.mgr.sync_ddns()
                demo.change_prefix()
            data = demo.mgr.public_status()
            self.assertEqual(len(data["prefix_history"]), 2)
            self.assertEqual(data["prefix_history"][0]["prefix"], data["wan"]["prefix64"])
            self.assertEqual(data["mappings"][1]["macs"], demo.guests[0]["macs"])

    def test_resolution(self):
        row = {"fqdn": "vm.example.org", "ip": "240e::1"}
        run = Mock(return_value=(0, "240e:0::1 STREAM\n240e::1 DGRAM\n::ffff:192.0.2.1 RAW", ""))
        result = check_resolution(row, False, run)
        self.assertEqual(result["addresses"], ["240e::1"])
        run.assert_called_once_with(["getent", "ahostsv6", "vm.example.org."], timeout=6)
        row["ip"] = "240e::2"
        self.assertIn("不符", check_resolution(row, False, run)["message"])
        self.assertIn("代理", check_resolution(row, True, run)["message"])
        run.return_value = (124, "", "")
        self.assertFalse(check_resolution(row, True, run)["ok"])

    def test_no_custom_queries(self):
        with tempfile.TemporaryDirectory() as tmp:
            mgr = DemoBackend(tmp).mgr
            with patch("ipv6sync.panel.check_resolution") as lookup:
                self.assertFalse(mgr.verify_mapping("example.org")["ok"])
                self.assertTrue(mgr.verify_mapping("100")["ok"])
                lookup.assert_not_called()
