# -*- coding: utf-8 -*-
import os
import sys
import unittest
import tempfile
from unittest.mock import Mock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from ipv6sync import panel as P


class TestDDNS(unittest.TestCase):
    def test_missing_guest_name_recovers_without_sticky_fallback(self):
        inventory = '[{"type":"lxc","vmid":902,"status":"running"}]'
        mgr = P.DDNSManager()
        def prefix(conf, claim, sub=""):
            with patch.object(P, "run_cmd", return_value=(0, inventory, "")), \
                    patch.object(P, "read_guest_conf", return_value=conf):
                guests = P.list_pve_guests()
            rows, _ = mgr.build_mappings(
                {"base_host": "example.org", "overrides": {"902": {"sub": sub}}},
                state={"name_claims": {"902": claim}}, snapshot=(guests, {}, {}))
            return next(row["prefix"] for row in rows if row["key"] == "902")

        self.assertEqual(prefix("", None), "vm-902")
        self.assertEqual(prefix("", "debian"), "debian")
        self.assertEqual(prefix("hostname: debian", "vm-902"), "debian")
        self.assertEqual(prefix("hostname: debian", "old-902"), "debian")
        self.assertEqual(prefix("hostname: debian", "debian-902"), "debian-902")
        self.assertEqual(prefix("hostname: debian", "vm-902", "custom"), "custom")

    def test_lxc_address_requires_live_binding(self):
        address = "2409:1234:0:1:200::1"
        guest = dict(vmid=101, kind="lxc", status="running")
        state = {"lxc": {"101": {"addresses": [address]}}}
        ips = ["2409:1234:0:1:100::2", address]
        def provider(g=None):
            return ips if g else {"prefix64": "2409:1234:0:1::/64"}
        with patch.object(P, "load_managed_networks", return_value=([], set(), state)), \
                patch.object(P, "read_kea_leases", return_value={}), \
                patch.object(P, "read_neigh_by_mac", return_value={}):
            mgr = P.DDNSManager(ipv6_provider=provider)
            self.assertEqual(mgr._collect_vm_ips([guest], {})[0][101][0], address)
            ips.pop()
            self.assertIsNone(mgr._collect_vm_ips([guest], {})[0][101][0])

    def test_password_hash(self):
        h = P.hash_password("s3cret!!")
        self.assertTrue(P.verify_password("s3cret!!", h))
        self.assertFalse(P.verify_password("wrong", h))

    def test_ipv6_equivalence(self):
        self.assertTrue(P.same_ipv6("240e:0:0:0:0:0:0:1", "240e::1"))
        self.assertFalse(P.same_ipv6("240e::1", "240e::2"))

    def test_network_membership(self):
        rows = [dict(kind="qemu", mode="auto", ip=ip) for ip in
                ("240e::1", "240e:0:0:0:100::1", "", "240f::1")]
        rows.append(dict(kind="lxc", mode="wan", ip="240e::1"))
        P.attach_segments(rows, [{"network": "bad"}, {"network": "240e::/64"},
                                 {"network": "240e::/72"}])
        self.assertEqual([r["segment"] for r in rows],
                         [{"network": "240e::/72"}, {"network": "240e::/64"}, None, None, None])

    def test_probe_cache_and_refresh(self):
        mgr = P.DDNSManager(guest_provider=Mock(return_value=[]))
        mgr._collect_vm_ips = Mock(return_value=({}, {}))
        for cfg, force in [({}, False), ({}, False), ({}, True), ({"include_lxc": False}, False)]:
            mgr._probe(cfg, force)
        self.assertEqual(mgr._collect_vm_ips.call_count, 3)

    def test_preview_does_not_block_or_replace_live_probe(self):
        with tempfile.TemporaryDirectory() as tmp:
            mgr = P.DemoBackend(tmp).mgr
            mgr.demo = False
            mgr._collect_vm_ips = Mock(return_value=({}, {}))
            with patch.object(P, "load_managed_networks", return_value=([], set(), {})):
                mgr.public_status()
                key, ts, snapshot = mgr._probe_cache
                mgr._probe_cache = (key, ts - 40, snapshot)
                data = mgr.public_status(preview=True)
                self.assertGreaterEqual(data["preview_age"], 40)
                self.assertEqual(mgr._collect_vm_ips.call_count, 1)
                mgr.public_status()
                mgr.public_status(force=True, preview=True)
                mgr._probe_cache = (key, ts - 130, snapshot)
                mgr.public_status(preview=True)
                self.assertEqual(mgr._collect_vm_ips.call_count, 4)
                mgr._probe_cache = (("wrong",), ts, snapshot)
                mgr.public_status(preview=True)
                self.assertEqual(mgr._collect_vm_ips.call_count, 5)

    def test_inventory_failure(self):
        with patch.object(P, "run_cmd", return_value=(124, "", "timeout")):
            with self.assertRaises(RuntimeError):
                P.list_pve_guests()
        with patch.object(P, "run_cmd", return_value=(0, "{", "")):
            with self.assertRaises(RuntimeError):
                P.list_pve_guests()

    def test_history_and_stale_dns(self):
        with tempfile.TemporaryDirectory() as tmp:
            mgr = P.DemoBackend(tmp).mgr
            st = mgr.load_state()
            st["history"] = [{}] * 48
            st["last_sync"] = {"time": 1, "ok": False, "message": "private"}
            st["results"]["__self__"] = {"state": "synced", "cf_ip": "240e::a",
                                           "fqdn": "previous.example.com"}
            mgr.save_state(st)
            data = mgr.public_status()
            self.assertEqual(len(data["history"]), 48)
            self.assertNotIn("message", data["history"][0])
            self.assertEqual(data["mappings"][0]["sync_state"], "pending")
            self.assertIsNone(data["mappings"][0]["segment"])
            self.assertTrue(data["mappings"][1]["segment"])

    def test_full_ddns_self_test(self):
        # exercises MockCloudflare: create/idempotent/prefix change/rename/conflict/protected
        P.self_test()


if __name__ == "__main__":
    unittest.main()
