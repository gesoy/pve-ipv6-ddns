import concurrent.futures
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from ipv6sync import core, panel, storage


class Recovery(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.cfg = dict(WAN_IF="wan", SEGMENTS=[dict(
            interface="lan", subnet_index=1, pool_end=3,
            reservations={"bc:24:11:11:22:33": 3})],
            STATE_FILE=str(self.root / "state"), KEA_CONFIG=str(self.root / "kea"),
            RADVD_CONFIG=str(self.root / "ra"), RENEW_TIMER=60, VALID_LIFETIME=300,
            PREFERRED_LIFETIME=120, DNS_SERVERS=["240e::1"], AUTO_DDNS=False)
        self.segs = core.compute_segments(self.cfg)
        self.prefix = "240e::/64"
        self.layout = core.build_layout(self.prefix, self.segs)
        self.bridges, self.proxies, _ = core.plan_neigh_and_addr_ops({}, self.layout, "wan")
        self.state = dict(layout=self.layout, prefix64=self.prefix, wan_if="wan",
                          bridges=self.bridges, proxy_ips=self.proxies)

    def test_state_round_trip(self):
        self.assertEqual(self.layout, json.loads(json.dumps(self.layout)))

    def test_invalid_networks(self):
        with self.assertRaises(ValueError):
            core.compute_segments(dict(self.cfg, SEGMENTS=self.cfg["SEGMENTS"] + [
                dict(interface="lan2", subnet_index=1)]))
        for offset in (-1, 2**56):
            self.cfg["SEGMENTS"][0]["reservations"]["bc:24:11:11:22:33"] = offset
            with self.assertRaises(ValueError):
                core.compute_segments(self.cfg)

    def test_kernel_drift_and_foreign_entries(self):
        with patch.object(core, "run", side_effect=[
                (0, "2: lan inet6 240e::5/128", ""),
                (0, self.proxies[0] + " proxy\n240e::6 proxy", "")]):
            _, _, commands = core.live_plan(self.state, self.layout, "wan")
        self.assertEqual(commands, [
            ["ip", "-6", "addr", "add", self.bridges["lan"][0], "dev", "lan"],
            ["ip", "-6", "neigh", "add", "proxy", self.proxies[1], "dev", "wan"]])

    def test_reconcile_after_interrupted_run(self):
        with patch.object(core, "run", side_effect=[
                (0, "2: lan inet6 " + self.bridges["lan"][0], ""),
                (0, "\n".join(self.proxies), "")]):
            self.assertEqual(core.live_plan({}, self.layout, "wan")[2], [])

    def test_wan_selection(self):
        output = "inet6 240e::1/64 deprecated\ninet6 240e::2/64 tentative\ninet6 240e::3/64 dadfailed"
        self.assertFalse(core.select_wan_address(output, "240e::1"))
        with patch.object(core, "run", side_effect=[
                (0, "src 240e::1", ""), (0, output + "\ninet6 240f::1/128", "")]):
            self.assertEqual(core.detect_prefix64("wan"), "240f::/64")

    def test_radvd_rejection_before_writes(self):
        with patch.object(core, "live_plan", return_value=(self.bridges, self.proxies, [])), \
                patch.object(core, "iface_exists", return_value=True), \
                patch.object(core.subprocess, "run") as kea, \
                patch.object(core, "SYSCTL", str(self.root / "sysctl")), \
                patch.object(core, "run", side_effect=RuntimeError("invalid")) as run:
            kea.return_value.returncode = 0
            with self.assertRaisesRegex(RuntimeError, "invalid"):
                core.apply_all(self.cfg, self.prefix, self.layout, self.segs)
            self.assertEqual(run.call_args.args[0][0], "radvd")
            self.assertFalse(list(self.root.iterdir()))

    def test_lease_archive_is_scoped(self):
        for name in ("kea-leases6.csv", "kea-leases6.csv.2", "kea-leases6.csv.custom"):
            (self.root / name).touch()
        core.archive_leases(self.root)
        self.assertTrue((self.root / "kea-leases6.csv.custom").exists())
        self.assertEqual(len(list((self.root / "ipv6sync-previous").iterdir())), 2)

    def test_latest_lease_wins(self):
        path = self.root / "leases"
        path.write_text("address,hwaddr,valid_lifetime,state,expire\n"
                        "240e::1,aa,100,0,9999999999\n240e::1,bb,100,0,9999999999\n"
                        "240e::2,aa,100,0,9999999999\n240e::2,aa,0,0,9999999999\n")
        with patch.object(panel, "get_kea_lease_file", return_value=path):
            self.assertEqual(panel.read_kea_leases(), {"bb": ["240e::1"]})

    def test_corrupt_state_is_not_empty_state(self):
        path = self.root / "broken"
        path.write_text("{")
        with self.assertRaises(ValueError):
            storage.read_json(path)

    def test_atomic_concurrent_writers(self):
        path = self.root / "shared"
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            list(pool.map(lambda n: panel.write_json_atomic(path, {"n": n}), range(20)))
        self.assertIn(storage.read_json(path)["n"], range(20))
        self.assertEqual(list(self.root.iterdir()), [path])

    def test_parallel_settings_and_password_revocation(self):
        mgr = panel.DemoBackend(str(self.root)).mgr
        token, _ = mgr.login("admin123", "local")
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            list(pool.map(lambda i: mgr.update_override({"vmid": i, "sub": f"test{i}"}), range(100, 110)))
        cfg = mgr.load_config()
        self.assertEqual(len(cfg["overrides"]), 10)
        cfg["password_hash"] = panel.hash_password("different")
        mgr.save_config(cfg)
        self.assertFalse(mgr.valid_session(token))

    @patch.object(panel.time, "sleep")
    def test_wan_loss_and_failed_delete_retry(self, sleep):
        demo = panel.DemoBackend(str(self.root))
        mgr = demo.mgr
        mgr.update_settings({"self_bind_root": True})
        mgr.sync_ddns()
        initial = mgr.load_state()["managed_ids"]
        provider = mgr._ipv6_provider
        mgr._ipv6_provider = lambda g=None: {} if not g else []
        self.assertEqual(mgr.sync_ddns()["stats"]["deleted"], 0)
        self.assertEqual(mgr.load_state()["managed_ids"], initial)
        mgr._ipv6_provider = provider
        mgr.update_settings({"self_bind_root": False})
        with patch.object(demo.mock_cf, "delete_record", side_effect=panel.CFError("offline")):
            self.assertFalse(mgr.sync_ddns()["ok"])
        self.assertEqual(mgr.sync_ddns()["stats"]["deleted"], 1)

    def test_ambiguous_create_is_not_replayed(self):
        with patch.object(panel.urllib.request, "urlopen", side_effect=TimeoutError) as send, \
                patch.object(panel.urllib.request, "build_opener") as fallback:
            with self.assertRaises(panel.CFError):
                panel.CloudflareAPI()._req("POST", "/zones")
            send.assert_called_once()
            fallback.assert_not_called()

    def test_retry_after_restart_failure_rotates_only_once(self):
        storage.write_file(self.cfg["STATE_FILE"], json.dumps({"prefix64": "240f::/64"}))
        def fail_ra(cmd, **kwargs):
            if cmd == ["systemctl", "restart", "radvd"]:
                raise RuntimeError("restart")
            return 0, "", ""
        with patch.object(core, "live_plan", return_value=(self.bridges, self.proxies, [])), \
                patch.object(core, "iface_exists", return_value=True), \
                patch.object(core.subprocess, "run") as kea, \
                patch.object(core, "SYSCTL", str(self.root / "sysctl")), \
                patch.object(core, "sysctl_matches", return_value=True), \
                patch.object(core, "archive_leases") as archive, \
                patch.object(core, "run", side_effect=fail_ra) as run:
            kea.return_value.returncode = 0
            with self.assertRaisesRegex(RuntimeError, "restart"):
                core.apply_all(self.cfg, self.prefix, self.layout, self.segs)
            self.assertTrue((self.root / "state.pending").exists())
            run.side_effect = None
            run.return_value = (0, "", "")
            core.apply_all(self.cfg, self.prefix, self.layout, self.segs)
            self.assertFalse((self.root / "state.pending").exists())
            archive.assert_called_once()
            run.reset_mock()
            core.apply_all(self.cfg, self.prefix, self.layout, self.segs)
            self.assertEqual([c.args[0][1] for c in run.call_args_list], ["is-active"] * 2)
