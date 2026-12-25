# -*- coding: utf-8 -*-
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from ipv6sync import core


def base_cfg():
    return {
        "WAN_IF": "vmbr0",
        "GATEWAY_OFFSET": 1,
        "DNS_SERVERS": ["2400:3200::1", "240c::6666"],
        "PREFERRED_LIFETIME": 120,
        "VALID_LIFETIME": 300,
        "RENEW_TIMER": 60,
        "SEGMENTS": [
            {"interface": "vmbr1", "subnet_index": 1, "pool_start": 2, "pool_end": 30,
             "reservations": {"bc:24:11:11:22:33": 10}},
        ],
    }


class TestNetworkMath(unittest.TestCase):
    def test_layout_72_boundaries(self):
        segs = core.compute_segments(base_cfg())
        layout = core.build_layout("2409:8a3c:2112:7530::/64", segs)
        self.assertEqual(layout["vmbr1"]["network"], "2409:8a3c:2112:7530:100::/72")
        self.assertEqual(layout["vmbr1"]["gateway_cidr"], "2409:8a3c:2112:7530:100::1/72")
        self.assertEqual(layout["vmbr1"]["reservations"][0][1], "2409:8a3c:2112:7530:100::a")

    def test_reservations_are_punched_out_of_pool(self):
        cfg = base_cfg()
        cfg["SEGMENTS"][0]["pool_start"] = 2
        cfg["SEGMENTS"][0]["pool_end"] = 10
        cfg["SEGMENTS"][0]["reservations"] = {"bc:24:11:11:22:33": 5, "bc:24:11:11:22:44": 8}
        layout = core.build_layout("240e:1::/64", core.compute_segments(cfg))
        pools = layout["vmbr1"]["pools"]
        self.assertEqual(pools, ["240e:1::100:0:0:2 - 240e:1::100:0:0:4", "240e:1::100:0:0:6 - 240e:1::100:0:0:7", "240e:1::100:0:0:9 - 240e:1::100:0:0:a"])
        self.assertNotIn("240e:1::100:0:0:5", " ".join(pools))

    def test_wan_if_in_segments_rejected(self):
        cfg = base_cfg()
        cfg["SEGMENTS"][0]["interface"] = "vmbr0"
        with self.assertRaises(ValueError):
            core.compute_segments(cfg)

    def test_gateway_never_proxied(self):
        layout = core.build_layout("240e:1::/64", core.compute_segments(base_cfg()))
        self.assertNotIn("240e:1::1", layout["vmbr1"]["proxy_ips"])

    def test_kea_and_radvd_render(self):
        segs = core.compute_segments(base_cfg())
        layout = core.build_layout("240e:1111:2222:3333::/64", segs)
        kea = core.render_kea(layout, segs, base_cfg())
        sub = kea["Dhcp6"]["subnet6"][0]
        self.assertEqual(sub["subnet"], "240e:1111:2222:3333:100::/72")
        self.assertEqual(kea["Dhcp6"]["lease-database"]["name"], "/var/lib/kea/kea-leases6.csv")
        radvd = core.render_radvd(layout, segs, base_cfg())
        self.assertIn("RDNSS 2400:3200::1 {", radvd)
        self.assertIn("RDNSS 240c::6666 {", radvd)
        self.assertIn("AdvAutonomous off;", radvd)

    def test_plan_add_before_delete(self):
        segs = core.compute_segments(base_cfg())
        layout2 = core.build_layout("240e:9999:8888:7777::/64", segs)
        state = {"bridges": {"vmbr1": ["240e:1111:2222:3333:100::1/72"]},
                 "proxy_ips": ["240e:1111:2222:3333:100::2"]}
        _, proxies, cmds = core.plan_neigh_and_addr_ops(state, layout2, "vmbr0")
        ss = [" ".join(c) for c in cmds]
        self.assertIn("ip -6 addr add 240e:9999:8888:7777:100::1/72 dev vmbr1", ss)
        self.assertIn("ip -6 addr del 240e:1111:2222:3333:100::1/72 dev vmbr1", ss)
        self.assertLess(next(i for i, c in enumerate(ss) if " addr add " in c),
                        next(i for i, c in enumerate(ss) if " addr del " in c))


if __name__ == "__main__":
    unittest.main()
