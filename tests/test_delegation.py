import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from ipv6sync import config, delegation as d, lxc_guest


class TestDelegation(unittest.TestCase):
    def setUp(self):
        self.item = dict(vmid=101, bridge='vmbr1', interface='eth0', subnet_index=2, offsets=[1, 17])
        self.segments = [dict(interface='vmbr1', subnet_index=1)]
        self.cfg = dict(LXC=[self.item], WAN_IF='vmbr0')

    def plans(self, prefix='2001:db8::/64'):
        return d.layout(self.cfg, prefix, self.segments)

    def test_addresses(self):
        self.assertEqual(self.plans()['101']['addresses'], ['2001:db8::200:0:0:1', '2001:db8::200:0:0:11'])
        saved = tomllib.loads(config.dumps_config_toml(self.cfg))
        self.assertEqual(config._normalise(saved)['LXC'], self.cfg['LXC'])

    def test_dual_stack_uplink(self):
        self.item.update(bridge='vmbr0', interface='eth1')
        plan = self.plans()['101']
        self.assertEqual((plan['bridge'], plan['interface']), ('vmbr0', 'eth1'))
        self.assertEqual(plan['network'], '2001:db8:0:0:200::/72')
        self.item['subnet_index'] = 1
        with self.assertRaises(ValueError):
            self.plans()

    def test_conflicts(self):
        for change in (dict(subnet_index=1), dict(subnet_index=256), dict(offsets=[0]),
                       dict(offsets=[1, 1]), dict(offsets=[2**56]), dict(bridge='vmbr9')):
            self.cfg['LXC'] = [dict(self.item, **change)]
            with self.assertRaises(ValueError):
                self.plans()
        self.cfg['LXC'] = [self.item, dict(self.item, vmid=102)]
        with self.assertRaises(ValueError):
            self.plans()

    def test_redial(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(lxc_guest, 'ip') as ip, \
                patch.object(lxc_guest, 'Path', return_value=Path(tmp) / 'guest.json'):
            lxc_guest.apply(self.plans()['101'])
            self.item['offsets'] = [1]
            lxc_guest.apply(self.plans('2001:db8:1::/64')['101'])
            ip.assert_any_call('addr', 'del', '2001:db8::200:0:0:11/128', 'dev', 'eth0', missing_ok=True)
            ip.assert_any_call('route', 'replace', 'local', '2001:db8:1:0:200::/72', 'dev', 'lo')
            lxc_guest.apply({})

    def test_host(self):
        def fake(*args):
            if args[0:2] == ('pct', 'status'):
                return 'status: running'
            if 'addr' in args:
                return '[{"addr_info":[{},{"scope":"link","local":"fe80::2"}]}]'
            return '[]'

        with tempfile.TemporaryDirectory() as tmp, patch.object(d, 'NDP', Path(tmp) / 'ndppd.conf'), \
                patch.object(d, 'run', side_effect=fake) as run:
            self.cfg['STATE_FILE'] = str(Path(tmp) / 'state.json')
            d.NDP.write_text('manual')
            with self.assertRaises(RuntimeError):
                d.sync(self.cfg, self.plans())
            d.NDP.unlink()
            d.sync(self.cfg, self.plans())
            run.assert_any_call('ip', '-6', 'route', 'replace', '2001:db8:0:0:200::/72',
                                'via', 'fe80::2', 'dev', 'vmbr1')
            self.assertIn('rule 2001:db8:0:0:200::/72', d.NDP.read_text())
            run.reset_mock()
            d.sync(self.cfg, self.plans())
            self.assertNotIn(('systemctl', 'restart', 'ndppd'), [c.args for c in run.call_args_list])
            d.sync(self.cfg, {})
