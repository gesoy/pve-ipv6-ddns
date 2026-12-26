"""Executed inside the LXC by pct. Only remove previously managed objects."""
import ipaddress
import json
from pathlib import Path
import subprocess
import sys


def ip(*args, missing_ok=False):
    p = subprocess.run(['ip', '-6', *args], text=True, capture_output=True)
    if p.returncode and not (missing_ok and ('No such process' in p.stderr or
                                            'Cannot assign requested address' in p.stderr or
                                            'Cannot find device' in p.stderr)):
        raise RuntimeError(p.stderr.strip())


def apply(plan):
    path = Path('/run/ipv6sync-lxc.json')
    old = json.loads(path.read_text()) if path.exists() else {}
    dev = plan.get('interface')
    if dev:
        net = ipaddress.IPv6Network(plan['network'])
        # The entire prefix is routed here. No other guest can own these addresses.
        for addr in plan['addresses']:
            ip('addr', 'replace', addr + '/128', 'dev', dev, 'nodad')
        ip('route', 'replace', 'local', str(net), 'dev', 'lo')
    for addr in old.get('addresses', []):
        if old['interface'] != dev or addr not in plan['addresses']:
            ip('addr', 'del', addr + '/128', 'dev', old['interface'], missing_ok=True)
    if old and old['network'] != plan.get('network'):
        ip('route', 'del', 'local', old['network'], 'dev', 'lo', missing_ok=True)
    if plan != old:
        tmp = path.with_suffix('.tmp')
        tmp.write_text(json.dumps(plan))
        tmp.replace(path)


if __name__ == '__main__':
    apply(json.loads(sys.argv[1]))
