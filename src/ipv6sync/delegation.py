"""Route dedicated /72s over existing LAN bridges, independent of Kea leases."""
import ipaddress
import json
from pathlib import Path
import re
import subprocess

from .storage import write_file

MARK = '# managed by ipv6sync (LXC)\n'
NDP = Path('/etc/ndppd.conf')
GUEST = Path(__file__).with_name('lxc_guest.py')


def layout(cfg, prefix, segments):
    if not cfg.get('LXC'):
        return {}
    used = {s['subnet_index'] for s in segments}
    bridges = {s['interface'] for s in segments}
    # A dual-stack LXC may share the uplink bridge with its upstream
    # router. Keep the more-specific /72 return route via the guest.
    bridges.add(cfg['WAN_IF'])
    parent = ipaddress.IPv6Network(prefix)
    plans = {}
    for item in cfg.get('LXC', []):
        idx, vmid = item['subnet_index'], item['vmid']
        bridge, dev = item['bridge'], item['interface']
        offsets = item.get('offsets', [1])
        if type(vmid) is not int or vmid < 100 or str(vmid) in plans:
            raise ValueError('invalid or duplicate LXC vmid')
        if parent.prefixlen != 64 or type(idx) is not int or not 1 <= idx <= 255 or idx in used:
            raise ValueError('invalid or occupied LXC subnet_index')
        if bridge not in bridges or not re.fullmatch(r'[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}', dev):
            raise ValueError('invalid LXC bridge or interface')
        if (not isinstance(offsets, list) or not offsets or
                any(type(x) is not int or not 0 < x < 2**56 for x in offsets)
                or len(set(offsets)) != len(offsets)):
            raise ValueError('invalid LXC offsets')
        used.add(idx)
        net = ipaddress.IPv6Network((parent.network_address + (idx << 56), 72))
        plans[str(vmid)] = dict(bridge=bridge, interface=dev, network=str(net),
                                addresses=[str(net.network_address + x) for x in offsets])
    return plans


def run(*args):
    # Debian's SysV ndppd stop can wait through two TERM/KILL cycles.
    timeout = 100 if args[0] == 'systemctl' else 25
    return subprocess.check_output(args, text=True, timeout=timeout).strip()


def check_proxy_owner():
    if NDP.exists() and not NDP.read_text().startswith(MARK):
        raise RuntimeError('Refusing to overwrite unmanaged /etc/ndppd.conf')


def proxy(wan, plans):
    check_proxy_owner()
    rules = ''.join('    rule %s {\n        static\n    }\n' % p['network']
                    for p in plans.values())
    text = MARK + 'proxy %s {\n    router no\n%s}\n' % (wan, rules)
    if not plans:
        run('systemctl', 'stop', 'ndppd')
        write_file(NDP, MARK)
    elif not NDP.exists() or NDP.read_text() != text:
        write_file(NDP, text)
        run('systemctl', 'restart', 'ndppd')
    else:
        run('systemctl', 'start', 'ndppd')


def sync(cfg, plans):
    state = Path(cfg['STATE_FILE']).with_suffix('.lxc.json')
    old = json.loads(state.read_text()) if state.exists() else {}
    if not old and not plans:
        return
    check_proxy_owner()
    active = {}
    errors = []
    for vmid, plan in plans.items():
        guest = ['pct', 'exec', vmid, '--']
        try:
            if run('pct', 'status', vmid) != 'status: running':
                continue
            data = json.loads(run(*guest, 'ip', '-j', '-6', 'addr', 'show', 'dev',
                                  plan['interface'], 'scope', 'link'))
            addr, = [a['local'] for dev in data for a in dev['addr_info']
                     if a.get('scope') == 'link' and not a.get('tentative') and not a.get('dadfailed')]
            if not ipaddress.IPv6Address(addr).is_link_local:
                raise ValueError('missing link-local next hop')
            routes = json.loads(run('ip', '-j', '-6', 'route', 'show', 'exact', plan['network']))
            owned = {(p['via'], p['bridge']) for p in old.values() if p['network'] == plan['network']}
            owned.add((addr, plan['bridge']))
            if any((r.get('gateway'), r.get('dev')) not in owned for r in routes):
                raise ValueError('route already owned by another device')
            if not any(r.get('gateway') == addr and r.get('dev') == plan['bridge'] for r in routes):
                run('ip', '-6', 'route', 'replace', plan['network'], 'via', addr, 'dev', plan['bridge'])
            active[vmid] = dict(plan, via=addr)
        except (ValueError, subprocess.SubprocessError) as exc:
            errors.append(f'LXC {vmid}: {exc}')
    if errors:
        raise RuntimeError('; '.join(errors))
    proxy(cfg['WAN_IF'], plans)
    script = GUEST.read_text()
    for vmid in active.keys() | (old.keys() - plans.keys()):
        if vmid not in active and run('pct', 'status', vmid) != 'status: running':
            continue
        try:
            run('pct', 'exec', vmid, '--', 'python3', '-c', script, json.dumps(plans.get(vmid, {})))
        except subprocess.SubprocessError:
            if vmid in old:
                active[vmid] = old[vmid]
            errors.append(f'LXC {vmid}: failed to apply addresses')
    for vmid in plans.keys() - active.keys():
        if vmid in old:
            active[vmid] = old[vmid]
    for plan in old.values():
        if plan['network'] not in {p['network'] for p in active.values()}:
            routes = json.loads(run('ip', '-j', '-6', 'route', 'show', 'exact', plan['network']))
            if any(r.get('gateway') == plan['via'] and r.get('dev') == plan['bridge'] for r in routes):
                run('ip', '-6', 'route', 'del', plan['network'], 'via', plan['via'], 'dev', plan['bridge'])
    if active != old:
        write_file(state, json.dumps(active, indent=2), 0o600)
        print('LXC IPv6:', active)
    if errors:
        raise RuntimeError('; '.join(errors))
