# -*- coding: utf-8 -*-
"""IPv6 /72 subnet sync engine.

Public entry points live in ``ipv6sync.cli``. This module contains the tested
core logic: layout calculation, Kea/radvd/sysctl rendering, prefix detection,
NDP proxy planning and applying changes.
"""

from pathlib import Path
from .storage import read_json as read_state, write_file
import ipaddress
import json
import os
import re
import subprocess
import sys

from . import delegation
from .config import load_sync_config, ConfigError

MAC_RE = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$", re.IGNORECASE)
# 用于探测当前出网源 IPv6 的公网目标（阿里 DNS，仅做路由查询，不实际发包）
PROBE_DST = "2400:3200::1"


def log(msg):
    print(msg, flush=True)


def run(cmd, check=False, timeout=30):
    """执行命令并返回 (returncode, stdout, stderr)。"""
    p = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError("命令执行失败: {} -> {}".format(" ".join(cmd), p.stderr.strip()))
    return p.returncode, p.stdout.strip(), p.stderr.strip()


def load_config(path=None):
    """Load config from config.toml (auto-migrates legacy config.py)."""
    return load_sync_config(path)


# ---------------------------------------------------------------------------
# 纯计算逻辑（可离线自测）
# ---------------------------------------------------------------------------

def compute_segments(cfg):
    """把配置展开成具体的 /72 网段、网关、地址池和固定分配列表。"""
    segments = []
    used_ifaces = set()
    used_idx = set()

    wan_if = cfg.get("WAN_IF")
    def validate_iface(name):
        if not re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}", name or "") or name == "lo":
            raise ValueError(f"无效网络接口: {name!r}")

    validate_iface(wan_if)
    if not cfg["SEGMENTS"] and not cfg.get("LXC"):
        raise ValueError("请先配置 segments 或 lxc，已暂停网络变更")
    for dns in cfg.get("DNS_SERVERS", []):
        ipaddress.IPv6Address(dns)
    for item in cfg["SEGMENTS"]:
        iface = item["interface"]
        idx = int(item["subnet_index"])
        if not (0 <= idx <= 255):
            raise ValueError("subnet_index 必须在 0~255 之间: {}".format(idx))
        if iface == wan_if:
            raise ValueError("内网桥 {} 不能与外网口 WAN_IF ({}) 相同，否则会把 PVE 自身公网搞断！".format(iface, wan_if))
        validate_iface(iface)
        if idx in used_idx:
            raise ValueError(f"subnet_index 重复配置: {idx}")
        if iface in used_ifaces:
            raise ValueError("interface 重复配置: {}".format(iface))
        used_ifaces.add(iface)
        used_idx.add(idx)

        p_start = int(item.get("pool_start", 2))
        p_end = int(item.get("pool_end", 254))
        gw_off = int(cfg.get("GATEWAY_OFFSET", 1))
        if p_start < 1 or p_end > 65535 or p_start > p_end:
            raise ValueError("{} 地址池偏移不合法: {}~{}".format(iface, p_start, p_end))
        if gw_off == 0 or not (1 <= gw_off <= 65535):
            raise ValueError("GATEWAY_OFFSET 必须在 1~65535 之间")

        reservations = []
        seen_offs = set()
        for key, off in item.get("reservations", {}).items():
            off = int(off)
            if not 0 < off < 2**56 or off == gw_off:
                raise ValueError("{} 固定分配偏移 {} 超出 /72 或与网关冲突".format(iface, off))
            if off in seen_offs:
                raise ValueError("{} 多个固定分配配置使用了同一个偏移 {}".format(iface, off))
            seen_offs.add(off)
            ks = str(key)
            is_mac = bool(MAC_RE.match(ks))
            is_duid = bool(re.match(r"^(?:[0-9a-f]{2}:)+[0-9a-f]{2}$|^(?:[0-9a-f]{2})+$", ks, re.I)) and len(ks) >= 4
            if not (is_mac or is_duid):
                raise ValueError("{} 固定分配的键既非 MAC 也非合法 DUID: {}".format(iface, ks))
            reservations.append((str(key), off))

        segments.append({
            "interface": iface,
            "subnet_index": idx,
            "pool_start": p_start,
            "pool_end": p_end,
            "gateway_offset": gw_off,
            "reservations": sorted(reservations, key=lambda x: x[1]),
        })
    return segments


def build_layout(prefix64, segments):
    """根据当前 /64 前缀计算每个 /72 的具体地址。返回 dict: iface -> 地址信息。"""
    net64 = ipaddress.ip_network(str(prefix64), strict=False)
    if net64.version != 6 or net64.prefixlen != 64:
        raise ValueError("需要 IPv6 /64 前缀")
    base_int = int(net64.network_address)
    layout = {}

    for s in segments:
        # /72 的主机位是 128-72=56 位，相邻两个 /72 的整数间隔就是 2^56
        # 对应第 5 段十六进制按 0x0100 递增：0000, 0100, 0200 ... ff00
        net72_addr = ipaddress.IPv6Address(base_int + (s["subnet_index"] << 56))
        net72 = ipaddress.IPv6Network("{}/72".format(net72_addr), strict=False)

        gw_ip = net72.network_address + s["gateway_offset"]
        p_start_ip = net72.network_address + s["pool_start"]
        p_end_ip = net72.network_address + s["pool_end"]

        res_offsets = sorted({off for _, off in s["reservations"] if s["pool_start"] <= off <= s["pool_end"]})

        # 把预留偏移和网关偏移从动态地址池里挖掉，防止池与预留/网关重叠
        pools = []
        cur = s["pool_start"]
        holes = sorted(set(res_offsets + ([s["gateway_offset"]] if s["pool_start"] <= s["gateway_offset"] <= s["pool_end"] else [])))
        for off in holes + [s["pool_end"] + 1]:
            if cur <= off - 1:
                a = net72.network_address + cur
                b = net72.network_address + (off - 1)
                pools.append("{} - {}".format(a, b))
            cur = off + 1

        res_addrs = []
        for key, off in s["reservations"]:
            res_addrs.append([key, str(net72.network_address + off)])

        # 需要在 WAN 口做 NDP 代理的地址 = 动态池全部地址 + 固定分配地址（不含网关本身）
        pool_count = s["pool_end"] - s["pool_start"] + 1
        if pool_count > 4096:
            raise ValueError("{} 地址池过大（{} 个），会导致 NDP 代理条目过多".format(s["interface"], pool_count))
        proxy_ips = [str(net72.network_address + off) for off in range(s["pool_start"], s["pool_end"] + 1)
                     if off != s["gateway_offset"]]
        proxy_ips += [ip for _, ip in res_addrs]
        # 去重保序
        proxy_ips = list(dict.fromkeys(proxy_ips))

        layout[s["interface"]] = {
            "network": str(net72),
            "gateway_cidr": "{}/72".format(gw_ip),
            "pools": pools,
            "pool_summary": "{} - {}".format(p_start_ip, p_end_ip),
            "reservations": res_addrs,
            "proxy_ips": proxy_ips,
        }
    return layout


def render_kea(layout, segments, cfg):
    subnets = []
    for i, s in enumerate(segments):
        info = layout[s["interface"]]
        res_list = []
        for key, ip in info["reservations"]:
            entry = {"ip-addresses": [ip]}
            if MAC_RE.match(key):
                entry["hw-address"] = key.lower()
            else:
                entry["duid"] = key
            res_list.append(entry)

        subnet = {
            "id": 1000 + i,
            "subnet": info["network"],
            "interface": s["interface"],
            "pools": [{"pool": p} for p in info["pools"]],
        }
        if res_list:
            subnet["reservations"] = res_list
        subnets.append(subnet)

    return {
        "Dhcp6": {
            "interfaces-config": {"interfaces": [s["interface"] for s in segments]},
            "lease-database": {
                "type": "memfile",
                "persist": True,
                # 必须使用默认文件名 kea-leases6.csv：Debian 默认 AppArmor 策略只放行写 kea-leases6.csv*
                "name": "/var/lib/kea/kea-leases6.csv",
            },
            "renew-timer": int(cfg["RENEW_TIMER"]),
            "rebind-timer": int(cfg["RENEW_TIMER"]) * 2,
            "preferred-lifetime": int(cfg["PREFERRED_LIFETIME"]),
            "valid-lifetime": int(cfg["VALID_LIFETIME"]),
            "option-data": [
                {"name": "dns-servers", "data": ", ".join(cfg["DNS_SERVERS"])}
            ],
            "host-reservation-identifiers": ["hw-address", "duid"],
            "subnet6": subnets,
            "loggers": [{
                "name": "kea-dhcp6",
                "output_options": [{"output": "syslog"}],
                "severity": "INFO",
            }],
        }
    }


def render_radvd(layout, segments, cfg):
    lines = []
    for s in segments:
        info = layout[s["interface"]]
        lines += [
            "interface {}".format(s["interface"]),
            "{",
            "    AdvSendAdvert on;",
            "    AdvManagedFlag on;",
            "    AdvOtherConfigFlag on;",
            "    AdvDefaultLifetime 180;",
            "    MinRtrAdvInterval 5;",
            "    MaxRtrAdvInterval 20;",
            "    prefix {}".format(info["network"]),
            "    {",
            "        AdvOnLink on;",
            "        AdvAutonomous off;",   # /72 不做 SLAAC，只让主机用来判断同网段
            "        AdvValidLifetime {};".format(cfg["VALID_LIFETIME"]),
            "        AdvPreferredLifetime {};".format(cfg["PREFERRED_LIFETIME"]),
            "    };",
        ]
        # radvd 的 RDNSS 块每次只能声明一个地址，多个 DNS 需写多个 RDNSS 块
        for dns in cfg["DNS_SERVERS"]:
            lines.append("    RDNSS {} {{ AdvRDNSSLifetime {}; }};".format(dns, cfg["VALID_LIFETIME"]))
        lines += ["};", ""]
    return "\n".join(lines)


def render_sysctl(cfg):
    wan = cfg["WAN_IF"]
    lines = [
        "net.ipv6.conf.all.forwarding = 1",
        "net.ipv6.conf.default.forwarding = 1",
        # 开启转发后内核默认忽略 RA，必须对 WAN 设为 2 才能继续自动获取上级前缀和默认路由
        "net.ipv6.conf.{}.forwarding = 1".format(wan.replace(".", "/")),
        "net.ipv6.conf.{}.accept_ra = 2".format(wan.replace(".", "/")),
        "net.ipv6.conf.{}.accept_ra_defrtr = 1".format(wan.replace(".", "/")),
        "net.ipv6.conf.{}.proxy_ndp = 1".format(wan.replace(".", "/")),
    ]
    for s in cfg["SEGMENTS"]:
        i = s["interface"]
        lines += [
            "net.ipv6.conf.{}.disable_ipv6 = 0".format(i.replace(".", "/")),
            "net.ipv6.conf.{}.forwarding = 1".format(i.replace(".", "/")),
            "net.ipv6.conf.{}.accept_ra = 0".format(i.replace(".", "/")),   # 内网桥不接受 RA，防止出现奇怪的内网默认路由
            "net.ipv6.conf.{}.autoconf = 0".format(i.replace(".", "/")),
        ]
    return "\n".join(lines) + "\n"


def plan_neigh_and_addr_ops(state, layout, wan_if):
    """对比上次状态，生成需要增删的桥地址与 NDP 代理列表。"""
    old_bridges = state.get("bridges", {})
    old_proxies = set(state.get("proxy_ips", []))

    new_bridges = {}
    cmds = []

    # 1. 先加新桥地址，再删旧桥地址（缩短地址真空期）
    for iface, info in layout.items():
        new_bridges[iface] = [info["gateway_cidr"]]
        old_list = set(old_bridges.get(iface, []))
        for cidr in sorted(set(new_bridges[iface]) - old_list):
            cmds.append(["ip", "-6", "addr", "add", cidr, "dev", iface])

    for iface, old_list in old_bridges.items():
        new_list = set(new_bridges.get(iface, []))
        for cidr in old_list:
            if cidr not in new_list:
                cmds.append(["ip", "-6", "addr", "del", cidr, "dev", iface])

    # 2. NDP 代理：先加新的，再删旧的
    new_proxies = set()
    for info in layout.values():
        new_proxies.update(info["proxy_ips"])

    for ip in sorted(new_proxies - old_proxies, key=ipaddress.IPv6Address):
        cmds.append(["ip", "-6", "neigh", "add", "proxy", ip, "dev", wan_if])
    for ip in sorted(old_proxies - new_proxies, key=ipaddress.IPv6Address):
        cmds.append(["ip", "-6", "neigh", "del", "proxy", ip, "dev", wan_if])

    return new_bridges, sorted(new_proxies, key=ipaddress.IPv6Address), cmds


# ---------------------------------------------------------------------------
# 系统交互
# ---------------------------------------------------------------------------

def detect_prefix64(wan_if):
    """找出当前 PVE 出网使用的公网源地址，并返回其所在 /64（优先选当前路由真正使用的，避开将过期的旧地址）。"""
    # 路由查询只是让内核告诉我们“当前首选出网源地址”，不会真的往 DNS 发包
    _, out, _ = run(["ip", "-6", "route", "get", PROBE_DST])
    src = None
    m = re.search(r"\bsrc\s+([0-9a-fA-F:]+)", out)
    if m:
        src = ipaddress.IPv6Address(m.group(1))

    # 取 WAN 口上的全球单播地址（2000::/3，排除 fe80 链路本地和 fc00::/7 ULA）
    _, addr_out, _ = run(["ip", "-o", "-6", "addr", "show", "dev", wan_if, "scope", "global"])
    chosen = select_wan_address(addr_out, src)
    if not chosen:
        raise RuntimeError(f"{wan_if} 没有可用公网 IPv6，保留现有配置")
    return str(ipaddress.IPv6Network(f"{chosen}/64", strict=False))


def select_wan_address(output, src):
    candidates = []
    for line in output.splitlines():
        fields = line.split()
        if "inet6" not in fields or {"deprecated", "tentative", "dadfailed"}.intersection(fields):
            continue
        addr = ipaddress.IPv6Interface(fields[fields.index("inet6") + 1]).ip
        if addr in ipaddress.IPv6Network("2000::/3"):
            if src and addr == ipaddress.IPv6Address(src):
                return str(addr)
            candidates.append(addr)
    return str(candidates[0]) if candidates else ""


def iface_exists(iface):
    return os.path.exists("/sys/class/net/{}".format(iface))


SYSCTL = "/etc/sysctl.d/90-ipv6sync.conf"


def live_plan(state, layout, wan_if):
    """Only consider objects in the old or desired set. Never sweep unrelated entries."""
    bridges, proxies, _ = plan_neigh_and_addr_ops(state, layout, wan_if)
    _, addresses, _ = run(["ip", "-o", "-6", "addr", "show"], check=True)
    live = {}
    for line in addresses.splitlines():
        fields = line.split()
        if "inet6" in fields:
            iface = fields[1].split("@")[0]
            live.setdefault(iface, set()).add(fields[fields.index("inet6") + 1])
    relevant = {}
    old = state.get("bridges", {})
    for iface in old.keys() | bridges.keys():
        tracked = set(old.get(iface, [])) | set(bridges.get(iface, []))
        relevant[iface] = sorted(tracked & live.get(iface, set()))

    def proxy_set(dev):
        _, output, _ = run(["ip", "-6", "neigh", "show", "proxy", "dev", dev], check=True)
        return {str(ipaddress.IPv6Address(line.split()[0])) for line in output.splitlines() if line.strip()}

    old_wan = state.get("wan_if", wan_if)
    tracked = set(state.get("proxy_ips", []))
    previous = tracked if old_wan == wan_if else set()
    observed = {"bridges": relevant, "proxy_ips": proxy_set(wan_if) & (previous | set(proxies))}
    _, _, commands = plan_neigh_and_addr_ops(observed, layout, wan_if)
    if old_wan != wan_if and iface_exists(old_wan):
        for ip in sorted(tracked & proxy_set(old_wan)):
            commands.append(["ip", "-6", "neigh", "del", "proxy", ip, "dev", old_wan])
    commands.sort(key=lambda cmd: cmd[3] == "del")
    return bridges, proxies, commands


def matches(path, content):
    try:
        return Path(path).read_text(encoding="utf-8") == content
    except FileNotFoundError:
        return False


def sysctl_matches(text):
    for line in text.splitlines():
        key, expected = line.split(" = ")
        path = Path("/proc/sys") / key.translate(str.maketrans("./", "/."))
        try:
            if path.read_text().strip() != expected:
                return False
        except FileNotFoundError:
            return False
    return True


def archive_leases(directory=Path("/var/lib/kea")):
    """Called only with Kea stopped after a confirmed prefix change."""
    backup = directory / "ipv6sync-previous"
    backup.mkdir(mode=0o700, exist_ok=True)
    for suffix in ("", ".1", ".2", ".completed", ".pid", ".output"):
        path = directory / ("kea-leases6.csv" + suffix)
        if path.is_file():
            path.replace(backup / path.name)


def apply_all(cfg, prefix64, layout, segments, dry_run=False):
    wan_if = cfg["WAN_IF"]
    state_file = cfg["STATE_FILE"]
    state = read_state(state_file)
    kea_text = json.dumps(render_kea(layout, segments, cfg), indent=2, ensure_ascii=False)
    radvd_text = render_radvd(layout, segments, cfg)
    sysctl_text = render_sysctl(cfg)
    new_bridges, new_proxies, net_cmds = live_plan(state, layout, wan_if)

    if dry_run:
        log("[dry-run] 当前使用 /64 前缀: {}".format(prefix64))
        for s in segments:
            info = layout[s["interface"]]
            log("  网桥 {} -> 网段 {}，PVE网关 {}，动态池 {}，NDP代理 {} 个".format(
                s["interface"], info["network"], info["gateway_cidr"], info["pool_summary"], len(info["proxy_ips"])))
            for key, ip in info["reservations"]:
                log("     固定分配 {} -> {}".format(key, ip))
        log("[dry-run] 将执行的地址/NDP命令（共 {} 条）:".format(len(net_cmds)))
        for c in net_cmds[:20]:
            log("  " + " ".join(c))
        if len(net_cmds) > 20:
            log("  ... 其余 {} 条省略".format(len(net_cmds) - 20))
        log("[dry-run] 将写入配置: {}".format(cfg["KEA_CONFIG"]))
        log(kea_text)
        log("[dry-run] 将写入配置: {}".format(cfg["RADVD_CONFIG"]))
        log(radvd_text)
        log("[dry-run] sysctl 配置内容:")
        log(sysctl_text)
        return

    # 前置检查：所有涉及的接口必须存在，避免改了一半失败
    need_ifaces = [wan_if] + [s["interface"] for s in segments]
    missing = [i for i in need_ifaces if not iface_exists(i)]
    if missing:
        raise RuntimeError("以下网卡/网桥不存在: {}，请先在 PVE 创建并启动它们".format(", ".join(missing)))

    new_state = {
        "prefix64": prefix64, "wan_if": wan_if, "layout": layout,
        "bridges": new_bridges, "proxy_ips": new_proxies,
    }
    services = {"kea-dhcp6-server": (cfg["KEA_CONFIG"], kea_text),
                "radvd": (cfg["RADVD_CONFIG"], radvd_text)}
    pending = Path(state_file + ".pending")
    restart = [svc for svc, (path, content) in services.items()
               if pending.exists() or not matches(path, content)
               or run(["systemctl", "is-active", "--quiet", svc])[0]]
    sysctl_dirty = not matches(SYSCTL, sysctl_text) or not sysctl_matches(sysctl_text)
    changed_prefix = bool(state.get("prefix64") and state["prefix64"] != prefix64)
    archived = Path(state_file + ".archived")
    rotate = changed_prefix and not matches(archived, prefix64)
    if rotate and "kea-dhcp6-server" not in restart:
        restart.insert(0, "kea-dhcp6-server")
    if not restart and not sysctl_dirty and not net_cmds and new_state == state and not archived.exists():
        return

    if restart:
        check = subprocess.run(["kea-dhcp6", "-t", "/dev/stdin"], input=kea_text,
                               text=True, capture_output=True, timeout=30)
        if check.returncode:
            raise RuntimeError("Kea 配置校验失败: " + (check.stderr or check.stdout).strip())
        tmp = Path(cfg["RADVD_CONFIG"] + ".ipv6sync.tmp")
        write_file(tmp, radvd_text)
        try:
            run(["radvd", "-c", "-C", str(tmp)], check=True)
        finally:
            tmp.unlink(missing_ok=True)

    if sysctl_dirty:
        write_file(SYSCTL, sysctl_text)
        run(["sysctl", "-p", SYSCTL], check=True)
    for cmd in net_cmds:
        if cmd[3] == "add":
            run(cmd, check=True)

    if restart:
        # A failed restart must be retried even if the new files already match.
        write_file(pending, prefix64, 0o600)
        for svc in restart:
            path, content = services[svc]
            write_file(path, content)
            run(["systemctl", "enable", svc], check=True)
            if svc == "kea-dhcp6-server" and rotate:
                run(["systemctl", "stop", svc], check=True, timeout=40)
                try:
                    archive_leases()
                    write_file(archived, prefix64, 0o600)
                finally:
                    run(["systemctl", "start", svc], check=True, timeout=40)
            else:
                run(["systemctl", "restart", svc], check=True, timeout=40)
            run(["systemctl", "is-active", "--quiet", svc], check=True)
        pending.unlink()

    for cmd in net_cmds:
        if cmd[3] == "del":
            run(cmd, check=True)

    write_file(state_file, json.dumps(new_state, indent=2, ensure_ascii=False), 0o600)
    archived.unlink(missing_ok=True)

    log("ipv6sync 已同步: /64={}，网段数={}".format(prefix64, len(segments)))

    # 若启用了 DDNS 并已配置基础域名，在后台延迟触发一次 DDNS 更新（给 VM 留出续约拿新 IP 的时间）
    if state.get("layout") != layout and cfg.get("AUTO_DDNS", True):
        ddns_cfg = cfg.get("DDNS_CONFIG") or "/etc/ipv6sync/ddns.json"
        cli = None
        for c in ("/usr/local/sbin/ipv6sync", "/usr/local/bin/ipv6sync"):
            if os.path.exists(c):
                cli = c
                break
        if os.path.exists(ddns_cfg) and cli:
            try:
                with open(ddns_cfg, "r", encoding="utf-8") as f:
                    dcfg = json.load(f)
                if dcfg.get("base_host") and (dcfg.get("api_token") or dcfg.get("global_key")):
                    delay = max(0, int(cfg.get("DDNS_DELAY", 25)))
                    subprocess.Popen(
                        ["sh", "-c", 'sleep "$2"; exec "$1" sync-ddns >/dev/null 2>&1', "sh", cli, str(delay)],
                        start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    )
            except Exception as e:
                log("触发 DDNS 联动失败（不影响 IPv6 同步本身）: {}".format(e))

def cmd_run(dry_run=False):
    cfg = load_config()
    # 配置校验 + 接口重复校验
    segments = compute_segments(cfg)
    wan_if = cfg["WAN_IF"]
    prefix64 = detect_prefix64(wan_if)
    layout = build_layout(prefix64, segments)

    plans = delegation.layout(cfg, prefix64, segments)
    _, wan_addrs, _ = run(["ip", "-o", "-6", "addr", "show", "dev", wan_if, "scope", "global"], check=True)
    networks = [ipaddress.IPv6Network(p["network"]) for p in (*layout.values(), *plans.values())]
    for line in wan_addrs.splitlines():
        fields = line.split()
        if "inet6" in fields:
            address = ipaddress.IPv6Interface(fields[fields.index("inet6") + 1]).ip
            if any(address in net for net in networks):
                raise ValueError(f"配置网段覆盖 WAN 地址 {address}，请更换 subnet_index")
    if plans:
        delegation.check_proxy_owner()
    apply_all(cfg, prefix64, layout, segments, dry_run=dry_run)
    if dry_run:
        for vmid, plan in plans.items():
            log(f"[dry-run] LXC {vmid}: {plan}")
    else:
        # Guests can reboot or lose their addresses without a WAN change.
        delegation.sync(cfg, plans)


# ---------------------------------------------------------------------------
# 自检
# ---------------------------------------------------------------------------

def self_test():
    import tempfile

    cfg = {
        "WAN_IF": "vmbr0",
        "GATEWAY_OFFSET": 1,
        "DNS_SERVERS": ["2400:3200::1", "240c::6666"],
        "PREFERRED_LIFETIME": 120,
        "VALID_LIFETIME": 300,
        "RENEW_TIMER": 60,
        "SEGMENTS": [
            {"interface": "vmbr1", "subnet_index": 0, "pool_start": 2, "pool_end": 5,
             "reservations": {"bc:24:11:11:22:33": 10}},
            {"interface": "vmbr2", "subnet_index": 1, "pool_start": 2, "pool_end": 5,
             "reservations": {}},
            {"interface": "vmbr3", "subnet_index": 255, "pool_start": 2, "pool_end": 5,
             "reservations": {}},
        ],
    }
    segs = compute_segments(cfg)
    layout = build_layout("240e:1111:2222:3333:abcd::/64", segs)

    assert layout["vmbr1"]["network"] == "240e:1111:2222:3333::/72", layout["vmbr1"]["network"]
    assert layout["vmbr1"]["gateway_cidr"] == "240e:1111:2222:3333::1/72"
    assert layout["vmbr1"]["pool_summary"] == "240e:1111:2222:3333::2 - 240e:1111:2222:3333::5"
    assert layout["vmbr1"]["reservations"] == [["bc:24:11:11:22:33", "240e:1111:2222:3333::a"]]

    # 预留地址落在地址池中间时，应把池切开（示例：池 2~10，预留 5 和 8）
    cfg_hole = json.loads(json.dumps(cfg))
    cfg_hole["SEGMENTS"] = [{"interface": "vmbr1", "subnet_index": 0, "pool_start": 2, "pool_end": 10,
                             "reservations": {"bc:24:11:11:22:33": 5, "bc:24:11:11:22:44": 8}}]
    lay_hole = build_layout("240e:1::/64", compute_segments(cfg_hole))
    assert lay_hole["vmbr1"]["pools"] == [
        "240e:1::2 - 240e:1::4", "240e:1::6 - 240e:1::7", "240e:1::9 - 240e:1::a"
    ], lay_hole["vmbr1"]["pools"]

    # 第 1 个 /72 必须是 ...:100::/72，第 255 个必须是 ...:ff00::/72
    assert layout["vmbr2"]["network"] == "240e:1111:2222:3333:100::/72", layout["vmbr2"]["network"]
    assert layout["vmbr3"]["network"] == "240e:1111:2222:3333:ff00::/72", layout["vmbr3"]["network"]

    kea = render_kea(layout, segs, cfg)
    assert kea["Dhcp6"]["subnet6"][0]["reservations"][0]["hw-address"] == "bc:24:11:11:22:33"
    assert kea["Dhcp6"]["subnet6"][0]["subnet"] == "240e:1111:2222:3333::/72"
    radvd = render_radvd(layout, segs, cfg)
    assert "prefix 240e:1111:2222:3333:100::/72" in radvd
    assert "RDNSS 2400:3200::1 {" in radvd and "RDNSS 240c::6666 {" in radvd
    assert "AdvAutonomous off;" in radvd and "AdvManagedFlag on;" in radvd

    # 模拟前缀变化：只应新增新地址、删除状态里记的旧地址，不动用户其它地址
    old_state = {
        "bridges": {"vmbr1": ["240e:1111:2222:3333::1/72"], "vmbr2": ["240e:1111:2222:3333:100::1/72"]},
        "proxy_ips": ["240e:1111:2222:3333::2", "240e:1111:2222:3333:100::2"],
    }
    layout2 = build_layout("240e:9999:8888:7777::/64", segs)
    _, new_proxies, cmds = plan_neigh_and_addr_ops(old_state, layout2, "vmbr0")
    cmd_strs = [" ".join(c) for c in cmds]
    assert "ip -6 addr add 240e:9999:8888:7777::1/72 dev vmbr1" in cmd_strs
    assert "ip -6 addr del 240e:1111:2222:3333::1/72 dev vmbr1" in cmd_strs
    assert "ip -6 neigh del proxy 240e:1111:2222:3333::2 dev vmbr0" in cmd_strs
    # 新加必须在删除之前
    first_add = next(i for i, c in enumerate(cmd_strs) if " addr add " in c)
    first_del = next(i for i, c in enumerate(cmd_strs) if " addr del " in c)
    assert first_add < first_del

    # 新增安全校验：WAN_IF 误配到内网必须抛错拦截
    bad_cfg = dict(cfg)
    bad_cfg["SEGMENTS"] = [{"interface": "vmbr0", "subnet_index": 0}]
    try:
        compute_segments(bad_cfg)
        raise AssertionError("WAN_IF 混入内网配置竟然未被拦截")
    except ValueError:
        pass

    log("自检全部通过（网段划分、首尾偏移、网关偏移排除、Kea/radvd 模板、前缀切换增删顺序、WAN口防误配保护）。")


