# -*- coding: utf-8 -*-
"""Read-only health diagnostics for IPv6Sync (`ipv6sync doctor`)."""

import os
import json
from pathlib import Path
import shutil
import subprocess
import sys


def _run(cmd, timeout=5):
    try:
        p = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)
        return p.returncode, p.stdout.strip(), p.stderr.strip()
    except Exception as e:
        return 127, "", str(e)


def _c(status, name, detail):
    return {"status": status, "name": name, "detail": detail}


def run_doctor(config_path=None):
    checks = []
    if sys.version_info < (3, 11):
        checks.append(_c("FAIL", "Python 版本", "需要 Python 3.11+（当前 {}.{}）".format(*sys.version_info[:2])))
    else:
        checks.append(_c("OK", "Python 版本", "{}.{}".format(*sys.version_info[:2])))

    if os.name != "posix":
        checks.append(_c("WARN", "操作系统", "当前不是 Linux，仅能检查配置解析"))

    try:
        from .config import load_sync_config, ConfigError
        cfg = load_sync_config(config_path)
        checks.append(_c("OK", "配置文件", "已加载"))
    except Exception as e:
        checks.append(_c("FAIL", "配置文件", str(e)))
        return checks

    try:
        from . import core
        segs = core.compute_segments(cfg)
        checks.append(_c("OK", "配置校验", "{} 个 /72 网段".format(len(segs))))
    except Exception as e:
        checks.append(_c("FAIL", "配置校验", str(e)))
        return checks

    wan = cfg.get("WAN_IF", "")
    if os.path.isdir("/sys/class/net"):
        if os.path.exists("/sys/class/net/{}".format(wan)):
            checks.append(_c("OK", "WAN 接口", wan))
        else:
            checks.append(_c("FAIL", "WAN 接口", "{} 不存在".format(wan)))
        for s in segs:
            ok = os.path.exists("/sys/class/net/{}".format(s["interface"]))
            checks.append(_c("OK" if ok else "FAIL", "内网桥 {}".format(s["interface"]),
                             "存在" if ok else "不存在，请先创建网桥"))

    # prefix detection
    try:
        prefix64 = core.detect_prefix64(wan)
        checks.append(_c("OK", "当前 /64 前缀", prefix64))
    except Exception as e:
        prefix64 = None
        checks.append(_c("FAIL", "当前 /64 前缀", str(e)))

    # check overlap: WAN own IPv6 inside an internal /72 subnet (subnet_index=0 trap)
    if prefix64 and segs:
        try:
            layout = core.build_layout(prefix64, segs)
            rc, out, _ = _run(["ip", "-o", "-6", "addr", "show", "dev", wan, "scope", "global"])
            wan_ips = [l.split("inet6")[1].split()[0].split("/")[0] for l in out.splitlines() if "inet6" in l]
            for s in segs:
                net = __import__("ipaddress").IPv6Network(layout[s["interface"]]["network"])
                for ip in wan_ips:
                    if __import__("ipaddress").IPv6Address(ip) in net:
                        checks.append(_c("WARN", "网段重叠", "{} ({}) 覆盖了 WAN 自身地址 {}，建议换 subnet_index".format(
                            s["interface"], layout[s["interface"]]["network"], ip)))
        except Exception as e:
            checks.append(_c("WARN", "网段重叠检查", str(e)))

    for tool in ("ip", "systemctl", "kea-dhcp6", "radvd"):
        checks.append(_c("OK" if shutil.which(tool) else "FAIL", "依赖工具 {}".format(tool),
                         shutil.which(tool) or "未安装"))

    def svc(name):
        rc, _, _ = _run(["systemctl", "is-active", "--quiet", name])
        return rc == 0

    for name in ("kea-dhcp6-server", "radvd"):
        ok = svc(name)
        checks.append(_c("OK" if ok else "FAIL", "服务 {}".format(name), "active" if ok else "未运行"))

    # sysctl
    vals = {}
    for key, path in (
        ("all.forwarding", "/proc/sys/net/ipv6/conf/all/forwarding"),
        ("{}.accept_ra".format(wan), "/proc/sys/net/ipv6/conf/{}/accept_ra".format(wan)),
    ):
        try:
            vals[key] = Path(path).read_text().strip()
        except Exception:
            vals[key] = "?"
    if vals.get("all.forwarding") == "1":
        checks.append(_c("OK", "IPv6 转发", "all.forwarding=1"))
    else:
        checks.append(_c("WARN", "IPv6 转发", "all.forwarding={}（运行 ipv6sync run 会设为 1）".format(vals.get("all.forwarding"))))
    if vals.get("{}.accept_ra".format(wan)) == "2":
        checks.append(_c("OK", "WAN accept_ra", "2（转发开启后仍可自动获取前缀）"))
    else:
        checks.append(_c("WARN", "WAN accept_ra", "当前 {}（建议为 2）".format(vals.get("{}.accept_ra".format(wan)))))

    # state file
    sf = cfg.get("STATE_FILE")
    if os.path.exists(sf):
        try:
            st = core.read_state(sf)
            if prefix64 and st.get("prefix64") == prefix64:
                layout = core.build_layout(prefix64, segs)
                _, proxies, changes = core.live_plan(st, layout, wan)
                ok = not changes and st.get("layout") == layout and not Path(sf + ".pending").exists()
                checks.append(_c("OK" if ok else "FAIL", "同步状态",
                                 f"期望 NDP 代理 {len(proxies)} 个，待修复 {len(changes)} 项"
                                 + ("" if ok else "，请运行 ipv6sync run")))
                plans = core.delegation.layout(cfg, prefix64, segs)
                if plans:
                    actual = core.read_state(Path(sf).with_suffix(".lxc.json"))
                    checks.append(_c("OK" if svc("ndppd") else "FAIL", "ndppd", "LXC NDP 代理"))
                    for vmid, plan in plans.items():
                        entry = actual.get(vmid, {})
                        rc, output, _ = _run(["ip", "-j", "-6", "route", "show", "exact", plan["network"]])
                        ok = (not rc and entry.get("via") and entry == dict(plan, via=entry["via"])
                              and any(r.get("gateway") == entry["via"] and r.get("dev") == plan["bridge"]
                                      for r in json.loads(output)))
                        checks.append(_c("OK" if ok else "FAIL", f"LXC {vmid} 路由",
                                         plan["network"] if ok else "状态或下一跳不匹配"))
            else:
                checks.append(_c("WARN", "同步状态", "state.json 前缀 {} != 当前 {}".format(st.get("prefix64"), prefix64)))
        except Exception as e:
            checks.append(_c("FAIL", "同步状态", "无法读取: {}".format(e)))
    else:
        checks.append(_c("WARN", "同步状态", "尚无 {}（运行一次 ipv6sync run）".format(sf)))

    # DDNS config (never print secret)
    ddns_file = cfg.get("DDNS_CONFIG") or "/etc/ipv6sync/ddns.json"
    if os.path.exists(ddns_file):
        try:
            d = core.read_state(ddns_file)
            tok = bool(d.get("api_token") or d.get("global_key"))
            checks.append(_c("OK" if d.get("base_host") and tok else "WARN", "DDNS 配置",
                             "base_host={} · 凭据{}".format(d.get("base_host", "未设置"), "已配置" if tok else "未配置")))
        except Exception as e:
            checks.append(_c("WARN", "DDNS 配置", str(e)))
    else:
        checks.append(_c("WARN", "DDNS 配置", "尚未配置（打开面板填写）"))

    if os.path.exists("/etc/cron.d/ipv6sync"):
        checks.append(_c("OK", "cron 自动巡检", "/etc/cron.d/ipv6sync 存在"))
    else:
        checks.append(_c("WARN", "cron 自动巡检", "未找到 /etc/cron.d/ipv6sync"))

    rc, out, _ = _run(["systemctl", "is-active", "--quiet", "ipv6sync-panel"])
    checks.append(_c("OK" if rc == 0 else "WARN", "面板服务", "active" if rc == 0 else "未运行"))
    return checks


def print_report(checks):
    icons = {"OK": "  OK  ", "WARN": " WARN ", "FAIL": " FAIL "}
    for c in checks:
        print("[{}] {:<26} {}".format(icons.get(c["status"], c["status"]), c["name"], c["detail"]))
    fails = sum(1 for c in checks if c["status"] == "FAIL")
    warns = sum(1 for c in checks if c["status"] == "WARN")
    print("\n结果: {} 项通过，{} 项警告，{} 项失败".format(
        len(checks) - fails - warns, warns, fails))
