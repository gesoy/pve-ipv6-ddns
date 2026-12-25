# -*- coding: utf-8 -*-
"""Unified command line interface.

Usage examples:
  ipv6sync run          # sync current /64 -> configured /72 subnets (cron every minute)
  ipv6sync dry-run      # preview actions, change nothing
  ipv6sync serve        # run the web panel (systemd uses this)
  ipv6sync sync-ddns    # run one Cloudflare DDNS pass
  ipv6sync doctor       # read-only environment diagnostics
  ipv6sync self-test    # offline unit/integration self-tests
  ipv6sync version
"""

import argparse
import getpass
import json
import os
import sys

from . import __version__


def _load_core():
    from . import core
    return core


def cmd_run(args):
    core = _load_core()
    if os.name != "posix":
        print("ipv6sync run 只能在 Linux (PVE) 上运行；本地可用 self-test。", file=sys.stderr)
        return 1
    import fcntl
    os.makedirs("/run/lock", exist_ok=True)
    with open("/run/lock/ipv6sync.lock", "w") as lockf:
        try:
            fcntl.flock(lockf, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return 0  # another instance is running; silently skip
        try:
            core.cmd_run(dry_run=False)
            return 0
        except Exception as e:
            print("ipv6sync 同步失败: {}".format(e), file=sys.stderr)
            return 1


def cmd_dry_run(args):
    core = _load_core()
    core.cmd_run(dry_run=True)
    return 0


def cmd_serve(args):
    from .panel import DDNSManager
    mgr = DDNSManager()
    cfg = mgr.load_config()
    host = args.listen or cfg.get("listen_host", "0.0.0.0")
    port = args.port or int(cfg.get("listen_port", 18080))
    mgr.run_forever(host, port)
    return 0


def cmd_demo(args):
    from .panel import DemoBackend
    import tempfile
    data_dir = tempfile.mkdtemp(prefix="ipv6sync-demo-")
    backend = DemoBackend(data_dir)
    mgr = backend.mgr
    mgr.demo_backend = backend
    print("=" * 60)
    print("演示模式（不连接真实 Cloudflare，不修改任何真实配置）")
    print("访问: http://127.0.0.1:{}".format(args.port or 18081))
    print("密码: admin123")
    print("=" * 60)
    mgr.run_forever("127.0.0.1", args.port or 18081)
    return 0


def cmd_sync_ddns(args):
    from .panel import DDNSManager
    mgr = DDNSManager()
    res = mgr.sync_ddns(force=True)
    print(json.dumps(res, ensure_ascii=False))
    return 0 if res.get("ok") else 1


def cmd_set_password(args):
    from .panel import set_password_cli
    pw = args.password
    if not pw:
        p1 = getpass.getpass("新面板密码（至少 8 位）: ")
        p2 = getpass.getpass("再输一次: ")
        if p1 != p2:
            print("两次输入不一致", file=sys.stderr)
            return 1
        pw = p1
    set_password_cli(pw)
    return 0


def cmd_doctor(args):
    from .doctor import run_doctor, print_report
    checks = run_doctor(getattr(args, "config", None))
    print_report(checks)
    return 0 if all(c["status"] != "FAIL" for c in checks) else 1


def cmd_self_test(args):
    from . import core
    from . import panel
    core.self_test()
    panel.self_test()
    return 0


def cmd_migrate_config(args):
    from .config import migrate_legacy_config
    ok, msg = migrate_legacy_config()
    print(msg)
    return 0 if ok else 1


def cmd_cleanup(args):
    """Remove addresses and NDP proxies recorded in state.json (used by uninstall)."""
    from .config import load_sync_config
    try:
        cfg = load_sync_config()
        state_file = cfg.get("STATE_FILE")
        wan_if = cfg.get("WAN_IF")
    except Exception:
        state_file = "/var/lib/ipv6sync/state.json"
        wan_if = None
    import json as _json
    if not os.path.exists(state_file):
        print("没有状态文件，无需清理:", state_file)
        return 0
    st = _json.load(open(state_file, encoding="utf-8"))
    cmds = []
    for iface, cidrs in (st.get("bridges") or {}).items():
        for cidr in cidrs:
            cmds.append(["ip", "-6", "addr", "del", cidr, "dev", iface])
    for ip in st.get("proxy_ips") or []:
        if wan_if:
            cmds.append(["ip", "-6", "neigh", "del", "proxy", ip, "dev", wan_if])
    import subprocess
    ok = 0
    for c in cmds:
        p = subprocess.run(c, text=True, capture_output=True)
        if p.returncode == 0:
            ok += 1
    # 清空已清理状态，避免重装后误以为地址还在（verify 会失败但 plan 无能可做）
    st["bridges"] = {}
    st["proxy_ips"] = []
    try:
        with open(state_file, "w", encoding="utf-8") as f:
            _json.dump(st, f, ensure_ascii=False, indent=2)
    except Exception:
        pass
    print("已清理 {} 条地址/NDP 代理记录（共尝试 {} 条）".format(ok, len(cmds)))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="ipv6sync", description="PVE IPv6 /72 subnet sync & Cloudflare DDNS")
    parser.add_argument("--version", action="version", version="ipv6sync {}".format(__version__))
    sub = parser.add_subparsers(dest="cmd")

    sub.add_parser("run", help="执行一次 IPv6 /72 前缀同步（cron 每分钟调用）").set_defaults(func=cmd_run)
    sub.add_parser("dry-run", help="预览将执行的操作，不改动系统").set_defaults(func=cmd_dry_run)

    p_serve = sub.add_parser("serve", help="启动 Web 管理面板")
    p_serve.add_argument("--listen", default=None)
    p_serve.add_argument("--port", type=int, default=None)
    p_serve.set_defaults(func=cmd_serve)

    p_demo = sub.add_parser("demo", help="本地演示模式（假 VM/假 Cloudflare）")
    p_demo.add_argument("--port", type=int, default=None)
    p_demo.set_defaults(func=cmd_demo)

    sub.add_parser("sync-ddns", help="立即执行一次 Cloudflare DDNS 同步").set_defaults(func=cmd_sync_ddns)

    p_pw = sub.add_parser("set-password", help="设置 Web 面板登录密码")
    p_pw.add_argument("password", nargs="?", default=None)
    p_pw.set_defaults(func=cmd_set_password)

    p_doc = sub.add_parser("doctor", help="只读体检：配置、网桥、前缀、Kea/radvd、sysctl、NDP 代理、DDNS")
    p_doc.add_argument("--config", default=None)
    p_doc.set_defaults(func=cmd_doctor)

    sub.add_parser("self-test", help="离线自检").set_defaults(func=cmd_self_test)
    sub.add_parser("migrate-config", help="把旧版 config.py 迁移为 config.toml").set_defaults(func=cmd_migrate_config)
    sub.add_parser("cleanup", help="清理 state.json 记录的网桥地址与 NDP 代理").set_defaults(func=cmd_cleanup)

    args = parser.parse_args(argv)
    if not getattr(args, "cmd", None):
        parser.print_help()
        return 2
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
