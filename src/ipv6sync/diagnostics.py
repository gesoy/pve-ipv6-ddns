"""Read-only diagnostics for a single PVE host."""
import ipaddress


def observe_prefix(state, prefix, timestamp):
    """Record transitions only. Missing samples do not end an observation."""
    try:
        network = ipaddress.IPv6Network(prefix)
    except (TypeError, ValueError):
        return
    if network.prefixlen != 64 or not network.subnet_of(ipaddress.IPv6Network("2000::/3")):
        return
    history = state.get("prefix_history", [])
    if not history or history[0]["prefix"] != str(network):
        state["prefix_history"] = [{"prefix": str(network), "time": timestamp}] + history[:31]


def check_resolution(mapping, proxied, run):
    """Use the PVE system resolver. Never accept a hostname from the HTTP body."""
    fqdn = mapping["fqdn"]
    rc, output, _ = run(["getent", "ahostsv6", fqdn + "."], timeout=6)
    if rc:
        reason = "查询超时" if rc == 124 else "系统解析器未返回 IPv6，请检查 DNS 或稍后重试"
        return {"ok": False, "message": reason}
    addresses = set()
    for line in output.splitlines():
        try:
            ip = ipaddress.IPv6Address(line.split()[0])
        except (ValueError, IndexError):
            continue
        if not ip.ipv4_mapped:
            addresses.add(ip)
    answers = [str(ip) for ip in sorted(addresses)]
    if not answers:
        return {"ok": False, "message": "未解析到 IPv6 地址"}
    if proxied:
        message = "已解析到 IPv6，代理模式不比较源站地址"
    elif ipaddress.IPv6Address(mapping["ip"]) not in addresses:
        message = "解析与目标不符，请检查记录或等待缓存过期"
    elif len(answers) > 1:
        message = "包含目标地址，另有其他 IPv6 记录"
    else:
        message = "解析与目标地址一致"
    return {"ok": True, "message": message, "addresses": answers}
