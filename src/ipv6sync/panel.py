#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
panel.py — PVE 虚拟机自动 DDNS Web 面板（Cloudflare AAAA）

功能：
  - 按 VM/LXC 名称自动生成 <名称>.<base_host> 的 AAAA 记录并随 IP 变化自动更新
  - 支持为单台 VM 自定义子域名前缀、禁用同步、指定手动 IPv6 或指向 PVE 公网 IPv6
  - 自动过滤换前缀过渡期 VM 上的旧公网 IP
  - 保护非本面板创建的同名记录（除非手动开启“允许接管”）
  - 仅使用 Python 标准库；PVE 上无需 pip 安装任何包

用法：
  python3 -m ipv6sync.panel                          # 启动面板服务（前台，供 systemd 调用）
  python3 -m ipv6sync.panel --sync-now               # 立即执行一次 DDNS 同步（供脚本/cron 调用）
  python3 -m ipv6sync.panel --set-password <密码>    # 设置/重置面板登录密码
  python3 -m ipv6sync.panel --self-test              # 离线自检（模拟 VM 和模拟 Cloudflare）
  python3 -m ipv6sync.panel --demo                   # 本地演示模式（无需 PVE / 真实 Token，浏览器直接体验）
"""

import argparse
import concurrent.futures
import csv
import gzip
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import __version__ as VERSION
from pathlib import Path
from functools import wraps
from .storage import read_json, write_file
from .core import select_wan_address
from .diagnostics import check_resolution, observe_prefix

CF_COMMENT = "pve-ipv6sync-panel"     # 写入 Cloudflare 记录的 comment，用于识别本面板管理的记录
PBKDF2_ITER = 200000

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_DIR = os.environ.get("IPV6SYNC_ETC_DIR", "/etc/ipv6sync")
VAR_DIR = os.environ.get("IPV6SYNC_VAR_DIR", "/var/lib/ipv6sync")

DDNS_CONFIG_FILE = os.path.join(CONFIG_DIR, "ddns.json")
DDNS_STATE_FILE = os.path.join(VAR_DIR, "ddns_state.json")
IPV6_STATE_FILE = os.path.join(VAR_DIR, "state.json")
BASE_DIR_PATH = "/etc/ipv6sync"


def web_file_path():
    """Locate the web UI: package web/index.html first, legacy panel.html second."""
    candidates = [
        os.path.join(SCRIPT_DIR, "web", "index.html"),
        os.path.join(SCRIPT_DIR, "panel.html"),
        "/opt/ipv6sync/web/index.html",
    ]
    for c in candidates:
        if os.path.exists(c):
            return c
    return candidates[0]

DEFAULT_CONFIG = {
    "password_hash": "",
    "auth_type": "token",          # token（推荐）或 global_key
    "api_token": "",
    "email": "",
    "global_key": "",
    "base_host": "",               # 例如 host.464688.xyz
    "zone_name": "",               # 可选：手动指定 CF 区域名（如 464688.xyz），留空自动识别
    "proxied": False,              # Cloudflare 橙色云代理（默认关闭 = 仅 DNS）
    "ttl": 60,
    "interval": 60,                # 后台自动检查间隔（秒）
    "include_lxc": True,
    "include_stopped": False,
    "cleanup": True,               # 自动清理本面板创建但已不再需要的记录
    "overwrite_unmanaged": False,  # 默认不覆盖别人/手工建好的同名记录
    "listen_host": "0.0.0.0",
    "listen_port": 18080,
    # PVE 本机映射（绑定 PVE 自身的公网 IPv6）
    "self_enabled": True,
    "self_sub": "pve",
    "self_bind_root": False,
    "overrides": {},               # 键为 vmid 字符串，值为 {"enabled":bool,"sub":str,"mode":str,"ip":str}
}


# ===========================================================================
# 通用工具
# ===========================================================================

def log(msg):
    print(time.strftime("%Y-%m-%d %H:%M:%S"), msg, flush=True)


def write_json_atomic(path, data, mode=0o600):
    write_file(path, json.dumps(data, ensure_ascii=False, indent=2), mode)


def hash_password(pw):
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), bytes.fromhex(salt), PBKDF2_ITER)
    return "pbkdf2_sha256${}${}${}".format(PBKDF2_ITER, salt, dk.hex())


def verify_password(pw, stored):
    try:
        algo, iters, salt, hexd = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", pw.encode("utf-8"), bytes.fromhex(salt), int(iters))
        return hmac.compare_digest(dk.hex(), hexd)
    except Exception:
        return False


def run_cmd(cmd, timeout=10):
    """执行命令，返回 (rc, stdout, stderr)；超时不抛异常，返回 rc=124。"""
    try:
        p = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)
        return p.returncode, p.stdout.strip(), p.stderr.strip()
    except subprocess.TimeoutExpired:
        return 124, "", "timeout"
    except FileNotFoundError as e:
        return 127, "", str(e)


def normalize_fqdn(name):
    return (name or "").strip().lower().rstrip(".")


def valid_label(label):
    if not label or len(label) > 63:
        return False
    return re.match(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?$", label) is not None


def valid_domain(domain):
    domain = normalize_fqdn(domain)
    if not domain or len(domain) > 253:
        return False
    parts = domain.split(".")
    if len(parts) < 2:
        return False
    return all(valid_label(p) for p in parts)


def sanitize_label(name, vmid):
    s = (name or "").strip().lower()
    s = re.sub(r"[^a-z0-9-]+", "-", s)
    s = re.sub(r"-{2,}", "-", s).strip("-")[:63].strip("-")
    if not valid_label(s):
        s = "vm-{}".format(vmid)
    return s


def is_global_ipv6(ip_str):
    try:
        a = ipaddress.IPv6Address(ip_str)
        return a in ipaddress.IPv6Network("2000::/3")
    except Exception:
        return False


def same_ipv6(a, b):
    """按地址数值比较两个 IPv6（避免全展开写法与压缩写法不同导致反复更新）。"""
    try:
        return ipaddress.IPv6Address(str(a).strip()) == ipaddress.IPv6Address(str(b).strip())
    except Exception:
        return False


# ===========================================================================
# Cloudflare API
# ===========================================================================

class CFError(Exception):
    pass


class _IPv4HTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection forced to IPv4 (Cloudflare api over IPv6 can get reset on some ISPs)."""

    def connect(self):
        infos = socket.getaddrinfo(self.host, self.port, socket.AF_INET, socket.SOCK_STREAM)
        last_err = None
        sock = None
        for af, socktype, proto, canonname, sa in infos:
            try:
                sock = socket.socket(af, socktype, proto)
                sock.settimeout(self.timeout)
                sock.connect(sa)
                break
            except OSError as e:
                last_err = e
                if sock:
                    sock.close()
                sock = None
        if sock is None:
            raise last_err or OSError("no IPv4 address for {}".format(self.host))
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


class _IPv4HTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_IPv4HTTPSConnection, req, context=self._context)


class CloudflareAPI:
    BASE = "https://api.cloudflare.com/client/v4"

    def __init__(self, auth_type="token", api_token="", email="", global_key="", timeout=15):
        self.auth_type = auth_type
        self.api_token = api_token
        self.email = email
        self.global_key = global_key
        self.timeout = timeout

    def _headers(self):
        h = {"Content-Type": "application/json", "User-Agent": "ipv6sync-panel/{}".format(VERSION)}
        if self.auth_type == "global_key":
            h["X-Auth-Email"] = self.email
            h["X-Auth-Key"] = self.global_key
        else:
            h["Authorization"] = "Bearer {}".format(self.api_token)
        return h

    def _req(self, method, path, params=None, body=None, _retried=False, _attempt=0):
        url = self.BASE + path
        if params:
            url += "?" + urllib.parse.urlencode(params)
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, headers=self._headers(), method=method)
        try:
            try:
                opener_resp = urllib.request.urlopen(req, timeout=self.timeout)
            except urllib.error.HTTPError:
                raise
            except Exception:
                if method == "POST":  # 请求可能已经生效，下一轮先重新读取
                    raise
                # 退回强制 IPv4 的 HTTPS 连接（某些网络 IPv6 到 Cloudflare 会被重置）
                opener_resp = urllib.request.build_opener(_IPv4HTTPSHandler()).open(req, timeout=self.timeout)
            with opener_resp as resp:
                raw = resp.read().decode("utf-8")
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", errors="replace")
            status = e.code
            msg = "HTTP {}".format(status)
            try:
                j = json.loads(raw)
                errs = j.get("errors") or []
                if errs:
                    msg = "; ".join("{} (code {})".format(x.get("message"), x.get("code")) for x in errs)
            except Exception:
                if raw:
                    msg += ": " + raw[:200]
            # 429 限流时按 Retry-After 等待重试一次
            if status == 429 and not _retried:
                wait = 3
                try:
                    wait = min(int(float(e.headers.get("Retry-After", "3"))), 20)
                except Exception:
                    pass
                time.sleep(max(wait, 2))
                return self._req(method, path, params=params, body=body, _retried=True)
            raise CFError(msg)
        except Exception as e:
            if method != "POST" and _attempt < 2:
                time.sleep(1.5 * (_attempt + 1))
                return self._req(method, path, params=params, body=body, _retried=_retried, _attempt=_attempt + 1)
            raise CFError("无法连接 Cloudflare API（检查 PVE 网络/代理/DNS）: {}".format(e))

        try:
            j = json.loads(raw)
        except Exception:
            raise CFError("Cloudflare 返回了无法解析的响应")
        if not j.get("success", False):
            errs = j.get("errors") or []
            msg = "; ".join("{} (code {})".format(x.get("message"), x.get("code")) for x in errs) or "未知错误"
            raise CFError(msg)
        return j

    def verify(self):
        if self.auth_type == "global_key":
            j = self._req("GET", "/user")
            email = (j.get("result") or {}).get("email", self.email)
            return "Global Key 验证通过（{}）".format(email)
        j = self._req("GET", "/user/tokens/verify")
        st = (j.get("result") or {}).get("status", "")
        if st != "active":
            raise CFError("Token 状态不是 active（当前: {}）".format(st))
        return "API Token 验证通过"

    def find_zone(self, base_host, zone_name_override=""):
        """根据 base_host 逐级后缀查找所属 CF Zone。返回 (zone_id, zone_name)。"""
        base_host = normalize_fqdn(base_host)
        candidates = []
        if zone_name_override:
            candidates = [normalize_fqdn(zone_name_override)]
        else:
            labels = base_host.split(".")
            # 例：host.464688.xyz -> 先试 host.464688.xyz，再试 464688.xyz
            for i in range(0, len(labels) - 1):
                candidates.append(".".join(labels[i:]))
        for zname in candidates:
            j = self._req("GET", "/zones", params={"name": zname, "per_page": 1})
            res = j.get("result") or []
            if res:
                return res[0]["id"], res[0]["name"].lower()
        raise CFError("在 Cloudflare 账号下找不到 {} 对应的区域（Zone），请确认域名已接入 CF，"
                      "或手动填写区域名（如 464688.xyz）".format(base_host))

    def list_aaaa(self, zone_id):
        records = []
        page = 1
        while page <= 50:
            j = self._req("GET", "/zones/{}/dns_records".format(zone_id),
                          params={"type": "AAAA", "per_page": 100, "page": page})
            records.extend(j.get("result") or [])
            info = j.get("result_info") or {}
            total_pages = info.get("total_pages", page)
            if page >= total_pages:
                break
            page += 1
        return records

    def create_aaaa(self, zone_id, name, ip, proxied, ttl):
        body = {
            "type": "AAAA",
            "name": name,
            "content": ip,
            "proxied": bool(proxied),
            "ttl": 1 if proxied else int(ttl),
            "comment": CF_COMMENT,
        }
        j = self._req("POST", "/zones/{}/dns_records".format(zone_id), body=body)
        return j["result"]

    def update_aaaa(self, zone_id, rec_id, name, ip, proxied, ttl):
        body = {
            "type": "AAAA",
            "name": name,
            "content": ip,
            "proxied": bool(proxied),
            "ttl": 1 if proxied else int(ttl),
            "comment": CF_COMMENT,
        }
        j = self._req("PUT", "/zones/{}/dns_records/{}".format(zone_id, rec_id), body=body)
        return j["result"]

    def delete_record(self, zone_id, rec_id):
        self._req("DELETE", "/zones/{}/dns_records/{}".format(zone_id, rec_id))


# ===========================================================================
# PVE / IPv6 / DHCPv6 信息读取
# ===========================================================================

def load_managed_networks():
    """从 ipv6sync 状态读取当前托管的 /72 网段，返回 (list[IPv6Network], set[排除网关IP], state_dict)。"""
    st = read_json(IPV6_STATE_FILE, {})
    st["lxc"] = read_json(os.path.splitext(IPV6_STATE_FILE)[0] + ".lxc.json", {})
    nets = []
    gw_ips = set()
    for info in (st.get("layout") or {}).values():
        try:
            nets.append(ipaddress.IPv6Network(info["network"]))
            gw_ips.add(str(ipaddress.IPv6Address(info["gateway_cidr"].split("/")[0])))
        except Exception:
            pass
    return nets, gw_ips, st


def detect_wan_ipv6(wan_if=None):
    """获取 PVE 外网口当前公网 IPv6 和 /64 前缀（优先用默认路由网卡）。"""
    if not wan_if:
        _, out, _ = run_cmd(["ip", "-6", "route", "show", "default"], timeout=5)
        m = re.search(r"\bdev\s+(\S+)", out)
        wan_if = m.group(1) if m else "vmbr0"

    _, route_out, _ = run_cmd(["ip", "-6", "route", "get", "2400:3200::1"], timeout=5)
    src_ip = None
    m = re.search(r"\bsrc\s+([0-9a-f:]+)", route_out)
    if m and is_global_ipv6(m.group(1)):
        src_ip = m.group(1)

    _, addr_out, _ = run_cmd(["ip", "-o", "-6", "addr", "show", "dev", wan_if, "scope", "global"], timeout=5)
    chosen = select_wan_address(addr_out, src_ip)
    net64 = str(ipaddress.ip_network("{}/64".format(chosen), strict=False)) if chosen else ""
    return {"wan_if": wan_if, "wan_ip": chosen or "", "prefix64": net64}


def read_guest_conf(kind, node, vmid):
    paths = [
        "/etc/pve/nodes/{}/qemu-server/{}.conf".format(node, vmid),
        "/etc/pve/nodes/{}/lxc/{}.conf".format(node, vmid),
        "/etc/pve/qemu-server/{}.conf".format(vmid),
        "/etc/pve/lxc/{}.conf".format(vmid),
    ]
    if kind == "lxc":
        paths = [paths[1], paths[3]] + paths[:2]
    for p in paths:
        if os.path.exists(p):
            try:
                with open(p, "r", encoding="utf-8", errors="ignore") as f:
                    return f.read()
            except Exception:
                pass
    return ""


def parse_macs_from_conf(text):
    macs = set()
    for line in text.splitlines():
        if re.match(r"^net\d+:", line.strip()):
            for m in re.findall(r"\b([0-9a-f]{2}(?::[0-9a-f]{2}){5})\b", line, re.I):
                macs.add(m.lower())
    return sorted(macs)


def list_pve_guests(include_lxc=True, include_stopped=False):
    """优先用 pvesh 读集群资源，失败退回 qm/pct 列表。"""
    guests = []
    rc, out, _ = run_cmd(["pvesh", "get", "/cluster/resources", "--type", "vm", "--output-format", "json"], timeout=15)
    if rc == 0 and out:
        try:
            items = json.loads(out)
        except ValueError as exc:
            raise RuntimeError("PVE 资源清单解析失败，已暂停同步") from exc
        if not isinstance(items, list):
            raise RuntimeError("PVE 资源清单格式异常，已暂停同步")
        local_node = os.uname().nodename if hasattr(os, "uname") else ""
        for it in items:
            kind = it.get("type")
            if kind not in ("qemu", "lxc"):
                raise RuntimeError("PVE 资源类型异常，已暂停同步")
            if kind == "lxc" and not include_lxc:
                continue
            status = it.get("status", "")
            if status not in ("running", "stopped", "paused"):
                raise RuntimeError("PVE 虚拟机状态未知，已暂停同步")
            if status != "running" and not include_stopped:
                continue
            if it.get("template") == 1:
                continue
            guests.append({
                "vmid": int(it["vmid"]),
                "kind": kind,
                "node": it.get("node") or local_node,
                "name": (it.get("name") or "").strip(),
                "status": status,
            })
    else:
        # 兜底：解析本机 qm list / pct list
        rc_q, out_q, _ = run_cmd(["qm", "list"], timeout=10)
        if rc_q != 0 or not out_q.strip() or "VMID" not in out_q.splitlines()[0].split():
            raise RuntimeError("无法读取 QEMU 清单，已暂停同步")
        for line in out_q.splitlines()[1:]:
            m = re.match(r"^\s*(\d+)\s+(.+?)\s+(running|stopped|paused)\s+", line)
            if not m:
                if line.strip():
                    raise RuntimeError("QEMU 清单格式异常，已暂停同步")
                continue
            vmid, name, status = int(m.group(1)), m.group(2).strip(), m.group(3)
            if status != "running" and not include_stopped:
                continue
            conf = read_guest_conf("qemu", "", vmid)
            if re.search(r"^template:\s*1\s*$", conf, re.M):
                continue
            guests.append({"vmid": vmid, "kind": "qemu", "node": "", "name": name, "status": status})
        if include_lxc:
            rc_l, out_l, _ = run_cmd(["pct", "list"], timeout=10)
            if rc_l != 0 or not out_l.strip() or "VMID" not in out_l.splitlines()[0].split():
                raise RuntimeError("无法读取 LXC 清单，已暂停同步")
            for line in out_l.splitlines()[1:]:
                toks = line.split()
                if toks and (len(toks) < 2 or not toks[0].isdigit()):
                    raise RuntimeError("LXC 清单格式异常，已暂停同步")
                if toks:
                    vmid, status = int(toks[0]), toks[1]
                    if status != "running" and not include_stopped:
                        continue
                    guests.append({"vmid": vmid, "kind": "lxc", "node": "", "name": "", "status": status})

    # 补充 MAC 地址、过滤模板
    out = []
    for g in guests:
        conf = read_guest_conf(g["kind"], g["node"], g["vmid"])
        if re.search(r"^template:\s*1\s*$", conf, re.M):
            continue
        if not g["name"]:
            field = "hostname" if g["kind"] == "lxc" else "name"
            match = re.search(r"^" + field + r":[ \t]*(.+)$", conf, re.M)
            g["name"] = match.group(1).strip() if match else ""
            if not g["name"]:
                g["name_missing"] = True
                g["name"] = "vm-{}".format(g["vmid"])
        g["macs"] = parse_macs_from_conf(conf)
        out.append(g)
    out.sort(key=lambda x: x["vmid"])
    return out


def get_kea_lease_file():
    default = "/var/lib/kea/kea-leases6.csv"
    kea_conf = "/etc/kea/kea-dhcp6.conf" if os.path.exists("/etc/kea/kea-dhcp6.conf") else "/etc/kea/kea-dhcp6-server.conf"
    if os.path.exists(kea_conf):
        try:
            with open(kea_conf, "r", encoding="utf-8") as f:
                j = json.load(f)
            name = (((j.get("Dhcp6") or {}).get("lease-database")) or {}).get("name")
            if name:
                return name
        except Exception:
            pass
    return default


def read_kea_leases():
    """读取 Kea DHCPv6 CSV 租约，返回 {mac: [ip, ...]}（仅有效未过期租约）。"""
    result = {}
    path = get_kea_lease_file()
    if not os.path.exists(path):
        return result
    now = int(time.time())
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            # Kea memfile appends changes. Only the final row for each address counts.
            latest = {}
            for row in csv.DictReader(f):
                address = row.get("address") or row.get("#address")
                if address:
                    latest[address.strip()] = row
    except Exception:
        return result

    for ip, d in latest.items():
        try:
            hw = (d.get("hwaddr") or "").strip().lower()
            state = (d.get("state") or "0").strip()
            expire = int(d.get("expire") or "0")
            if state != "0" or d.get("valid_lifetime") == "0" or (expire and expire <= now):
                continue
            if not hw or not is_global_ipv6(ip):
                continue
            result.setdefault(hw, []).append(ip)
        except Exception:
            continue
    return result


def query_qemu_agent_ipv6(vmid):
    rc, out, _ = run_cmd(["qm", "agent", str(int(vmid)), "network-get-interfaces"], timeout=5)
    if rc != 0 or not out:
        return []
    try:
        data = json.loads(out)
        if isinstance(data, dict) and "result" in data:
            data = data["result"]
        if isinstance(data, str):
            data = json.loads(data)
    except Exception:
        return []
    ips = []
    if isinstance(data, list):
        for iface in data:
            for a in iface.get("ip-addresses") or []:
                if a.get("ip-address-type") == "ipv6" and is_global_ipv6(a.get("ip-address", "")):
                    ips.append(a["ip-address"])
    return sorted(set(ips), key=lambda x: int(ipaddress.IPv6Address(x)))


def query_lxc_ipv6(vmid):
    rc, out, _ = run_cmd(["pct", "exec", str(int(vmid)), "--", "ip", "-o", "-6", "addr", "show", "scope", "global"], timeout=5)
    if rc != 0:
        return []
    ips = []
    for line in out.splitlines():
        m = re.search(r"\binet6\s+(\S+)", line)
        if m:
            ip = m.group(1).split("/")[0]
            if is_global_ipv6(ip):
                ips.append(ip)
    return sorted(set(ips), key=lambda x: int(ipaddress.IPv6Address(x)))


def read_neigh_by_mac():
    """读取 IPv6 邻居表，按 MAC 归类当前活跃的公网 IPv6（排除 PVE 桥网关地址）。"""
    result = {}
    # 不加多个 nud 参数（iproute2 里多个 nud 是 AND 关系会导致无输出），直接查全部再在 Python 里过滤
    _, out, _ = run_cmd(["ip", "-o", "-6", "neigh", "show"], timeout=5)
    good_states = ("REACHABLE", "STALE", "DELAY", "PROBE")
    for line in out.splitlines():
        toks = line.split()
        if "lladdr" not in toks or not toks:
            continue
        # 末列是 NUD 状态（如 REACHABLE / STALE），FAILED/INCOMPLETE/NOARP 不采用
        state_tok = toks[-1].upper()
        if state_tok not in good_states:
            continue
        ip = toks[0]
        mac = toks[toks.index("lladdr") + 1].lower()
        if not is_global_ipv6(ip):
            continue
        result.setdefault(mac, []).append(ip)
    return result


def ip_in_nets(ip, nets):
    try:
        a = ipaddress.IPv6Address(ip)
        return any(a in n for n in nets)
    except Exception:
        return False


# ===========================================================================
# DDNS 核心管理器
# ===========================================================================

def attach_segments(mappings, segments):
    """Match the published IPv6, including manual overrides, by longest prefix."""
    networks = []
    for segment in segments:
        try:
            net = ipaddress.IPv6Network(segment["network"], strict=False)
        except (ValueError, KeyError, TypeError):
            continue
        networks.append((net, segment))
    networks.sort(key=lambda item: item[0].prefixlen, reverse=True)
    for row in mappings:
        row["segment"] = None
        if row["kind"] == "host" or row["mode"] == "wan":
            continue
        try:
            address = ipaddress.IPv6Address(row["ip"])
        except (ValueError, TypeError):
            continue
        row["segment"] = next((seg for net, seg in networks if address in net), None)


def config_transaction(fn):
    @wraps(fn)
    def locked(self, *args, **kwargs):
        with self._cfg_lock:
            return fn(self, *args, **kwargs)
    return locked


class DDNSManager:
    def __init__(self, config_file=DDNS_CONFIG_FILE, state_file=DDNS_STATE_FILE,
                 cf_factory=None, guest_provider=None, ipv6_provider=None, demo=False,
                 lock_file="/run/lock/ipv6sync-ddns.lock"):
        self.config_file = config_file
        self.state_file = state_file
        self.demo = demo
        self.lock_file = lock_file
        self._cf_factory = cf_factory or self._default_cf_factory
        self._guest_provider = guest_provider  # 测试/demo 注入用
        self._ipv6_provider = ipv6_provider    # 测试/demo 注入用

        self._cfg_lock = threading.RLock()
        self._sync_lock = threading.Lock()
        self._probe_lock = threading.Lock()
        self._resolver_slots = threading.BoundedSemaphore(2)
        self._probe_cache = None
        self.wake_event = threading.Event()

        self.sessions = {}  # token -> expire_ts
        self._session_lock = threading.Lock()
        self._login_fails = {}  # ip -> (count, ban_until)

    # ---------- 配置与状态 ----------

    def _default_cf_factory(self, cfg):
        return CloudflareAPI(
            auth_type=cfg.get("auth_type", "token"),
            api_token=cfg.get("api_token", ""),
            email=cfg.get("email", ""),
            global_key=cfg.get("global_key", ""),
        )

    def load_config(self):
        with self._cfg_lock:
            data = read_json(self.config_file, {})
        cfg = json.loads(json.dumps(DEFAULT_CONFIG))
        for key, default in DEFAULT_CONFIG.items():
            if key in data and type(data[key]) is not type(default):
                raise ValueError(f"DDNS 配置类型无效: {key}")
        cfg.update(data)
        return cfg

    def save_config(self, cfg):
        with self._cfg_lock:
            write_json_atomic(self.config_file, cfg, mode=0o600)

    def load_state(self):
        st = read_json(self.state_file, {})
        st.setdefault("zone_cache", {})
        st.setdefault("managed_ids", {})
        st.setdefault("managed_fqdns", [])
        st.setdefault("name_claims", {})
        st.setdefault("results", {})
        st.setdefault("last_sync", None)
        return st

    def save_state(self, st):
        if st.get("last_sync"):
            keys = ("time", "ok", "created", "updated", "deleted", "unchanged", "attention")
            summary = {k: st["last_sync"].get(k, 0) for k in keys}
            st["history"] = [summary] + st.get("history", [])[:47]
        write_json_atomic(self.state_file, st, mode=0o600)

    # ---------- 登录安全 ----------

    def check_login_allowed(self, ip):
        cnt, ban_until = self._login_fails.get(ip, (0, 0))
        return time.time() >= ban_until

    def record_login_fail(self, ip):
        if len(self._login_fails) >= 4096 and ip not in self._login_fails:
            self._login_fails.pop(next(iter(self._login_fails)))
        cnt, until = self._login_fails.get(ip, (0, 0))
        if until and time.time() >= until:
            cnt = 0
        cnt += 1
        ban_until = time.time() + 60 if cnt >= 5 else 0
        self._login_fails[ip] = (cnt, ban_until)

    @config_transaction
    def login(self, password, ip):
        if not self.check_login_allowed(ip):
            return None, "失败次数过多，请 60 秒后再试"
        cfg = self.load_config()
        ph = cfg.get("password_hash", "")
        if not ph or not verify_password(password, ph):
            self.record_login_fail(ip)
            return None, "密码错误"
        self._login_fails.pop(ip, None)
        tok = secrets.token_urlsafe(32)
        with self._session_lock:
            now = time.time()
            self.sessions = {k: v for k, v in self.sessions.items() if v[0] > now}
            if len(self.sessions) >= 256:
                self.sessions.pop(next(iter(self.sessions)))
            self.sessions[tok] = (now + 12 * 3600, ph)
        return tok, "ok"

    def valid_session(self, tok):
        if not tok:
            return False
        with self._cfg_lock, self._session_lock:
            exp, ph = self.sessions.get(tok, (0, ""))
            if exp <= time.time() or ph != self.load_config().get("password_hash"):
                self.sessions.pop(tok, None)
                return False
            return True

    def logout(self, tok):
        with self._session_lock:
            self.sessions.pop(tok, None)

    @config_transaction
    def change_password(self, old_pw, new_pw):
        if len(new_pw or "") < 8:
            return False, "新密码至少 8 位"
        cfg = self.load_config()
        if cfg.get("password_hash") and not verify_password(old_pw, cfg["password_hash"]):
            return False, "原密码不正确"
        cfg["password_hash"] = hash_password(new_pw)
        self.save_config(cfg)
        Path(self.config_file).with_name("initial_password.txt").unlink(missing_ok=True)
        # 改密码后强制其他已登录会话下线，由当前页面自行重登
        with self._session_lock:
            self.sessions.clear()
        return True, "密码已修改，其他会话已强制下线，请使用新密码重新登录"

    # ---------- 映射计算 ----------

    def _collect_vm_ips(self, guests, cfg):
        """并行查询每台 VM 的候选 IPv6，返回 {vmid: (ip, source_desc)}。"""
        nets, gw_ips, managed = self._demo_managed_nets(full=True) if self.demo else load_managed_networks()
        if self._ipv6_provider:
            wan_info = self._ipv6_provider()
        elif managed.get("wan_if"):
            wan_info = detect_wan_ipv6(managed["wan_if"])
        else:
            wan_info = detect_wan_ipv6()
        wan_ip = wan_info.get("wan_ip", "")
        leases = {} if self.demo else read_kea_leases()
        neigh_map = {} if self.demo else read_neigh_by_mac()

        overrides = cfg.get("overrides", {})
        results = {}

        def work(g):
            vmid = g["vmid"]
            ov = overrides.get(str(vmid), {})
            mode = ov.get("mode", "auto")
            if not ov.get("enabled", True):
                return vmid, (None, "已停用")
            if mode == "manual":
                ip = (ov.get("ip") or "").strip()
                return vmid, (ip, "手动指定") if ip else (None, "未填写手动 IPv6")
            if mode == "wan":
                return vmid, (wan_ip, "跟随 PVE 公网 IPv6") if wan_ip else (None, "未找到 PVE 公网 IPv6")

            if not wan_info.get("prefix64"):
                return vmid, (None, "WAN 前缀不可用")
            # mode == auto
            agent_ips = []
            if g["status"] == "running":
                if self._ipv6_provider:
                    agent_ips = self._ipv6_provider(g) or []
                elif g["kind"] == "qemu":
                    agent_ips = query_qemu_agent_ipv6(vmid)
                else:
                    agent_ips = query_lxc_ipv6(vmid)

            # 过滤掉旧前缀地址与网关地址：必须在托管的 /72 网段内（或还没配好 /72 时，必须属于当前 WAN 的 /64）
            cur_net64 = None
            try:
                if wan_info.get("prefix64"):
                    cur_net64 = ipaddress.ip_network(wan_info["prefix64"])
            except Exception:
                cur_net64 = None

            if cur_net64 is None:
                return vmid, (None, "WAN 前缀无效")

            # Trust only live interface addresses from this guest's current
            # delegation. A pre-migration DHCP lease may still be valid.
            plan = managed.get("lxc", {}).get(str(vmid)) if g["kind"] == "lxc" else None
            if plan:
                live = {str(ipaddress.IPv6Address(ip)) for ip in agent_ips if is_global_ipv6(ip)}
                for ip in plan["addresses"]:
                    if ip in live and (cur_net64 is None or ipaddress.IPv6Address(ip) in cur_net64):
                        return vmid, (ip, "LXC 独享网段")
                return vmid, (None, "未检测到已绑定的独享 IPv6")

            def valid_for_now(ip_list):
                out = []
                for ip in ip_list:
                    if not is_global_ipv6(ip):
                        continue
                    ip_norm = str(ipaddress.IPv6Address(ip))
                    if ip_norm in gw_ips:
                        continue
                    if nets and not ip_in_nets(ip_norm, nets):
                        continue
                    if ipaddress.IPv6Address(ip_norm) not in cur_net64:
                        continue
                    out.append(ip_norm)
                return sorted(set(out), key=lambda x: int(ipaddress.IPv6Address(x)))

            agent_good = valid_for_now(agent_ips)

            lease_ips = []
            neigh_ips = []
            for mac in g.get("macs") or []:
                lease_ips.extend(leases.get(mac.lower(), []))
                neigh_ips.extend(neigh_map.get(mac.lower(), []))
            lease_good = valid_for_now(lease_ips)
            neigh_good = valid_for_now(neigh_ips)

            # 优先取多个来源交叉验证一致的地址
            both = sorted(set(agent_good) & set(lease_good + neigh_good), key=lambda x: int(ipaddress.IPv6Address(x)))
            if both:
                return vmid, (both[0], "多源确认")
            if agent_good:
                return vmid, (agent_good[0], "Guest Agent")
            if neigh_good and lease_good:
                nb_set = set(neigh_good)
                common = [x for x in lease_good if x in nb_set]
                return vmid, ((common or lease_good)[0], "DHCPv6+邻居表")
            if lease_good:
                return vmid, (sorted(set(lease_good), key=lambda x: int(ipaddress.IPv6Address(x)))[0], "DHCPv6 租约")
            if neigh_good:
                return vmid, (neigh_good[0], "邻居表")
            return vmid, (None, "未检测到公网 IPv6")

        if guests:
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, max(1, len(guests)))) as ex:
                for vmid, res in ex.map(work, guests):
                    results[vmid] = res
        return results, wan_info

    @staticmethod
    def _probe_key(cfg):
        return (cfg.get("include_lxc", True), cfg.get("include_stopped", False),
                json.dumps(cfg.get("overrides", {}), sort_keys=True))

    def _probe(self, cfg, force):
        key = self._probe_key(cfg)
        with self._probe_lock:
            cached = self._probe_cache
            if (not force and not self.demo and cached and cached[0] == key
                    and time.monotonic() - cached[1] < 15):
                return cached[2]
            guests = (self._guest_provider(cfg) if self._guest_provider
                      else list_pve_guests(include_lxc=key[0], include_stopped=key[1]))
            result = (guests, *self._collect_vm_ips(guests, cfg))
            self._probe_cache = (key, time.monotonic(), result)
            return result

    def build_mappings(self, cfg, force_guests=False, state=None, snapshot=None):
        guests, ip_map, wan_info = snapshot or self._probe(cfg, force_guests)

        base_host = normalize_fqdn(cfg.get("base_host", ""))
        overrides = cfg.get("overrides", {})
        if state is None:
            state = self.load_state()
        last_results = state.get("results", {})

        # 1. 先算出每台的候选前缀与优先级：手动 sub 最优先 > 已认领过的稳定名字 > 新机器
        claims = dict(state.get("name_claims", {}))
        entries = []
        for g in guests:
            vmid = g["vmid"]
            key_str = str(vmid)
            ov = overrides.get(key_str, {})
            enabled = ov.get("enabled", True)
            sub_raw = (ov.get("sub") or "").strip().lower().rstrip(".")
            mode = ov.get("mode", "auto")
            manual_ip = (ov.get("ip") or "").strip()
            note = ""

            # 用户如果把完整 FQDN 粘进子域名框，自动剥掉 .base_host
            sub_error = ""
            if sub_raw and base_host:
                if sub_raw == base_host:
                    sub_raw = ""
                elif sub_raw.endswith("." + base_host):
                    sub_raw = sub_raw[: -(len(base_host) + 1)]

            if sub_raw:
                labels = sub_raw.split(".")
                if not all(valid_label(x) for x in labels):
                    sub_error = "子域名前缀含非法字符（仅允许 a-z、0-9、-，可用 . 分级）"
                prefix = sub_raw
                prio = (0, vmid)
            else:
                natural = sanitize_label(g["name"], vmid)
                claimed = claims.get(key_str)
                # 清单暂缺名称时沿用已有标签。名称恢复后只保留当前名称的重名后缀。
                if g.get("name_missing") and valid_label(claimed):
                    prefix = claimed
                elif claimed == natural + "-" + key_str:
                    prefix = claimed
                else:
                    prefix = natural
                prio = (1, vmid)
                if natural != (g["name"] or "").strip().lower():
                    note = "名称已转为合法 DNS 标签"

            ip, ip_src = ip_map.get(vmid, (None, ""))
            entries.append({
                "vmid": vmid,
                "key": key_str,
                "kind": g["kind"],
                "name": g["name"],
                "macs": g.get("macs", []),
                "status": g["status"],
                "enabled": bool(enabled),
                "sub_raw": ov.get("sub", ""),
                "prefix": prefix,
                "mode": mode,
                "manual_ip": manual_ip,
                "ip": ip or "",
                "ip_source": ip_src,
                "sub_error": sub_error,
                "note": note,
                "_prio": prio,
            })

        # 1.5 内置「PVE 本机」条目：IP 直接取 WAN 口当前公网 IPv6，且优先级最高（保其子域名不被 VM 抢）
        self_sub_raw = (cfg.get("self_sub") or "pve").strip().lower().rstrip(".")
        self_sub_error = ""
        if self_sub_raw and base_host and self_sub_raw.endswith("." + base_host):
            self_sub_raw = self_sub_raw[: -(len(base_host) + 1)]
        if not self_sub_raw:
            self_sub_raw = "pve"
        if not all(valid_label(x) for x in self_sub_raw.split(".")):
            self_sub_error = "PVE 本机子域名前缀含非法字符（仅允许 a-z、0-9、-，可用 . 分级）"
        entries.append({
            "vmid": 0,
            "key": "__self__",
            "kind": "host",
            "name": "PVE 本机",
            "status": "running",
            "enabled": bool(cfg.get("self_enabled", True)),
            "sub_raw": cfg.get("self_sub", "pve") or "pve",
            "prefix": self_sub_raw,
            "mode": "wan",
            "manual_ip": "",
            "ip": wan_info.get("wan_ip", ""),
            "ip_source": "PVE 公网 IPv6（{}）".format(wan_info.get("wan_if", "WAN")),
            "sub_error": self_sub_error,
            "note": "跟随 PVE 宿主机公网 IPv6",
            "_prio": (0, -1),
        })

        # 2. 冲突处理：按优先级先到先得，后到的同名 VM 自动追加 -<vmid>，避免来回漂移
        entries.sort(key=lambda e: e["_prio"])
        used_fqdns = set()
        for e in entries:
            fqdn = (e["prefix"] + "." + base_host).lower() if base_host and e["prefix"] else (base_host if base_host and not e["prefix"] else "")
            if fqdn and fqdn in used_fqdns and not e["sub_error"]:
                new_prefix = "{}-{}".format(e["prefix"], e["vmid"])[:63].strip("-")
                if fqdn not in (None, ""):
                    cand_fqdn = "{}.{}".format(new_prefix, base_host).lower()
                    n = 2
                    while cand_fqdn in used_fqdns and n < 20:
                        new_prefix = "{}-{}-{}".format(e["prefix"], e["vmid"], n)[:63].strip("-")
                        cand_fqdn = "{}.{}".format(new_prefix, base_host).lower()
                        n += 1
                e["prefix"] = new_prefix
                fqdn = "{}.{}".format(e["prefix"], base_host).lower()
                e["note"] = (e["note"] + "；" if e["note"] else "") + "名称与其他 VM 重复，已追加 VMID"
            e["fqdn"] = fqdn
            if fqdn:
                used_fqdns.add(fqdn)

            # 结合最近一次同步结果给出状态
            lr = last_results.get(e["key"], {})
            e["sync_state"] = lr.get("state", "pending")
            e["sync_msg"] = lr.get("msg", "尚未同步")
            e["cf_ip"] = lr.get("cf_ip", "")
            e["checked_at"] = lr.get("time")
            e["previous_fqdn"] = lr.get("fqdn", "")

            if not e["enabled"]:
                e["sync_state"] = "disabled"
            elif not base_host:
                e["sync_state"] = "pending"
                e["sync_msg"] = "请先填写基础域名"
            elif e["sub_error"]:
                e["sync_state"] = "error"
                e["sync_msg"] = e["sub_error"]
            elif e["mode"] == "manual" and e["manual_ip"]:
                if not is_global_ipv6(e["manual_ip"]):
                    e["sync_state"] = "error"
                    e["sync_msg"] = "手动 IP 不是公网 IPv6（2000::/3）"
                e["ip"] = e["manual_ip"]
            elif e["ip"] and not is_global_ipv6(e["ip"]):
                e["sync_state"] = "no_ip"
                e["sync_msg"] = "地址非 2000::/3 公网 IPv6（跳过，保留原记录）"

            if e["sync_state"] == "synced":
                if not e["ip"]:
                    e.update(sync_state="no_ip", sync_msg="当前未检测到 IPv6，保留原记录")
                elif lr.get("fqdn") != fqdn or not same_ipv6(e["ip"], e["cf_ip"]):
                    e.update(sync_state="pending", sync_msg="域名或地址已变化，等待同步")

            for k in ("_prio",):
                e.pop(k, None)

        entries.sort(key=lambda e: e["vmid"])
        return entries, wan_info

    # ---------- Cloudflare 区域解析与测试 ----------

    def resolve_zone(self, cf, cfg, state):
        base_host = normalize_fqdn(cfg.get("base_host"))
        override = normalize_fqdn(cfg.get("zone_name", ""))
        cache_key = "{}|{}|{}".format(base_host, override, hashlib.sha256(
            (cfg.get("api_token", "") + cfg.get("global_key", "")).encode()).hexdigest()[:12])
        zc = state.get("zone_cache", {})
        if zc.get("key") == cache_key and zc.get("zone_id"):
            return zc["zone_id"], zc["zone_name"]
        zone_id, zone_name = cf.find_zone(base_host, override)
        state["zone_cache"] = {"key": cache_key, "zone_id": zone_id, "zone_name": zone_name}
        return zone_id, zone_name

    def test_cloudflare(self, form):
        """测试连接：支持用表单里尚未保存的值测试；token 留空则用已保存的。"""
        cfg = self.load_config()
        auth_type = form.get("auth_type", cfg.get("auth_type", "token"))
        api_token = (form.get("api_token") or "").strip() or cfg.get("api_token", "")
        email = (form.get("email") or "").strip() or cfg.get("email", "")
        global_key = (form.get("global_key") or "").strip() or cfg.get("global_key", "")
        base_host = normalize_fqdn(form.get("base_host", cfg.get("base_host", "")))
        zone_name = normalize_fqdn(form.get("zone_name", cfg.get("zone_name", "")))

        if self.demo:
            cf = self._cf_factory(cfg)
            msg = cf.verify()
            if base_host:
                if not valid_domain(base_host):
                    return False, "基础域名格式不正确", {}
                zid, zname = cf.find_zone(base_host, zone_name)
                return True, msg + "；成功定位区域 {} (ID: {})".format(zname, zid), {"zone_name": zname, "zone_id": zid}
            return True, msg, {}

        try:
            if auth_type == "global_key":
                if not email or not global_key:
                    return False, "请填写邮箱和 Global API Key", {}
                if not form.get("global_key"):
                    return False, "测试已保存的 Global Key 时请重新输入一次", {}
            elif not api_token:
                return False, "请填写 Cloudflare API Token", {}

            cf = CloudflareAPI(auth_type=auth_type, api_token=api_token, email=email, global_key=global_key)
            msg = cf.verify()
            info = {}
            if base_host:
                if not valid_domain(base_host):
                    return False, "基础域名格式不正确（例如 host.464688.xyz）", {}
                zid, zname = cf.find_zone(base_host, zone_name)
                info = {"zone_name": zname, "zone_id": zid}
                msg += "；成功定位区域 {} (Zone ID: {})".format(zname, zid)
            return True, msg, info
        except CFError as e:
            return False, str(e), {}

    # ---------- 设置保存 ----------

    @config_transaction
    def update_settings(self, form):
        cfg = self.load_config()
        base_host = normalize_fqdn(form.get("base_host", cfg["base_host"]))
        if base_host and not valid_domain(base_host):
            return False, "基础域名格式不正确（例如 host.464688.xyz）"

        auth_type = form.get("auth_type", cfg["auth_type"])
        if auth_type not in ("token", "global_key"):
            return False, "不支持的认证方式"
        cfg["auth_type"] = auth_type

        # 敏感字段留空表示保持原值
        tok = (form.get("api_token") or "").strip()
        if tok:
            cfg["api_token"] = tok
        gk = (form.get("global_key") or "").strip()
        if gk:
            cfg["global_key"] = gk
        if "email" in form:
            cfg["email"] = (form.get("email") or "").strip()

        cfg["base_host"] = base_host
        cfg["zone_name"] = normalize_fqdn(form.get("zone_name", cfg["zone_name"]))
        cfg["proxied"] = bool(form.get("proxied", cfg["proxied"]))

        try:
            ttl = int(form.get("ttl", cfg["ttl"]))
            if not (60 <= ttl <= 86400):
                raise ValueError()
            cfg["ttl"] = ttl
        except Exception:
            return False, "TTL 必须是 60~86400 之间的整数（秒）"

        try:
            interval = int(form.get("interval", cfg["interval"]))
            if not (15 <= interval <= 86400):
                raise ValueError()
            cfg["interval"] = interval
        except Exception:
            return False, "同步间隔必须在 15~86400 秒之间"

        for k in ("include_lxc", "include_stopped", "cleanup", "overwrite_unmanaged",
                  "self_enabled", "self_bind_root"):
            if k in form:
                cfg[k] = bool(form[k])
        if "self_sub" in form:
            sub = (form.get("self_sub") or "").strip().lower().rstrip(".")
            if sub:
                cfg["self_sub"] = sub

        self.save_config(cfg)
        self.wake_event.set()  # 通知后台线程尽快同步一次
        return True, "设置已保存，正在后台同步"

    @config_transaction
    def update_override(self, form):
        try:
            vmid = int(form.get("vmid"))
        except Exception:
            return False, "vmid 不合法"
        cfg = self.load_config()
        ov = cfg["overrides"].get(str(vmid), {})
        if "enabled" in form:
            ov["enabled"] = bool(form["enabled"])
        if "sub" in form:
            ov["sub"] = (form.get("sub") or "").strip()
        if "mode" in form:
            if form["mode"] not in ("auto", "manual", "wan"):
                return False, "mode 不合法"
            ov["mode"] = form["mode"]
        if "ip" in form:
            ov["ip"] = (form.get("ip") or "").strip()

        # 全部默认值则不占空间
        if (ov.get("enabled", True) and not ov.get("sub") and
                ov.get("mode", "auto") == "auto" and not ov.get("ip")):
            cfg["overrides"].pop(str(vmid), None)
        else:
            cfg["overrides"][str(vmid)] = ov
        self.save_config(cfg)
        self.wake_event.set()
        return True, "已保存该虚拟机的映射设置"

    @config_transaction
    def update_self_settings(self, form):
        """更新「PVE 本机」映射设置（无需 vmid）。"""
        cfg = self.load_config()
        if "enabled" in form:
            cfg["self_enabled"] = bool(form["enabled"])
        if "sub" in form:
            sub = (form.get("sub") or "").strip().lower().rstrip(".")
            if not sub:
                sub = "pve"
            if not all(valid_label(x) for x in sub.split(".")):
                return False, "子域名前缀含非法字符（仅允许 a-z、0-9、-，可用 . 分级）"
            cfg["self_sub"] = sub
        if "bind_root" in form:
            cfg["self_bind_root"] = bool(form["bind_root"])
        self.save_config(cfg)
        self.wake_event.set()
        return True, "已保存 PVE 本机映射设置"

    # ---------- 核心同步逻辑 ----------

    def sync_ddns(self, force=False):
        """执行一次 DDNS 同步，带排他锁，返回摘要 dict。"""
        if not self._sync_lock.acquire(blocking=False):
            return {"ok": False, "message": "已有一次同步正在进行中，本次跳过"}

        # 跨进程锁（防止面板后台线程、手动按钮、cron/CLI 同时改 Cloudflare）
        lock_fd = None
        try:
            if os.name == "posix" and not self.demo:  # demo/self-test must not use host locks
                import fcntl
                os.makedirs(os.path.dirname(self.lock_file), exist_ok=True)
                lock_fd = open(self.lock_file, "w")
                try:
                    fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    # finally 块会统一释放 _sync_lock，这里不要再释放（否则 release unlocked lock）
                    return {"ok": False, "message": "另一个 DDNS 进程正在同步，本次跳过"}

            cfg = self.load_config()
            st = self.load_state()
            base_host = normalize_fqdn(cfg.get("base_host", ""))
            ts = int(time.time())

            if not base_host:
                msg = "尚未填写基础域名（base_host），仅保存配置，未连接 Cloudflare"
                st["last_sync"] = {"time": ts, "ok": False, "message": msg, "created": 0, "updated": 0, "deleted": 0, "unchanged": 0}
                self.save_state(st)
                return {"ok": False, "message": msg}
            if not valid_domain(base_host):
                msg = "基础域名格式不正确: {}".format(base_host)
                st["last_sync"] = {"time": ts, "ok": False, "message": msg, "created": 0, "updated": 0, "deleted": 0, "unchanged": 0}
                self.save_state(st)
                return {"ok": False, "message": msg}

            api_token = cfg.get("api_token", "")
            global_key = cfg.get("global_key", "")
            if not self.demo and ((cfg["auth_type"] == "token" and not api_token) or
                                  (cfg["auth_type"] == "global_key" and (not global_key or not cfg.get("email")))):
                msg = "尚未填写完整的 Cloudflare 认证信息"
                st["last_sync"] = {"time": ts, "ok": False, "message": msg, "created": 0, "updated": 0, "deleted": 0, "unchanged": 0}
                self.save_state(st)
                return {"ok": False, "message": msg}

            mappings, wan_info = self.build_mappings(cfg, force_guests=True, state=st)
            observe_prefix(st, wan_info.get("prefix64"), ts)

            cf = self._cf_factory(cfg)
            try:
                zone_id, zone_name = self.resolve_zone(cf, cfg, st)
                existing = cf.list_aaaa(zone_id)
            except CFError as e:
                # Zone 缓存失效时清掉缓存，下次重查
                st["zone_cache"] = {}
                msg = "读取 Cloudflare 失败：{}".format(e)
                st["last_sync"] = {"time": ts, "ok": False, "message": msg, "created": 0, "updated": 0, "deleted": 0, "unchanged": 0}
                self.save_state(st)
                log(msg)
                return {"ok": False, "message": msg}

            # 可选：让基础域名（如 host.464688.xyz）本身也指向 PVE 本机
            if cfg.get("self_enabled", True) and cfg.get("self_bind_root", False):
                mappings.append({
                    "vmid": 0, "key": "__self_root__", "kind": "host",
                    "name": "基础域名（PVE 本机）", "status": "running", "enabled": True,
                    "sub_raw": "", "prefix": "", "mode": "wan", "manual_ip": "",
                    "ip": wan_info.get("wan_ip", ""), "ip_source": "PVE 公网 IPv6",
                    "sub_error": "", "note": "", "fqdn": base_host,
                    "sync_state": "pending", "sync_msg": "", "cf_ip": "",
                    "hidden": True,
                })
            results = dict(st.get("results", {}))
            stats = {"created": 0, "updated": 0, "deleted": 0, "unchanged": 0}
            proxied = bool(cfg.get("proxied", False))
            want_ttl = 1 if proxied else int(cfg.get("ttl", 60))
            managed_ids = dict(st.get("managed_ids", {}))
            prev_fqdns = set(st.get("managed_fqdns", []))

            protected_fqdns = set()  # 本次没拿到 IP / 有冲突的域名：不清理其旧记录
            new_managed_ids = {}
            new_managed_fqdns = set()
            new_claims = dict(st.get("name_claims", {}))

            by_name = {}
            for r in existing:
                by_name.setdefault(normalize_fqdn(r.get("name")), []).append(r)

            last_err_msgs = []
            for m in mappings:
                key = m["key"]
                fqdn = normalize_fqdn(m["fqdn"])

                new_claims[key] = m["prefix"]
                last_rec = results.get(key, {})
                last_fqdn = normalize_fqdn(last_rec.get("fqdn", ""))

                if not m["enabled"]:
                    results[key] = {"state": "disabled", "msg": "已停用", "cf_ip": "", "fqdn": "", "time": ts}
                    # 用户明确停用时，上次记录的域名应当被清理（不要放进 protected）
                    continue
                if m["sub_error"] or not fqdn:
                    results[key] = {"state": "error", "msg": m["sub_error"] or "域名为空",
                                    "cf_ip": last_rec.get("cf_ip", ""), "fqdn": last_fqdn, "time": ts}
                    if last_fqdn:
                        protected_fqdns.add(last_fqdn)
                    continue
                if fqdn != zone_name and not fqdn.endswith("." + zone_name):
                    msg = "域名 {} 不属于 Cloudflare 区域 {}（请检查基础域名/区域名设置）".format(fqdn, zone_name)
                    results[key] = {"state": "error", "msg": msg, "cf_ip": last_rec.get("cf_ip", ""),
                                    "fqdn": last_fqdn or fqdn, "time": ts}
                    if last_fqdn:
                        protected_fqdns.add(last_fqdn)
                    protected_fqdns.add(fqdn)
                    last_err_msgs.append(msg)
                    continue

                ip = m["ip"]
                if not ip or not is_global_ipv6(ip):
                    # 暂时拿不到 IP 时保留上次已同步的记录，防止网络抖动导致 DNS 被删
                    prev_cf_ip = last_rec.get("cf_ip", "")
                    keep_fqdn = last_fqdn or fqdn
                    protected_fqdns.add(keep_fqdn)
                    results[key] = {
                        "state": "no_ip",
                        "msg": (m["ip_source"] or "未检测到公网 IPv6") + ("（保留原记录 {}）".format(prev_cf_ip) if prev_cf_ip else ""),
                        "cf_ip": prev_cf_ip,
                        "fqdn": keep_fqdn,
                        "time": ts,
                    }
                    continue

                try:
                    cands = by_name.get(fqdn, [])
                    ours = [r for r in cands if r.get("comment") == CF_COMMENT or r.get("id") in managed_ids.values()]
                    ours_ids = set(r.get("id") for r in ours)
                    others = [r for r in cands if r.get("id") not in ours_ids]

                    if others and not cfg.get("overwrite_unmanaged", False):
                        msg = "已存在同名 AAAA 记录（非本面板创建，指向 {}），为避免误覆盖已跳过".format(
                            ",".join(r.get("content", "") for r in others[:3]))
                        prev_cf_ip = others[0].get("content", "")
                        results[key] = {"state": "conflict", "msg": msg, "cf_ip": prev_cf_ip, "fqdn": fqdn, "time": ts}
                        protected_fqdns.update((last_fqdn, fqdn))
                        if last_fqdn:
                            results[key]["fqdn"] = last_fqdn
                        continue

                    target_pool = ours if ours else (cands if cfg.get("overwrite_unmanaged", False) else [])
                    target = target_pool[0] if target_pool else None

                    if target is None:
                        rec = cf.create_aaaa(zone_id, fqdn, ip, proxied, cfg["ttl"])
                        stats["created"] += 1
                        new_managed_ids[key] = rec["id"]
                        new_managed_fqdns.add(fqdn)
                        results[key] = {"state": "synced", "msg": "已创建记录", "cf_ip": ip, "fqdn": fqdn, "time": ts}
                        time.sleep(0.15)
                    else:
                        need_update = (not same_ipv6(target.get("content", ""), ip)
                                       or bool(target.get("proxied", False)) != proxied
                                       or int(target.get("ttl", 1)) != want_ttl)
                        if need_update:
                            cf.update_aaaa(zone_id, target["id"], fqdn, ip, proxied, cfg["ttl"])
                            stats["updated"] += 1
                            results[key] = {"state": "synced", "msg": "已更新 IP {} → {}".format(target.get("content"), ip), "cf_ip": ip, "fqdn": fqdn, "time": ts}
                            time.sleep(0.15)
                        else:
                            stats["unchanged"] += 1
                            results[key] = {"state": "synced", "msg": "已是最新", "cf_ip": ip, "fqdn": fqdn, "time": ts}
                        new_managed_ids[key] = target["id"]
                        new_managed_fqdns.add(fqdn)

                        # 清理本面板产生的重复同名记录，防止旧 IP 还在负载均衡里混用
                        for extra in target_pool[1:]:
                            if extra.get("comment") == CF_COMMENT or extra.get("id") in managed_ids.values():
                                cf.delete_record(zone_id, extra["id"])
                                stats["deleted"] += 1
                                time.sleep(0.15)
                except CFError as e:
                    msg = "Cloudflare 写入失败：{}".format(e)
                    results[key] = {"state": "error", "msg": msg, "cf_ip": results.get(key, {}).get("cf_ip", ""),
                                    "fqdn": last_fqdn or fqdn, "time": ts}
                    last_err_msgs.append("{}: {}".format(fqdn, e))
                    if last_fqdn:
                        protected_fqdns.add(last_fqdn)
                    protected_fqdns.add(fqdn)

            # 自动清理：仅删除本面板创建/管理过、且当前已不需要的记录（改名、删 VM、停用、取消勾选）
            desired_fqdns = set(new_managed_fqdns)
            # Keep ownership across missing addresses, deferred or failed deletes.
            retained = set()
            if cfg.get("cleanup", True):
                all_prev_owned_ids = set(managed_ids.values())
                for r in existing:
                    rid = r.get("id")
                    rname = normalize_fqdn(r.get("name"))
                    owned = (r.get("comment") == CF_COMMENT) or (rid in all_prev_owned_ids)
                    tracked = (rid in all_prev_owned_ids) or (rname in prev_fqdns)
                    in_zone = rname == zone_name or rname.endswith("." + zone_name)
                    if owned and tracked and in_zone and rname not in desired_fqdns and rname not in protected_fqdns:
                        try:
                            cf.delete_record(zone_id, rid)
                            stats["deleted"] += 1
                            time.sleep(0.15)
                        except CFError as e:
                            retained.add(rname)
                            last_err_msgs.append("清理旧记录 {} 失败: {}".format(rname, e))

            if not cfg.get("cleanup", True):
                retained.update(prev_fqdns)
            retained.update(protected_fqdns & prev_fqdns)
            retained_ids = {r["id"] for r in existing if normalize_fqdn(r["name"]) in retained}
            for key, rid in managed_ids.items():
                if rid in retained_ids:
                    new_managed_ids.setdefault(key, rid)
            new_managed_fqdns.update(retained)

            # name_claims / results 只保留当前映射列表里存在的 vmid，防止已删除 VM 的状态无限堆积
            present_keys = {m["key"] for m in mappings}
            new_claims = {k: v for k, v in new_claims.items() if k in present_keys}
            results = {k: v for k, v in results.items() if k in present_keys}

            st["managed_ids"] = new_managed_ids
            st["managed_fqdns"] = sorted(new_managed_fqdns)
            st["name_claims"] = new_claims
            st["results"] = results

            attention = sum(r.get("state") in ("no_ip", "conflict", "error")
                            for r in results.values())
            ok = not last_err_msgs
            msg = "新增 {}，更新 {}，清理 {}，无变化 {}".format(
                stats["created"], stats["updated"], stats["deleted"], stats["unchanged"])
            if attention:
                msg += "，需关注 {} 项".format(attention)
            if last_err_msgs:
                msg += "；部分失败（{} 项）：{}".format(len(last_err_msgs), last_err_msgs[0])
            st["last_sync"] = {"time": ts, "ok": ok, "message": msg, "attention": attention, **stats}
            self.save_state(st)
            log("DDNS 同步完成: {}".format(msg))
            return {"ok": ok, "message": msg, "stats": stats}
        except Exception as e:
            msg = "同步出现异常：{}".format(e)
            log(msg)
            try:
                st = self.load_state()
                st["last_sync"] = {"time": int(time.time()), "ok": False, "message": msg,
                                   "created": 0, "updated": 0, "deleted": 0, "unchanged": 0}
                self.save_state(st)
            except Exception:
                pass
            return {"ok": False, "message": msg}
        finally:
            if lock_fd is not None:
                lock_fd.close()
            self._sync_lock.release()

    def run_ipv6sync_now(self):
        if self.demo:
            return False, "演示模式下不执行真实的 /72 网段脚本"
        # Prefer installed CLI wrapper (new layout)
        for cli in ("/usr/local/sbin/ipv6sync", "/usr/local/bin/ipv6sync"):
            if os.path.exists(cli):
                rc, out, err = run_cmd([cli, "run"], timeout=120)
                self.wake_event.set()
                return rc == 0, (out + ("\n" + err if err else "")).strip() or ("执行完成 rc={}".format(rc))
        # Fallback: invoke package module with proper PYTHONPATH
        pkg_parent = os.path.dirname(os.path.dirname(SCRIPT_DIR))
        env = dict(os.environ)
        env["PYTHONPATH"] = pkg_parent + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        try:
            p = subprocess.run([sys.executable, "-m", "ipv6sync", "run"], text=True,
                               capture_output=True, timeout=120, env=env)
            self.wake_event.set()
            return p.returncode == 0, (p.stdout + p.stderr).strip() or "执行完成"
        except Exception as e:
            return False, "无法执行 ipv6sync run: {}".format(e)

    def verify_mapping(self, key):
        if not isinstance(key, str) or not self._resolver_slots.acquire(blocking=False):
            return {"ok": False, "message": "查询繁忙，请稍后重试"}
        try:
            cfg = self.load_config()
            mappings, _ = self.build_mappings(cfg)
            row = next((m for m in mappings if m["key"] == key), None)
            if (not row or not row["enabled"] or row["sub_error"]
                    or not valid_domain(row["fqdn"]) or not is_global_ipv6(row["ip"])):
                return {"ok": False, "message": "请先启用映射并检查域名和公网地址"}
            if self.demo:
                return {"ok": True, "message": "演示模式，未查询真实 DNS"}
            result = check_resolution(row, cfg.get("proxied", False), run_cmd)
            result.update(fqdn=row["fqdn"], ip=row["ip"])
            return result
        except RuntimeError as exc:
            return {"ok": False, "message": str(exc)}
        finally:
            self._resolver_slots.release()

    def public_status(self, force=False, preview=False):
        cfg = self.load_config()
        # Read the last complete tuple without waiting for an in-flight PVE probe.
        # Only the first paint can use an older sample. Writes always probe live.
        snapshot = None
        age = 0
        cached = self._probe_cache
        if preview and not force and not self.demo and cached and cached[0] == self._probe_key(cfg):
            elapsed = time.monotonic() - cached[1]
            if elapsed < 120:
                snapshot = cached[2]
                age = int(elapsed)
        if snapshot is None:
            snapshot = self._probe(cfg, force)
        st = self.load_state()
        mappings, wan_info = self.build_mappings(cfg, state=st, snapshot=snapshot)
        nets, _, v6st = load_managed_networks() if not self.demo else self._demo_managed_nets(full=True)

        tok = cfg.get("api_token") or cfg.get("global_key") or ""
        hint = ("****" + tok[-4:]) if tok else ""
        pub_cfg = {k: v for k, v in cfg.items() if k not in ("password_hash", "api_token", "global_key")}
        pub_cfg["token_set"] = bool(tok)
        pub_cfg["token_hint"] = hint

        demo_info = None
        if self.demo:
            demo_info = {"enabled": True}

        segments = []
        for iface, info in (v6st.get("layout") or {}).items():
            segments.append({
                "interface": iface,
                "network": info.get("network", ""),
                "gateway": info.get("gateway_cidr", ""),
                "pool": info.get("pool_summary", ""),
            })

        for vmid, plan in v6st.get("lxc", {}).items():
            segments.append(dict(interface=f"LXC {vmid} · {plan['interface']}",
                                 network=plan["network"], bound=", ".join(plan["addresses"])))
        attach_segments(mappings, segments)
        return {
            "version": VERSION,
            "config": pub_cfg,
            "last_sync": st.get("last_sync"),
            "history": st.get("history", []),
            "preview_age": age,
            "prefix_history": st.get("prefix_history", []),
            "managed_prefix": v6st.get("prefix64", ""),
            "zone": st.get("zone_cache", {}),
            "wan": wan_info,
            "ipv6_prefix64": v6st.get("prefix64", "") or wan_info.get("prefix64", ""),
            "segments": segments,
            "mappings": mappings,
            "demo": demo_info,
        }

    # ---------- 后台循环 ----------

    def _demo_managed_nets(self, full=False):
        st = getattr(self, "_demo_v6_state", {})
        nets = []
        gws = set()
        for info in st.get("layout", {}).values():
            nets.append(ipaddress.IPv6Network(info["network"]))
            gws.add(info["gateway_cidr"].split("/")[0])
        return nets, gws, st

    def run_forever(self, host, port):
        cfg = self.load_config()
        if not cfg.get("password_hash"):
            pw = secrets.token_urlsafe(9)
            cfg["password_hash"] = hash_password(pw)
            self.save_config(cfg)
            # 保存一次明文到 root 可读文件，方便用户首次登录
            pwfile = os.path.join(os.path.dirname(self.config_file), "initial_password.txt")
            write_file(pwfile, f"面板初始密码: {pw}\n请登录后立即修改密码。\n", 0o600)
            log(f"已生成初始登录密码，见 {pwfile}")

        stop_flag = threading.Event()

        def loop():
            while not stop_flag.is_set():
                try:
                    c = self.load_config()
                    interval = max(15, int(c.get("interval", 60)))
                except (OSError, ValueError, TypeError) as exc:
                    log(f"配置读取异常，暂停同步 30 秒: {exc}")
                    stop_flag.wait(30)
                    continue
                # 配置完整时才自动同步
                has_auth = bool(c.get("api_token") or c.get("global_key")) or self.demo
                if c.get("base_host") and has_auth:
                    self.sync_ddns()
                # 分段等待，wake_event 触发时提前唤醒
                waited = 0.0
                while waited < interval and not stop_flag.is_set():
                    if self.wake_event.wait(min(1.0, interval - waited)):
                        self.wake_event.clear()
                        break
                    waited += 1.0

        t = threading.Thread(target=loop, name="ddns-loop", daemon=True)
        t.start()

        handler_cls = make_handler(self)
        httpd = PanelServer((host, port), handler_cls)
        log("DDNS 面板已启动: http://{}:{}".format(host, port))
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            stop_flag.set()
            httpd.server_close()


# ===========================================================================
# Demo 模式（模拟 PVE VM + 模拟 Cloudflare，供本地体验界面和逻辑）
# ===========================================================================

class MockCloudflare(CloudflareAPI):
    """内存版 Cloudflare，用于离线自检与 --demo 体验。"""
    def __init__(self, zones=None):
        super().__init__()
        self.zones = zones or {"464688.xyz": "zone-demo-464688"}
        self.records = {}
        self._next_id = 100
        self.calls = []

    def verify(self):
        self.calls.append(("verify",))
        return "演示模式：模拟 Token 验证通过"

    def find_zone(self, base_host, zone_name_override=""):
        base_host = normalize_fqdn(base_host)
        cands = [normalize_fqdn(zone_name_override)] if zone_name_override else []
        labels = base_host.split(".")
        for i in range(0, len(labels) - 1):
            cands.append(".".join(labels[i:]))
        for z in cands:
            if z in self.zones:
                return self.zones[z], z
        raise CFError("（演示模拟）找不到区域 " + base_host)

    def list_aaaa(self, zone_id):
        self.calls.append(("list", zone_id))
        return [dict(r) for r in self.records.values() if r["zone_id"] == zone_id and r["type"] == "AAAA"]

    def create_aaaa(self, zone_id, name, ip, proxied, ttl):
        rid = "rec-{}".format(self._next_id)
        self._next_id += 1
        rec = {
            "id": rid, "zone_id": zone_id, "type": "AAAA",
            "name": normalize_fqdn(name), "content": ip,
            "proxied": bool(proxied), "ttl": 1 if proxied else int(ttl),
            "comment": CF_COMMENT,
        }
        self.records[rid] = rec
        self.calls.append(("create", name, ip))
        return dict(rec)

    def update_aaaa(self, zone_id, rec_id, name, ip, proxied, ttl):
        rec = self.records[rec_id]
        rec.update({
            "name": normalize_fqdn(name), "content": ip,
            "proxied": bool(proxied), "ttl": 1 if proxied else int(ttl),
            "comment": CF_COMMENT,
        })
        self.calls.append(("update", name, ip))
        return dict(rec)

    def delete_record(self, zone_id, rec_id):
        self.calls.append(("delete", self.records.get(rec_id, {}).get("name")))
        self.records.pop(rec_id, None)


class DemoBackend:
    def __init__(self, data_dir):
        self.data_dir = data_dir
        self.mock_cf = MockCloudflare()
        # 预置一条“非本面板创建”的冲突记录，用于演示冲突保护
        self.mock_cf.records["rec-manual"] = {
            "id": "rec-manual", "zone_id": "zone-demo-464688", "type": "AAAA",
            "name": "nas.host.464688.xyz", "content": "240e:1::9999",
            "proxied": False, "ttl": 120, "comment": "",
        }

        self._p64 = "240e:1111:2222:3333::/64"
        self.guests = [
            {"vmid": 100, "kind": "qemu", "node": "pve", "name": "debian", "status": "running", "macs": ["bc:24:11:00:00:64"]},
            {"vmid": 101, "kind": "qemu", "node": "pve", "name": "Windows 11", "status": "running", "macs": ["bc:24:11:00:00:65"]},
            {"vmid": 102, "kind": "lxc", "node": "pve", "name": "下载机", "status": "running", "macs": ["bc:24:11:00:00:66"]},
            {"vmid": 103, "kind": "qemu", "node": "pve", "name": "debian", "status": "running", "macs": ["bc:24:11:00:00:67"]},
            {"vmid": 104, "kind": "qemu", "node": "pve", "name": "nas", "status": "stopped", "macs": ["bc:24:11:00:00:68"]},
        ]
        # 最后一台叫 nas（关机），开启“包含已关机”后会演示同名记录冲突保护
        self.ip_suffix = {100: 2, 101: 5, 102: 10, 103: 7, 104: 20}

        cfg_path = os.path.join(data_dir, "ddns.json")
        st_path = os.path.join(data_dir, "ddns_state.json")
        cfg = json.loads(json.dumps(DEFAULT_CONFIG))
        cfg["password_hash"] = hash_password("admin123")
        cfg["api_token"] = "demo-fake-token-1234"
        cfg["base_host"] = "host.464688.xyz"
        write_json_atomic(cfg_path, cfg, mode=0o600)

        def guests_fn(c):
            out = []
            for g in self.guests:
                if g["kind"] == "lxc" and not c.get("include_lxc", True):
                    continue
                if g["status"] != "running" and not c.get("include_stopped", False):
                    continue
                out.append(dict(g))
            return out

        def ips_fn(g):
            net = ipaddress.ip_network(self._p64)
            return [str(net.network_address + self.ip_suffix[g["vmid"]])]

        self.mgr = DDNSManager(
            config_file=cfg_path,
            state_file=st_path,
            cf_factory=lambda c: self.mock_cf,
            guest_provider=guests_fn,
            ipv6_provider=ips_fn,
            demo=True,
        )
        self._refresh_demo_state()
        # 让 demo 的 _ipv6_provider 同时兼容无参（取 WAN 信息）与有参（取 VM IP）
        def dual_provider(g=None):
            if g is None:
                net = ipaddress.ip_network(self._p64)
                return {"wan_if": "vmbr0", "wan_ip": str(net.network_address + 1), "prefix64": str(net)}
            n = ipaddress.ip_network(self._p64)
            old_ip = str(ipaddress.IPv6Address(int(n.network_address) - (1 << 64)) + self.ip_suffix[g["vmid"]])
            return [ips_fn(g)[0], old_ip]  # 第二个故意混入旧前缀地址，测试过滤

        self.mgr._ipv6_provider = dual_provider

    def _refresh_demo_state(self):
        net64 = ipaddress.ip_network(self._p64)
        subnets = list(net64.subnets(new_prefix=72))
        self.mgr._demo_v6_state = {
            "prefix64": str(net64),
            "layout": {
                "vmbr1": {"network": str(subnets[0]), "gateway_cidr": str(subnets[0].network_address + 1) + "/72",
                          "pool_summary": str(subnets[0].network_address + 2) + " - ..."},
                "vmbr2": {"network": str(subnets[1]), "gateway_cidr": str(subnets[1].network_address + 1) + "/72",
                          "pool_summary": str(subnets[1].network_address + 2) + " - ..."},
            },
        }

    def change_prefix(self):
        self._p64 = "240e:9999:8888:7777::/64" if self._p64.startswith("240e:1111") else "240e:1111:2222:3333::/64"
        self._refresh_demo_state()
        return self.mgr.sync_ddns(force=True)


# ===========================================================================
# HTTP 服务与 API
# ===========================================================================

class PanelServer(ThreadingHTTPServer):
    def __init__(self, *args, **kwargs):
        self.slots = threading.BoundedSemaphore(32)
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            request.settimeout(15)
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()


def make_handler(mgr):
    class Handler(BaseHTTPRequestHandler):
        server_version = "IPv6SyncPanel/{}".format(VERSION)

        def log_message(self, fmt, *args):
            # 只记录非轮询请求，避免每 10 秒刷屏
            msg = fmt % args
            if "/api/status" not in msg:
                log("HTTP {} - {}".format(self.client_address[0], msg))

        # ---------- 工具 ----------

        def _send_json(self, code, obj, extra_headers=None):
            body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _send_html(self, html_text):
            body = html_text.encode("utf-8")
            accepts = self.headers.get("Accept-Encoding", "").lower().split(",")
            compress = any(item.strip() == "gzip" for item in accepts)
            if compress:
                body = gzip.compress(body, compresslevel=4)
            self.send_response(200)
            self.send_header("Vary", "Accept-Encoding")
            if compress:
                self.send_header("Content-Encoding", "gzip")
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self):
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
            if length < 0 or length > 1024 * 1024:
                self._send_json(413 if length > 0 else 400, {"ok": False, "message": "请求长度无效"})
                return None
            try:
                data = json.loads(self.rfile.read(length) if length else b"{}")
                if isinstance(data, dict):
                    return data
            except (ValueError, RecursionError):
                pass
            self._send_json(400, {"ok": False, "message": "需要有效的 JSON 对象"})
            return None

        def _session_token(self):
            c = SimpleCookie(self.headers.get("Cookie", ""))
            if "session" in c:
                return c["session"].value
            return ""

        def _require_auth(self):
            tok = self._session_token()
            if not mgr.valid_session(tok):
                self._send_json(401, {"ok": False, "message": "未登录或登录已过期"})
                return None
            return tok

        def _require_post_header(self):
            # 阻止跨站表单 CSRF（Simple Requests 不会带自定义头）
            if self.headers.get("X-Requested-With") != "XMLHttpRequest":
                self._send_json(403, {"ok": False, "message": "非法请求头"})
                return False
            return True

        # ---------- 路由 ----------

        def do_GET(self):
            path = urllib.parse.urlparse(self.path).path
            if path in ("/", "/index.html"):
                html_path = web_file_path()
                if not os.path.exists(html_path):
                    self._send_html("<h1>未找到 web/index.html，请检查安装是否完整</h1>")
                    return
                with open(html_path, "r", encoding="utf-8") as f:
                    self._send_html(f.read())
                return
            if path == "/api/session":
                authed = mgr.valid_session(self._session_token())
                self._send_json(200, {"ok": True, "authenticated": authed, "demo": bool(mgr.demo)})
                return
            if path == "/api/status":
                if not self._require_auth():
                    return
                force = "refresh=1" in (urllib.parse.urlparse(self.path).query or "")
                try:
                    preview = "preview=1" in urllib.parse.urlparse(self.path).query.split("&")
                    st = mgr.public_status(force=force, preview=preview)
                except RuntimeError as exc:
                    self._send_json(503, {"ok": False, "message": str(exc)})
                    return
                st["ok"] = True
                st["demo"] = {"enabled": True} if mgr.demo else None
                self._send_json(200, st)
                return
            self._send_json(404, {"ok": False, "message": "Not Found"})

        def do_POST(self):
            path = urllib.parse.urlparse(self.path).path
            if not self._require_post_header():
                return
            form = self._read_json()
            if form is None:
                return
            flags = ("enabled", "bind_root", "include_lxc", "include_stopped", "cleanup",
                     "overwrite_unmanaged", "self_enabled", "self_bind_root", "proxied")
            if any(type(form[k]) is not bool for k in flags if k in form):
                self._send_json(400, {"ok": False, "message": "开关参数必须为布尔值"})
                return
            if path == "/api/login" and not isinstance(form.get("password", ""), str):
                self._send_json(400, {"ok": False, "message": "密码格式无效"})
                return
            ip = self.client_address[0]

            if path == "/api/login":
                tok, msg = mgr.login(form.get("password", ""), ip)
                if tok:
                    cookie = "session={}; Path=/; HttpOnly; SameSite=Strict; Max-Age=43200".format(tok)
                    self._send_json(200, {"ok": True, "message": "登录成功"}, {"Set-Cookie": cookie})
                else:
                    self._send_json(403, {"ok": False, "message": msg})
                return

            tok = self._require_auth()
            if not tok:
                return

            if path == "/api/logout":
                mgr.logout(tok)
                self._send_json(200, {"ok": True}, {"Set-Cookie": "session=; Path=/; Max-Age=0"})
                return
            if path == "/api/settings":
                ok, msg = mgr.update_settings(form)
                self._send_json(200 if ok else 400, {"ok": ok, "message": msg})
                return
            if path == "/api/test-cloudflare":
                ok, msg, info = mgr.test_cloudflare(form)
                self._send_json(200 if ok else 400, {"ok": ok, "message": msg, "info": info})
                return
            if path == "/api/check-resolution":
                self._send_json(200, mgr.verify_mapping(form.get("key")))
                return
            if path == "/api/sync":
                res = mgr.sync_ddns(force=True)
                self._send_json(200, res)
                return
            if path == "/api/vm-override":
                ok, msg = mgr.update_override(form)
                self._send_json(200 if ok else 400, {"ok": ok, "message": msg})
                return
            if path == "/api/self-settings":
                ok, msg = mgr.update_self_settings(form)
                self._send_json(200 if ok else 400, {"ok": ok, "message": msg})
                return
            if path == "/api/password":
                ok, msg = mgr.change_password(form.get("old_password", ""), form.get("new_password", ""))
                self._send_json(200 if ok else 400, {"ok": ok, "message": msg})
                return
            if path == "/api/ipv6-run":
                ok, msg = mgr.run_ipv6sync_now()
                self._send_json(200 if ok else 500, {"ok": ok, "message": msg})
                return
            if path == "/api/demo-change-prefix" and mgr.demo:
                res = mgr.demo_backend.change_prefix()
                self._send_json(200, res)
                return

            self._send_json(404, {"ok": False, "message": "Not Found"})

    return Handler


# ===========================================================================
# 自检
# ===========================================================================

def self_test():
    tmpdir = tempfile.mkdtemp(prefix="ipv6sync-panel-test-")
    try:
        mock_cf = MockCloudflare()
        guests = [
            {"vmid": 100, "kind": "qemu", "node": "pve", "name": "debian", "status": "running", "macs": ["aa:bb:cc:00:00:01"]},
            {"vmid": 101, "kind": "qemu", "node": "pve", "name": "Debian", "status": "running", "macs": ["aa:bb:cc:00:00:02"]},
            {"vmid": 102, "kind": "lxc", "node": "pve", "name": "下载机", "status": "running", "macs": ["aa:bb:cc:00:00:03"]},
            {"vmid": 103, "kind": "qemu", "node": "pve", "name": "nas", "status": "running", "macs": ["aa:bb:cc:00:00:04"]},
            {"vmid": 104, "kind": "qemu", "node": "pve", "name": "offvm", "status": "stopped", "macs": ["aa:bb:cc:00:00:05"]},
        ]
        current_prefix = {"net": ipaddress.ip_network("240e:1111:2222:3333::/64")}
        old_prefix = {"net": ipaddress.ip_network("240e:aaaa:bbbb:cccc::/64")}
        suffix_map = {100: 2, 101: 5, 102: 10, 103: 99, 104: 50}

        def make_demo_v6_state(net64):
            subs = list(net64.subnets(new_prefix=72))
            return {
                "prefix64": str(net64),
                "layout": {
                    "vmbr1": {"network": str(subs[0]), "gateway_cidr": str(subs[0].network_address + 1) + "/72", "pool_summary": ""},
                    "vmbr2": {"network": str(subs[1]), "gateway_cidr": str(subs[1].network_address + 1) + "/72", "pool_summary": ""},
                },
            }

        cfg_path = os.path.join(tmpdir, "ddns.json")
        st_path = os.path.join(tmpdir, "state.json")

        def guest_fn(c):
            out = []
            for g in guests:
                if g["kind"] == "lxc" and not c.get("include_lxc", True):
                    continue
                if g["status"] != "running" and not c.get("include_stopped", False):
                    continue
                out.append(dict(g))
            return out

        def ip_fn(g=None):
            if g is None:
                return {"wan_if": "vmbr0", "wan_ip": str(current_prefix["net"].network_address + 1), "prefix64": str(current_prefix["net"])}
            n = current_prefix["net"]
            # 模拟过渡期：除了新 IP，还残留上一个 /64 里的旧公网 IP（测试必须过滤掉旧前缀地址）
            return [str(n.network_address + suffix_map[g["vmid"]]),
                    str(old_prefix["net"].network_address + suffix_map[g["vmid"]])]

        mgr = DDNSManager(
            config_file=cfg_path, state_file=st_path,
            cf_factory=lambda c: mock_cf, guest_provider=guest_fn, ipv6_provider=ip_fn, demo=True,
        )
        mgr._demo_v6_state = make_demo_v6_state(current_prefix["net"])

        # 1. 密码哈希与校验
        h = hash_password("hello12345")
        assert verify_password("hello12345", h) and not verify_password("bad", h)
        mgr.save_config(json.loads(json.dumps(DEFAULT_CONFIG)))
        cfg = mgr.load_config()
        cfg["password_hash"] = h
        mgr.save_config(cfg)
        ok, msg = mgr.change_password("wrong", "newpass123")
        assert not ok
        ok, msg = mgr.change_password("hello12345", "newpass123")
        assert ok, msg

        # 2. 模拟“存在非本面板创建的同名记录 nas.host...”冲突保护
        mock_cf.records["manual-nas"] = {
            "id": "manual-nas", "zone_id": "zone-demo-464688", "type": "AAAA",
            "name": "nas.host.464688.xyz", "content": "240e:1::1", "proxied": False, "ttl": 120, "comment": "",
        }

        ok, msg = mgr.update_settings({
            "auth_type": "token", "api_token": "tok-1", "base_host": "host.464688.xyz",
            "ttl": 60, "interval": 60, "proxied": False,
            "include_lxc": True, "include_stopped": False, "cleanup": True,
            "self_enabled": False,  # 本节沿用原有 VM 断言；PVE 本机映射在第 12 节单独测
        })
        assert ok, msg

        # 3. 首次同步：创建 4 条（debian, debian-101, vm-102，nas 因冲突跳过）
        r1 = mgr.sync_ddns(force=True)
        assert r1["ok"], r1
        names = {r["name"] for r in mock_cf.records.values() if r["comment"] == CF_COMMENT}
        assert names == {"debian.host.464688.xyz", "debian-101.host.464688.xyz", "vm-102.host.464688.xyz"}, names
        assert mock_cf.records["manual-nas"]["content"] == "240e:1::1", "非托管同名记录被误改！"
        st1 = mgr.load_state()
        nas_res = [v for v in st1["results"].values() if v["state"] == "conflict"]
        assert len(nas_res) == 1, st1["results"]

        # 4. 重复同步幂等：无创建、无更新、无删除
        r2 = mgr.sync_ddns(force=True)
        assert r2["stats"] == {"created": 0, "updated": 0, "deleted": 0, "unchanged": 3}, r2["stats"]

        # 5. 前缀变化（同时 VM 上残留旧前缀公网 IP，必须选新 /64 的地址）
        old_prefix["net"] = current_prefix["net"]
        current_prefix["net"] = ipaddress.ip_network("240e:9999:8888:7777::/64")
        mgr._demo_v6_state = make_demo_v6_state(current_prefix["net"])
        r3 = mgr.sync_ddns(force=True)
        assert r3["stats"]["updated"] == 3, r3
        ips_now = {r["content"] for r in mock_cf.records.values() if r["comment"] == CF_COMMENT}
        assert ips_now == {
            str(current_prefix["net"].network_address + 2),
            str(current_prefix["net"].network_address + 5),
            str(current_prefix["net"].network_address + 10),
        }, ips_now

        # 6. 改名 + 停用清理 + 临时拿不到 IP 保护
        mgr.update_override({"vmid": 100, "sub": "myserver"})
        # VM 101 模拟暂时查不到 IP：应当保留原 AAAA 记录，不能被 cleanup 删掉
        real_ip_fn = mgr._ipv6_provider
        def flaky_ip_fn(g=None):
            if g is None:
                return real_ip_fn(None)
            if g["vmid"] == 101:
                return []
            return real_ip_fn(g)
        mgr._ipv6_provider = flaky_ip_fn
        r4 = mgr.sync_ddns(force=True)
        all_names = {r["name"] for r in mock_cf.records.values() if r["comment"] == CF_COMMENT}
        assert "myserver.host.464688.xyz" in all_names
        assert "debian.host.464688.xyz" not in all_names, "改名后旧域名未清理"
        assert "debian-101.host.464688.xyz" in all_names, "VM 临时丢 IP 时不应删除原记录"
        assert "vm-102.host.464688.xyz" in all_names

        # 7. 自定义子域名转义校验
        mgr._ipv6_provider = real_ip_fn
        mgr.update_override({"vmid": 102, "sub": "Bad_Sub!"})
        st_err = mgr.build_mappings(mgr.load_config(), force_guests=True)[0]
        row102 = [m for m in st_err if m["vmid"] == 102][0]
        assert row102["sub_error"], row102

        # 8. Cloudflare API 代理模式 TTL 自动为 1（Auto）
        mgr.update_override({"vmid": 102, "sub": "lxc2"})
        mgr.update_settings({"proxied": True, "ttl": 300})
        mgr.sync_ddns(force=True)
        proxied_recs = [r for r in mock_cf.records.values() if r["comment"] == CF_COMMENT]
        assert all(r["proxied"] is True and r["ttl"] == 1 for r in proxied_recs)

        # 9. 回归：IP 等价写法比较（压缩 vs 全展开）
        assert same_ipv6(ipaddress.IPv6Address("240e::1:0:5").exploded, "240e::1:0:5")
        assert not same_ipv6("240e:1::5", "240e:1::6")
        # 验证字符串形式不同但数值相同的已有记录不会触发无谓 update
        mgr.update_override({"vmid": 100, "sub": "myserver"})
        for r in mock_cf.records.values():
            if r["name"] == "myserver.host.464688.xyz":
                r["content"] = ipaddress.IPv6Address(r["content"]).exploded
        r_exp = mgr.sync_ddns(force=True)
        assert r_exp["stats"]["updated"] == 0, "全展开写法不应触发重复更新: {}".format(r_exp)

        # 10. 回归：改密码后旧会话全部失效
        tok1, _ = mgr.login("newpass123", "127.0.0.1")
        tok2, _ = mgr.login("newpass123", "127.0.0.1")
        assert mgr.valid_session(tok1) and mgr.valid_session(tok2)
        ok_pw, _ = mgr.change_password("newpass123", "brandnew456")
        assert ok_pw
        assert not mgr.valid_session(tok1) and not mgr.valid_session(tok2), "改密码后旧会话仍有效"
        mgr.change_password("brandnew456", "newpass123")  # 还原

        # 11. 回归：无 /72 状态文件时（nets 为空），auto 模式仍只接受当前 WAN /64 内的地址，不选旧前缀 IP
        test_mgr = DDNSManager(
            config_file=cfg_path, state_file=st_path,
            cf_factory=lambda c: mock_cf, guest_provider=guest_fn, ipv6_provider=None, demo=False,
        )
        orig_lmn = globals()["load_managed_networks"]
        original_sources = {k: globals()[k] for k in
                            ("read_kea_leases", "read_neigh_by_mac", "query_lxc_ipv6")}
        globals()["read_kea_leases"] = dict
        globals()["read_neigh_by_mac"] = dict
        globals()["query_lxc_ipv6"] = lambda vmid: []
        orig_qm = globals()["query_qemu_agent_ipv6"]
        globals()["load_managed_networks"] = lambda: ([], set(), {})
        globals()["query_qemu_agent_ipv6"] = lambda vmid: [
            "2001:db8:1111::2", str(ipaddress.ip_network("240e:9999:8888:7777::/64").network_address + 2)
        ]
        orig_detect_wan = globals()["detect_wan_ipv6"]
        globals()["detect_wan_ipv6"] = lambda: {
            "wan_if": "vmbr0", "wan_ip": "240e:9999:8888:7777::1", "prefix64": "240e:9999:8888:7777::/64"
        }
        try:
            res_map, _ = test_mgr._collect_vm_ips(
                guest_fn({"include_lxc": True, "include_stopped": False}),
                {**test_mgr.load_config(), "overrides": {}},
            )
            for vmid_val, (ip_val, _) in res_map.items():
                if ip_val:
                    assert ip_val.startswith("240e:9999:8888:7777:"), "未过滤非当前 /64 的旧地址: {}".format(ip_val)
        finally:
            globals().update(original_sources)
            globals()["load_managed_networks"] = orig_lmn
            globals()["query_qemu_agent_ipv6"] = orig_qm
            globals()["detect_wan_ipv6"] = orig_detect_wan


        # 12. PVE 本机映射（绑定 PVE 自身公网 IPv6）+ 可选根域名绑定
        mgr.update_settings({"self_enabled": True, "self_sub": "pve", "self_bind_root": False})
        m_self, wan_info = mgr.build_mappings(mgr.load_config(), force_guests=True)
        hosts = [m for m in m_self if m.get("kind") == "host"]
        assert len(hosts) == 1 and hosts[0]["fqdn"] == "pve.host.464688.xyz", hosts
        assert hosts[0]["ip"] == wan_info["wan_ip"], (hosts[0]["ip"], wan_info["wan_ip"])
        mgr.sync_ddns(force=True)
        names_self = {r["name"] for r in mock_cf.records.values() if r.get("comment") == CF_COMMENT}
        assert "pve.host.464688.xyz" in names_self
        mgr.update_settings({"self_bind_root": True})
        mgr.sync_ddns(force=True)
        names_root = {r["name"] for r in mock_cf.records.values() if r.get("comment") == CF_COMMENT}
        assert "host.464688.xyz" in names_root, names_root
        mgr.update_settings({"self_bind_root": False})
        mgr.sync_ddns(force=True)
        names_root2 = {r["name"] for r in mock_cf.records.values() if r.get("comment") == CF_COMMENT}
        assert "host.464688.xyz" not in names_root2, "关闭根域名绑定后未清理"

        print("DDNS 面板自检全部通过（密码、映射规则、重名、中文名回退、冲突保护、前缀切换、改名/停用清理、丢 IP 保护、代理 TTL、IP等价比较、会话吊销、旧前缀过滤、PVE本机映射、根域名绑定）。")
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


# ===========================================================================
# 入口
# ===========================================================================

def set_password_cli(pw):
    if len(pw) < 8:
        sys.exit("密码至少 8 位")
    mgr = DDNSManager()
    cfg = mgr.load_config()
    cfg["password_hash"] = hash_password(pw)
    mgr.save_config(cfg)
    # 密码设置成功后删掉自动生成的初始密码明文文件
    init_pw = os.path.join(CONFIG_DIR, "initial_password.txt")
    if os.path.exists(init_pw):
        os.remove(init_pw)
    print("面板密码已更新。")


def main():
    ap = argparse.ArgumentParser(description="PVE 自动 DDNS 面板")
    ap.add_argument("--demo", action="store_true", help="本地演示模式（不触碰 PVE 和真实 Cloudflare）")
    ap.add_argument("--self-test", action="store_true", help="离线自检")
    ap.add_argument("--sync-now", action="store_true", help="立即执行一次 DDNS 同步")
    ap.add_argument("--set-password", metavar="PW", help="设置登录密码并退出")
    ap.add_argument("--listen", default=None, help="覆盖监听地址（默认读配置）")
    ap.add_argument("--port", type=int, default=None, help="覆盖监听端口（默认读配置 18080）")
    args = ap.parse_args()

    if args.self_test:
        self_test()
        return
    if args.set_password:
        set_password_cli(args.set_password)
        return

    if args.demo:
        data_dir = tempfile.mkdtemp(prefix="ipv6sync-demo-")
        backend = DemoBackend(data_dir)
        mgr = backend.mgr
        mgr.demo_backend = backend
        print("=" * 60)
        print("演示模式（不连接真实 Cloudflare，不修改任何真实配置）")
        print("访问: http://127.0.0.1:18081")
        print("密码: admin123")
        print("=" * 60)
        mgr.run_forever("127.0.0.1", args.port or 18081)
        return

    mgr = DDNSManager()
    cfg = mgr.load_config()
    if args.sync_now:
        res = mgr.sync_ddns(force=True)
        print(json.dumps(res, ensure_ascii=False))
        sys.exit(0 if res.get("ok") else 1)

    # 若脚本部署在 /usr/local/sbin/ipv6sync.py 也兼容

    host = args.listen or cfg.get("listen_host", "0.0.0.0")
    port = args.port or int(cfg.get("listen_port", 18080))
    mgr.run_forever(host, port)


if __name__ == "__main__":
    main()
