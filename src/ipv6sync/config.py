# -*- coding: utf-8 -*-
"""TOML configuration for the IPv6 /72 sync engine.

Layout on PVE:  /etc/ipv6sync/config.toml
Legacy layout:  /etc/ipv6sync/config.py  (auto-migrated on first load)

The in-memory dict produced by :func:`load_sync_config` intentionally keeps the
legacy uppercase field names (WAN_IF, SEGMENTS, ...) because the tested sync
engine uses them directly.
"""

from __future__ import annotations

import json
import os
import shutil
import time

try:  # Python >= 3.11
    import tomllib
except ImportError:  # pragma: no cover - PVE 8/9 ship Python 3.11+
    tomllib = None

try:
    from . import __version__
except ImportError:  # allow loading this file standalone in tests
    __version__ = "0.0.0"

ETC_DIR = os.environ.get("IPV6SYNC_ETC_DIR", "/etc/ipv6sync")
VAR_DIR = os.environ.get("IPV6SYNC_VAR_DIR", "/var/lib/ipv6sync")
DEFAULT_CONFIG_PATH = os.environ.get(
    "IPV6SYNC_CONFIG", os.path.join(ETC_DIR, "config.toml")
)
LEGACY_CONFIG_PATH = os.path.join(ETC_DIR, "config.py")

# Defaults used for every field that may be omitted from config.toml.
DEFAULTS = {
    "wan_interface": "vmbr0",
    "gateway_offset": 1,
    "dns_servers": ["2400:3200::1", "240c::6666"],
    "preferred_lifetime": 120,
    "valid_lifetime": 300,
    "renew_timer": 60,
    "kea_config": "/etc/kea/kea-dhcp6.conf",
    "radvd_config": "/etc/radvd.conf",
    "state_file": os.path.join(VAR_DIR, "state.json"),
    "ddns_config": os.path.join(ETC_DIR, "ddns.json"),
    "auto_ddns": True,
    "ddns_delay": 25,
    "segments": [],
}


class ConfigError(Exception):
    pass


def _load_toml(path):
    if tomllib is None:
        raise ConfigError("需要 Python 3.11+（tomllib）")
    try:
        with open(path, "rb") as f:
            return tomllib.load(f)
    except FileNotFoundError:
        raise
    except Exception as e:
        raise ConfigError("读取配置 {} 失败: {}".format(path, e))


def _load_legacy_py(path):
    """Read the old Python-style config (trusted local file owned by root)."""
    ns = {}
    with open(path, "r", encoding="utf-8") as f:
        exec(compile(f.read(), path, "exec"), ns)
    return {k: v for k, v in ns.items() if not k.startswith("__")}


def _normalise(data):
    """Return internal uppercase dict from TOML-ish lowercase dict."""
    for flag in ("auto_ddns", "AUTO_DDNS"):
        if flag in data and type(data[flag]) is not bool:
            raise ConfigError(f"{flag} 必须是布尔值")
    out = {"LXC": list(data.get("LXC", data.get("lxc", [])))}
    mapping = {
        "WAN_IF": "wan_interface",
        "GATEWAY_OFFSET": "gateway_offset",
        "DNS_SERVERS": "dns_servers",
        "PREFERRED_LIFETIME": "preferred_lifetime",
        "VALID_LIFETIME": "valid_lifetime",
        "RENEW_TIMER": "renew_timer",
        "KEA_CONFIG": "kea_config",
        "RADVD_CONFIG": "radvd_config",
        "STATE_FILE": "state_file",
        "DDNS_CONFIG": "ddns_config",
        "AUTO_DDNS": "auto_ddns",
        "DDNS_DELAY": "ddns_delay",
    }
    # Already-uppercase legacy dict
    if "WAN_IF" in data or "SEGMENTS" in data:
        out["WAN_IF"] = data.get("WAN_IF", data.get("WAN_IF", DEFAULTS["wan_interface"]))
        out["GATEWAY_OFFSET"] = int(data.get("GATEWAY_OFFSET", DEFAULTS["gateway_offset"]))
        out["DNS_SERVERS"] = list(data.get("DNS_SERVERS", DEFAULTS["dns_servers"]))
        out["PREFERRED_LIFETIME"] = int(data.get("PREFERRED_LIFETIME", DEFAULTS["preferred_lifetime"]))
        out["VALID_LIFETIME"] = int(data.get("VALID_LIFETIME", DEFAULTS["valid_lifetime"]))
        out["RENEW_TIMER"] = int(data.get("RENEW_TIMER", DEFAULTS["renew_timer"]))
        out["KEA_CONFIG"] = data.get("KEA_CONFIG", DEFAULTS["kea_config"])
        out["RADVD_CONFIG"] = data.get("RADVD_CONFIG", DEFAULTS["radvd_config"])
        out["STATE_FILE"] = data.get("STATE_FILE", DEFAULTS["state_file"])
        out["DDNS_CONFIG"] = data.get("DDNS_CONFIG", DEFAULTS["ddns_config"])
        out["AUTO_DDNS"] = bool(data.get("AUTO_DDNS", DEFAULTS["auto_ddns"]))
        out["DDNS_DELAY"] = int(data.get("DDNS_DELAY", DEFAULTS["ddns_delay"]))
        out["SEGMENTS"] = list(data.get("SEGMENTS", []))
        return out

    for upper, lower in mapping.items():
        out[upper] = data.get(lower, DEFAULTS[lower])
    out["WAN_IF"] = str(out["WAN_IF"])
    out["GATEWAY_OFFSET"] = int(out["GATEWAY_OFFSET"])
    out["DNS_SERVERS"] = list(out["DNS_SERVERS"])
    out["PREFERRED_LIFETIME"] = int(out["PREFERRED_LIFETIME"])
    out["VALID_LIFETIME"] = int(out["VALID_LIFETIME"])
    out["RENEW_TIMER"] = int(out["RENEW_TIMER"])
    out["STATE_FILE"] = str(out["STATE_FILE"])
    out["KEA_CONFIG"] = str(out["KEA_CONFIG"])
    out["RADVD_CONFIG"] = str(out["RADVD_CONFIG"])
    out["DDNS_CONFIG"] = str(out["DDNS_CONFIG"])
    out["AUTO_DDNS"] = bool(out["AUTO_DDNS"])
    out["DDNS_DELAY"] = int(out["DDNS_DELAY"])

    segs = []
    for s in data.get("segments", []):
        s = dict(s)
        segs.append({
            "interface": str(s["interface"]),
            "subnet_index": int(s.get("subnet_index", 0)),
            "pool_start": int(s.get("pool_start", 2)),
            "pool_end": int(s.get("pool_end", 254)),
            "reservations": dict(s.get("reservations", {}) or {}),
        })
    out["SEGMENTS"] = segs
    return out


def load_sync_config(path=None):
    """Load config from TOML, falling back to legacy config.py with migration."""
    path = path or DEFAULT_CONFIG_PATH
    legacy = None
    if path.endswith(".py"):
        legacy = path
        path = os.path.join(os.path.dirname(path), "config.toml")

    if os.path.exists(path):
        return _normalise(_load_toml(path))

    # Allow exact legacy path given via env IPV6SYNC_CONFIG=...config.py
    if os.path.exists(legacy or LEGACY_CONFIG_PATH):
        legacy = legacy or LEGACY_CONFIG_PATH
        data = _load_legacy_py(legacy)
        cfg = _normalise(data)
        try:
            write_config_toml(path, cfg)
            backup = legacy + ".bak-" + time.strftime("%Y%m%d%H%M%S")
            shutil.copy2(legacy, backup)
        except Exception as e:  # migration failure must not block legacy operation
            print("[ipv6sync] 警告: 旧 config.py 迁移 TOML 失败: {}".format(e))
        return cfg

    raise ConfigError(
        "找不到配置文件 {}（也没有旧版 config.py 可迁移）。"
        " 可从 examples/config.toml 复制一份再修改。".format(path)
    )


def _toml_str(value):
    # JSON string escaping is valid TOML basic-string escaping for our values.
    return json.dumps(str(value), ensure_ascii=False)


def _toml_value(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return _toml_str(value)
    if isinstance(value, (list, tuple)):
        return "[{}]".format(", ".join(_toml_value(x) for x in value))
    if isinstance(value, dict):
        return "{{ {} }}".format(", ".join(
            "{} = {}".format(_toml_str(k), _toml_value(v)) for k, v in value.items()
        ))
    raise TypeError("cannot encode {!r} as TOML".format(value))


def dumps_config_toml(cfg):
    """Serialise internal config dict to a readable config.toml."""
    lines = [
        "# IPv6Sync 配置文件 — 修改后下一分钟 cron 自动生效，或手动执行: ipv6sync run",
        "# 字段说明见项目 README.md（配置章节）",
        "",
        "wan_interface = {}".format(_toml_str(cfg.get("WAN_IF", "vmbr0"))),
        "gateway_offset = {}".format(int(cfg.get("GATEWAY_OFFSET", 1))),
        "dns_servers = {}".format(_toml_value(cfg.get("DNS_SERVERS", []))),
        "preferred_lifetime = {}".format(int(cfg.get("PREFERRED_LIFETIME", 120))),
        "valid_lifetime = {}".format(int(cfg.get("VALID_LIFETIME", 300))),
        "renew_timer = {}".format(int(cfg.get("RENEW_TIMER", 60))),
        "kea_config = {}".format(_toml_str(cfg.get("KEA_CONFIG", "/etc/kea/kea-dhcp6.conf"))),
        "radvd_config = {}".format(_toml_str(cfg.get("RADVD_CONFIG", "/etc/radvd.conf"))),
        "state_file = {}".format(_toml_str(cfg.get("STATE_FILE", os.path.join(VAR_DIR, "state.json")))),
        "auto_ddns = {}".format("true" if cfg.get("AUTO_DDNS", True) else "false"),
        "ddns_delay = {}".format(int(cfg.get("DDNS_DELAY", 25))),
        "",
    ]
    for s in cfg.get("SEGMENTS", []):
        lines += [
            "[[segments]]",
            "interface = {}".format(_toml_str(s["interface"])),
            "subnet_index = {}".format(int(s["subnet_index"])),
            "pool_start = {}".format(int(s.get("pool_start", 2))),
            "pool_end = {}".format(int(s.get("pool_end", 254))),
        ]
        res = s.get("reservations") or {}
        if res:
            lines.append("reservations = {}".format(_toml_value(dict(res))))
        lines.append("")
    for item in cfg.get("LXC", []):
        lines.append("[[lxc]]")
        for key in ("vmid", "bridge", "interface", "subnet_index", "offsets"):
            if key in item:
                lines.append("{} = {}".format(key, _toml_value(item[key])))
        lines.append("")
    return "\n".join(lines)


def write_config_toml(path, cfg):
    from .storage import write_file
    write_file(path, dumps_config_toml(cfg), 0o600)


def migrate_legacy_config(src=None, dst=None):
    """Explicit CLI migration: convert config.py -> config.toml, keep backup."""
    src = src or LEGACY_CONFIG_PATH
    dst = dst or DEFAULT_CONFIG_PATH
    if not os.path.exists(src):
        return False, "未找到旧版配置 {}".format(src)
    if os.path.exists(dst):
        return False, "目标已存在 {}，未覆盖".format(dst)
    data = _load_legacy_py(src)
    cfg = _normalise(data)
    write_config_toml(dst, cfg)
    backup = src + ".bak-" + time.strftime("%Y%m%d%H%M%S")
    shutil.copy2(src, backup)
    return True, "已迁移 {} -> {}（旧文件备份: {}）".format(src, dst, backup)
