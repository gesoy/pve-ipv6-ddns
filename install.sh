#!/usr/bin/env bash
# IPv6Sync 一键安装 / 升级脚本
# 用法: sudo bash install.sh [--yes] [--wan-if vmbr0] [--segment vmbr1:1] [--no-run]
set -Eeuo pipefail

SELF_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERSION="$(cat "$SELF_DIR/VERSION" 2>/dev/null || echo unknown)"
INSTALL_DIR="/opt/ipv6sync"
ETC_DIR="/etc/ipv6sync"
VAR_DIR="/var/lib/ipv6sync"
LOG_DIR="/var/log/ipv6sync"
BACKUP_DIR="/var/backups/ipv6sync"
BIN="/usr/local/sbin/ipv6sync"
SERVICE_DST="/etc/systemd/system/ipv6sync-panel.service"
CRON_DST="/etc/cron.d/ipv6sync"
LOGROTATE_DST="/etc/logrotate.d/ipv6sync"

YES=0
NO_RUN=0
WAN_IF=""
SEGMENTS=()

usage() {
    cat <<EOF
IPv6Sync ${VERSION} 一键安装 / 升级

用法: sudo bash install.sh [选项]

选项:
  --yes, -y            非交互模式（全部使用默认/参数值）
  --wan-if IFACE       外网口（默认自动检测默认 IPv6 路由的接口，通常是 vmbr0）
  --segment IF:INDEX   添加一个内网 /72 网段（可多次指定），如 --segment vmbr1:1
  --no-run             安装完成后不立即执行一次 ipv6sync run
  -h, --help           显示本帮助

示例:
  sudo bash install.sh --yes --wan-if vmbr0 --segment vmbr1:1
  sudo ./install.sh             # 交互式，全新安装
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --yes|-y) YES=1; shift ;;
        --no-run) NO_RUN=1; shift ;;
        --wan-if) WAN_IF="${2:?--wan-if 需要参数}"; shift 2 ;;
        --segment) SEGMENTS+=("${2:?--segment 需要 接口:序号}"); shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "未知参数: $1" >&2; usage; exit 2 ;;
    esac
done

if [[ $EUID -ne 0 ]]; then
    echo "错误: 请用 root 运行（sudo bash install.sh）" >&2
    exit 1
fi

if [[ ! -f "$SELF_DIR/src/ipv6sync/__init__.py" ]]; then
    echo "错误: 请在解压后的 IPv6Sync 安装包目录中运行本脚本（找不到 src/ipv6sync）" >&2
    exit 1
fi

echo "==> IPv6Sync ${VERSION} 安装开始（$(date '+%F %T')）"

# ---------- 1. 备份现有安装 ----------
TS="$(date +%Y%m%d-%H%M%S)"
if [[ -d "$ETC_DIR" || -d "$INSTALL_DIR" ]]; then
    install -d -m 700 "$BACKUP_DIR"
    mkdir -m 700 "$BACKUP_DIR/$TS"
    [[ -d "$ETC_DIR" ]] && cp -a "$ETC_DIR" "$BACKUP_DIR/$TS/etc-ipv6sync"
    [[ -d "$INSTALL_DIR" ]] && cp -a "$INSTALL_DIR" "$BACKUP_DIR/$TS/opt-ipv6sync"
    [[ -f "$SERVICE_DST" ]] && cp -a "$SERVICE_DST" "$BACKUP_DIR/$TS/"
    [[ -d "$VAR_DIR" ]] && cp -a "$VAR_DIR" "$BACKUP_DIR/$TS/var-ipv6sync"
    echo "==> 已备份现有配置/程序到 $BACKUP_DIR/$TS"
fi

# ---------- 2. 依赖检查与安装 ----------
need_pkgs=()
command -v kea-dhcp6 >/dev/null 2>&1 || need_pkgs+=(kea-dhcp6-server)
command -v radvd >/dev/null 2>&1 || need_pkgs+=(radvd)
if [[ ${#need_pkgs[@]} -gt 0 ]]; then
    if ! command -v apt-get >/dev/null 2>&1; then
        echo "错误: 缺少依赖 ${need_pkgs[*]}，且系统没有 apt-get，请手动安装。" >&2
        exit 1
    fi
    echo "==> 安装依赖: ${need_pkgs[*]}"
    mkdir -p "$LOG_DIR"
    APT_LOG="$LOG_DIR/apt-install-${TS}.log"
    if ! DEBIAN_FRONTEND=noninteractive timeout 300 apt-get install -y --no-install-recommends "${need_pkgs[@]}" \
            >"$APT_LOG" 2>&1 </dev/null; then
        echo "  apt 安装失败，日志: $APT_LOG" >&2
        tail -n 15 "$APT_LOG" >&2 || true
        exit 1
    fi
fi

# ---------- 3. 安装程序文件 ----------
mkdir -p "$ETC_DIR" "$VAR_DIR" "$LOG_DIR" /usr/local/sbin
mkdir -p "$INSTALL_DIR"
STAGE="$(mktemp -d /opt/.ipv6sync.XXXXXXXX)"
cp -a "$SELF_DIR/src/ipv6sync" "$STAGE/ipv6sync"
(cd "$STAGE" && /usr/bin/python3 -m ipv6sync self-test >/dev/null)
if [[ -d "$INSTALL_DIR/ipv6sync" ]]; then
    mv "$INSTALL_DIR/ipv6sync" "$STAGE/previous"
fi
if ! mv "$STAGE/ipv6sync" "$INSTALL_DIR/ipv6sync"; then
    [[ ! -d "$STAGE/previous" ]] || mv "$STAGE/previous" "$INSTALL_DIR/ipv6sync"
    exit 1
fi
rm -rf -- "${STAGE:?}"
chown -R root:root "$INSTALL_DIR"
chmod 700 "$ETC_DIR"

cat > "$BIN" <<'EOF'
#!/bin/sh
export PYTHONPATH="/opt/ipv6sync${PYTHONPATH:+:$PYTHONPATH}"
exec /usr/bin/python3 -m ipv6sync "$@"
EOF
chmod 755 "$BIN"
chmod -R a+rX "$INSTALL_DIR"

# ---------- 4. systemd 服务 / cron ----------
sed "s|@INSTALL_DIR@|$INSTALL_DIR|g" "$SELF_DIR/packaging/systemd/ipv6sync-panel.service" > "$SERVICE_DST"
systemctl daemon-reload
systemctl enable ipv6sync-panel.service

sed "s|@BIN@|$BIN|g" "$SELF_DIR/packaging/cron.d/ipv6sync" > "$CRON_DST"
chmod 644 "$CRON_DST"
cp "$SELF_DIR/packaging/logrotate.d/ipv6sync" "$LOGROTATE_DST"
chmod 644 "$LOGROTATE_DST"

# ---------- 5. 配置迁移 / 首次生成 ----------
if [[ ! -f "$ETC_DIR/config.toml" && -f "$ETC_DIR/config.py" ]]; then
    echo "==> 检测到旧版 config.py，自动迁移到 config.toml ..."
    "$BIN" migrate-config
fi

if [[ ! -f "$ETC_DIR/config.toml" ]]; then
    echo "==> 生成新配置文件 $ETC_DIR/config.toml"
    if [[ -z "$WAN_IF" ]]; then
        WAN_IF="$(ip -6 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}' || true)"
        [[ -z "$WAN_IF" ]] && WAN_IF="vmbr0"
    fi
    if [[ ${#SEGMENTS[@]} -eq 0 && $YES -eq 0 && -t 0 ]]; then
        echo "尚未指定内网 /72 网段。可先用 --segment 网桥:序号 添加（如 vmbr1:1）。"
        read -r -p "现在输入 网桥:序号（留空跳过）: " one || true
        [[ -n "${one:-}" ]] && SEGMENTS+=("$one")
    fi
    {
        echo "# IPv6Sync 配置文件（由 install.sh 生成）"
        echo "wan_interface = \"$WAN_IF\""
        echo "gateway_offset = 1"
        echo 'dns_servers = ["2400:3200::1", "240c::6666"]'
        echo "preferred_lifetime = 120"
        echo "valid_lifetime = 300"
        echo "renew_timer = 60"
        echo 'kea_config = "/etc/kea/kea-dhcp6.conf"'
        echo 'radvd_config = "/etc/radvd.conf"'
        echo 'state_file = "/var/lib/ipv6sync/state.json"'
        echo "auto_ddns = true"
        echo "ddns_delay = 25"
        echo
        for seg in "${SEGMENTS[@]:-}"; do
            [[ -z "$seg" ]] && continue
            iface="${seg%%:*}"
            idx="${seg##*:}"
            printf '[[segments]]\ninterface = "%s"\nsubnet_index = %s\npool_start = 2\npool_end = 50\n\n' "$iface" "$idx"
        done
    } > "$ETC_DIR/config.toml"
    chmod 644 "$ETC_DIR/config.toml"
    echo "  已写入 $ETC_DIR/config.toml。请按需检查 wan_interface / segments。"
fi

# 旧版部署遗留的顶层脚本文件可清理（新包在 $INSTALL_DIR/ipv6sync/）
rm -f "$INSTALL_DIR/ipv6sync.py" "$INSTALL_DIR/panel.py" "$INSTALL_DIR/panel.html"

# ---------- 6. 启动面板 ----------
systemctl restart ipv6sync-panel.service
sleep 1
if ! systemctl is-active --quiet ipv6sync-panel.service; then
    echo "错误: ipv6sync-panel 启动失败：" >&2
    journalctl -u ipv6sync-panel.service --no-pager -n 20 >&2 || true
    exit 1
fi

# ---------- 7. 自检 + 可选立即执行 ----------
echo "==> 运行自检: ipv6sync self-test"
"$BIN" self-test >/dev/null

if [[ $NO_RUN -eq 0 ]]; then
    echo "==> 执行一次 ipv6sync run ..."
    "$BIN" run || echo "  警告: ipv6sync run 未成功，请检查上面的输出后手动修复。"
    echo "==> 运行 ipv6sync doctor ..."
    "$BIN" doctor || true
fi

echo
echo "==> 安装完成（IPv6Sync ${VERSION}）"
echo "    Web 面板: http://<PVE-IP>:18080"
echo "    首次登录密码文件: $ETC_DIR/initial_password.txt（如已设密码请用新密码）"
echo "    常用命令: $BIN doctor | $BIN run | $BIN sync-ddns"
echo "    配置文件: $ETC_DIR/config.toml"
echo "    备份目录: $BACKUP_DIR/$TS"
