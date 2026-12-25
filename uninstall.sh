#!/usr/bin/env bash
# IPv6Sync 一键卸载脚本
# 默认：停止并移除程序/服务/cron，清理 state.json 记录的网桥地址与 NDP 代理；保留 /etc/ipv6sync 配置
# --purge: 同时删除 /etc/ipv6sync 与 /var/lib/ipv6sync
set -Eeuo pipefail

ETC_DIR="/etc/ipv6sync"
VAR_DIR="/var/lib/ipv6sync"
LOG_DIR="/var/log/ipv6sync"

YES=0
PURGE=0
for arg in "$@"; do
    case "$arg" in
        --yes|-y) YES=1 ;;
        --purge) PURGE=1 ;;
        -h|--help) echo "用法: sudo bash uninstall.sh [--yes] [--purge]"; exit 0 ;;
        *) echo "未知参数: $arg" >&2; exit 2 ;;
    esac
done

if [[ $EUID -ne 0 ]]; then echo "请用 root 运行" >&2; exit 1; fi

if [[ $YES -eq 0 && -t 0 ]]; then
    read -r -p "确定卸载 IPv6Sync 吗? 将停止面板并清理网桥地址/NDP代理 (y/N) " ans || true
    [[ "${ans:-}" =~ ^[Yy]$ ]] || { echo "已取消"; exit 0; }
fi

# 1. 先按 state.json 清理我们加过的网桥地址与 NDP 代理
if command -v ipv6sync >/dev/null 2>&1; then
    ipv6sync cleanup || true
fi

# 2. 停止并移除服务与调度
systemctl stop ipv6sync-panel.service 2>/dev/null || true
systemctl disable ipv6sync-panel.service 2>/dev/null || true
rm -f /etc/systemd/system/ipv6sync-panel.service
systemctl daemon-reload || true
rm -f /etc/cron.d/ipv6sync /etc/logrotate.d/ipv6sync

# 3. 停止我们使用的 Kea/radvd，并尝试恢复 Kea 原始配置备份
systemctl stop kea-dhcp6-server.service radvd.service 2>/dev/null || true
systemctl disable kea-dhcp6-server.service radvd.service 2>/dev/null || true
if [[ -f /etc/kea/kea-dhcp6.conf.orig ]]; then
    cp -a /etc/kea/kea-dhcp6.conf.orig /etc/kea/kea-dhcp6.conf
    echo "已恢复 Kea 原配置备份 /etc/kea/kea-dhcp6.conf.orig"
fi

# 4. 移除程序文件
rm -rf /opt/ipv6sync
rm -f /usr/local/sbin/ipv6sync
rm -f /etc/sysctl.d/90-ipv6sync.conf

if [[ $PURGE -eq 1 ]]; then
    rm -rf /etc/ipv6sync /var/lib/ipv6sync /var/log/ipv6sync
    echo "已删除配置、状态与日志目录（--purge）"
else
    echo "已保留 $ETC_DIR 与 /var/lib/ipv6sync 配置（如需彻底删除加 --purge）"
fi

echo "卸载完成。"
echo "提示: 当前内核 IPv6 转发关闭需重启恢复为默认（sysctl net.ipv6.conf.all.forwarding）。"
