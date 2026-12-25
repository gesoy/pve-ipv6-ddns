# -*- coding: utf-8 -*-
# ipv6sync 配置文件（部署到 PVE 的 /etc/ipv6sync/config.py）
# 修改后一般 1 分钟内由 cron 自动生效；也可手动执行一次 ipv6sync.py run 立即生效。

# 1. 外网口：PVE 获取上级 /64 公网地址的网桥/网卡名（通常是 vmbr0）
WAN_IF = "vmbr0"

# 2. 内网网段列表：每项对应一个 /72 网段
#    subnet_index 是这个 /72 在 /64 里的编号（0 ~ 255）：
#      0 -> 第5段为 0000，例如 240e:xx:yy:zz::/72
#      1 -> 第5段为 0100，例如 240e:xx:yy:zz:100::/72
#      2 -> 第5段为 0200，例如 240e:xx:yy:zz:200::/72
SEGMENTS = [
    {
        "interface": "vmbr1",     # 内部网桥名（需提前在 PVE 建好并启动，桥口不要配 gateway6）
        "subnet_index": 0,        # 使用第几个 /72
        "pool_start": 2,          # 动态地址池起始“主机偏移”（2 即网段的 ::2）
        "pool_end": 254,          # 动态地址池结束“主机偏移”（2~254 都会自动加 NDP 代理）
        # 固定分配（可选）：键填 VM 的 MAC（12位十六进制冒号分隔）或 DUID，值填主机偏移整数。
        # 例：MAC 为 bc:24:11:11:22:33 的 VM 固定拿本网段偏移 10（即 ...::a）的地址
        "reservations": {
            # "bc:24:11:11:22:33": 10,
        },
    },
    # 再要网段就照抄一段，interface 换成别的网桥，subnet_index 换成 1、2...
    # {
    #     "interface": "vmbr2",
    #     "subnet_index": 1,
    #     "pool_start": 2,
    #     "pool_end": 254,
    #     "reservations": {},
    # },
]

# PVE 网桥在 /72 里占用的网关偏移：1 表示 PVE 网关是 <网段>::1，VM 从 ::2 开始。
# 如果你坚持让第一台 VM 用网段第一个可用地址 <网段>::1，把这里改成 250 之类的数即可。
# 注意：不要设为 0（0 是网段基地址/子网路由器任播地址）。
GATEWAY_OFFSET = 1

# VM 使用的公网 DNS（通过 DHCPv6 和 RA RDNSS 同时下发，默认阿里 + CNNIC IPv6 DNS）
DNS_SERVERS = ["2400:3200::1", "240c::6666"]

# DHCPv6 租期（秒）：设短一点，前缀变了以后 VM 能尽快放弃旧公网地址、拿到新地址
PREFERRED_LIFETIME = 120      # 地址首选有效期（过了 VM 就不再用它发起新连接）
VALID_LIFETIME = 300          # 地址完全失效时间
RENEW_TIMER = 60              # VM 多久续约一次

# Kea DHCPv6 配置文件路径（脚本会完整生成此文件并重启 kea-dhcp6-server）
# 注意：Debian 13 默认文件名是 /etc/kea/kea-dhcp6.conf（不是 kea-dhcp6-server.conf）。
# 若 PVE 上已有别的 Kea DHCPv6 业务共用这个文件，请先备份！
KEA_CONFIG = "/etc/kea/kea-dhcp6.conf"

# radvd 配置文件路径（脚本会完整生成此文件）
RADVD_CONFIG = "/etc/radvd.conf"

# 状态文件（记录脚本上次加的桥 IP 和 NDP 代理，只清理自己加过的，绝不清空网卡全部 IP）
STATE_FILE = "/var/lib/ipv6sync/state.json"
