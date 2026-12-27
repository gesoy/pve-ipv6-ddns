# Changelog

## 1.3.0

- 按实际内核状态修复网桥与代理。修复固定分配 JSON 回读后反复重启的问题，检查配置文件和 sysctl 漂移。
- 仅确认前缀变化才归档旧租约。服务启动失败后自动重试，保留旧地址直到新服务通过检查。
- DDNS 忽略失效租约与过期前缀，保留断网时的根域名和待重试的记录归属。创建请求超时后先重新对账。
- 限制 HTTP 并发与空闲时间，串行处理面板配置修改，不再记录初始密码。加强安装前备份和状态文件写入。
- doctor 检查实际 NDP、LXC 路由和 ndppd。空配置暂停网络变更，请至少配置一个网段或 LXC。

## 1.2.1 — 2026-12-26

- 登录或重新打开面板时优先显示最近一次完整探测结果。15 秒以上且不足 120 秒的快照先显示，再自动更新。手动刷新和 DDNS 同步仍强制探测。
- 对支持 gzip 的浏览器压缩静态面板 HTML，减少首屏传输量。

## 1.2.0 — 2026-12-26

- 概览与映射列表逐台展示网桥和托管网段，支持按网桥、CIDR 和状态筛选。
- 新增设备详情、按需 IPv6 解析检查、前缀历史和同步历史。代理模式只报告本机解析结果。
- 增加系统、浅色和深色主题，适配窄屏设备。
- 复用 15 秒内的探测数据，手动刷新和同步强制探测。PVE 清单读取失败时中止同步。
- 修复地址或域名变化后仍显示已同步的问题，区分同步失败和个别映射需关注。
- 沿用原有配置。升级时需同时部署 diagnostics.py、panel.py、__init__.py 和 web/index.html。

## 1.1.0 — 2026-12-25

### 新增
- 「PVE 本机」内置映射：`pve.<base_host>` → PVE 宿主机公网 IPv6（自动跟随前缀变化）
- 可选「同时把基础域名指向 PVE 本机」开关（`self_bind_root`）
- 新增 `/api/self-settings` 接口与面板内的 PVE 本机配置弹窗
- 新增 `self_enabled` / `self_sub` / `self_bind_root` 配置字段（旧 ddns.json 自动补齐默认值）

## 1.0.0 — 2026-12-25

首个正式版本。

### 功能
- PVE 动态公网 `/64` 前缀 → 多个 `/72` 内网网段自动划分（`subnet_index`, `pool_start/end`, 固定预留）
- Kea DHCPv6 + radvd RA（/72 禁用 SLAAC）+ NDP 代理的完整链路
- 前缀变化自动检测（route get 源地址）、幂等检查、状态文件、并发锁
- Cloudflare AAAA DDNS Web 面板：按 VM/LXC 名称自动域名、多源 IP 发现、冲突保护、改名清理、手动指定 IP
- `ipv6sync` 统一 CLI：run / dry-run / serve / sync-ddns / doctor / set-password / cleanup / self-test
- 一键 install.sh / uninstall.sh，自动备份、自动迁移旧 config.py → config.toml
- systemd 服务、cron 每分钟巡检、logrotate 日志轮转
- unittest 自动化测试套件

### 真机修复（PVE 9.3 / Kea 2.6.3 / radvd 2.20 实测）
- Kea 配置文件路径：Debian 13 为 `/etc/kea/kea-dhcp6.conf`
- AppArmor：Kea 只能写默认租约文件名 `kea-leases6.csv`
- Kea 2.6 的 `-t <file>` 报错：改用 `-t /dev/stdin` 从 stdin 校验
- radvd 配置检查参数为 `-c -C <file>`；`RDNSS` 每个块只能一个地址
- 给 WAN 口写 `accept_ra=2`，防止 `forwarding=1` 后丢失 SLAAC 和默认路由
- 换前缀时先停 Kea 再删租约文件再重启（reload 清不掉内存租约）
- 开启转发后仅清理脚本自己添加过的桥地址/NDP 代理，不动用户手工配置
- 网关偏移与地址池重叠自动挖除；预留地址自动从池中剔除
- IPv6 地址按数值比较（全展开 vs 压缩写法不重复更新）
- NDP 代理检查不再误判用户手工条目（只检查自己管理的条目）
- Web UI：登录绕过修复、Zone 显示修复、移动端 375px 适配、HTTP 下复制兜底等
