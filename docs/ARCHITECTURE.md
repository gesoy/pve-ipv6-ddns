# 架构说明

## 组件

| 文件 | 职责 |
|---|---|
| `src/ipv6sync/config.py` | TOML 配置加载/保存/校验；旧 `config.py` 自动迁移（备份原文件） |
| `src/ipv6sync/core.py` | 纯计算 + 系统操作：/72 计算、Kea/radvd/sysctl 渲染、prefix 探测、NDP 规划、apply |
| `src/ipv6sync/cli.py` | 统一命令行：run / dry-run / serve / sync-ddns / doctor / set-password / cleanup |
| `src/ipv6sync/doctor.py` | 只读环境体检 |
| `src/ipv6sync/panel.py` | DDNS 管理 + QR/HTTP 面板：Cloudflare 客户端、PVE/LXC 信息发现、Web API、后台同步循环 |
| `src/ipv6sync/web/index.html` | 单页 Web UI（纯 HTML/CSS/JS，零 CDN 依赖） |
| `src/ipv6sync/diagnostics.py` | 归并前缀观测，解析并比较系统 IPv6 查询结果 |
| `packaging/` | systemd 服务模板、cron.d、logrotate 模板 |
| `install.sh` / `uninstall.sh` | 一键部署/卸载 |

## 同步状态机（engine `core.cmd_run`）

1. `load_config()` → TOML（若缺失自动尝试旧 config.py 并迁移）
2. `compute_segments()` 校验：接口不能是 WAN、不能 lo、无重复、池/预留合法、预留不重复
3. `detect_prefix64(WAN_IF)`：
   - 用 `ip -6 route get <公网目标>` 拿到当前首选源地址（避开 deprecated 旧地址）
   - 再列 WAN 口 global 地址（过滤 `2000::/3`，跳过 deprecated/tentative）
4. `build_layout(prefix64, segments)`：
   - `/72` 网段 = `base + subnet_index << 56`（第 5 段 0x100 步进）
   - 网关 `network + gateway_offset`，池范围把预留和网关偏移挖掉
   - `proxy_ips` = 池内全部地址 + 预留地址（不含网关）
5. `verify_live_layout()`：如果 state 相同 + 桥地址都在 + NDP 代理对账通过 + 服务 active → 直接返回（幂等，无写盘无重启）
6. `apply_all()`：
   - 写 `/etc/sysctl.d/90-ipv6sync.conf` + `sysctl -p`（all.forwarding=1，WAN accept_ra=2，proxy_ndp=1，内网桥 accept_ra=0/autoconf=0）
   - Kea 配置先经 `kea-dhcp6 -t /dev/stdin` 校验 → 原子 `os.replace`
   - radvd 配置先经 `radvd -c -C <tmp>` 校验 → 原子替换
   - 地址/NDP 代理：**先加新增项，再删旧项**（避免中断窗口）
   - `layout` 变化时：`systemctl stop kea-dhcp6-server` → 删除 `/var/lib/kea/kea-leases6.csv*` → 重启 → 保证 VM 尽快拿新租约
   - 写 `/var/lib/ipv6sync/state.json`
   - 可选：延迟 `ddns_delay` 秒调用 `ipv6sync sync-ddns`

## DDNS 同步（panel.py）

- `DDNSManager.sync_ddns()` 与后台线程（每 `interval` 秒）+ 手动按钮共享 `sync_lock` + flock
- 发现 VM/LXC：`pvesh get /cluster/resources --type vm`（或 qm/pct 兜底）
- 匹配 IPv6 来源优先级：Guest Agent / LXC exec + Kea 租约 / 邻居表 交叉验证；无 /72 state 文件时退回只接受 WAN `/64` 内地址
- 记录命名：默认 VM 名 → `sanitize_label`；同名冲突 → `-<vmid>` 并写 `name_claims` 持久化防漂移
- 安全删除：只删 `comment == pve-ipv6sync-panel` 或 `managed_ids` 中记录；临时无 IP 的 VM 记录受保护不清
- 写入 Cloudflare：`GET /zones?name=` 自动定位 Zone → `GET dns_records?type=AAAA` → 按需 POST/PUT/DELETE
- 重试：429 按 Retry-After 等一次；所有错误进 `last_sync.message` 和 `results`

## 面板运维

- 状态接口在登录后返回每条映射的 `segment` 和最近 48 次同步摘要 `history`。旧版状态文件无需迁移。历史不保存完整报错，当前错误可查看 `last_sync`。
- 同一面板进程内的探测使用互斥锁。缓存按 LXC、停机项和覆盖配置隔离。CLI 同步进程不共享缓存。
- PVE 清单 JSON 解析异常或备用命令失败时暂停本轮同步，保留原有 DNS 记录。检查 `pvesh get /cluster/resources --type vm --output-format json`、`qm list` 和 `pct list` 后手动刷新。
- 升级前备份安装目录的 `ipv6sync/` 包。回滚时一并恢复原文件，执行 `systemctl restart ipv6sync-panel`，检查 `systemctl is-active ipv6sync-panel` 并重新登录。面板启动后会按已有配置自动同步。代码回滚不会撤销 DNS 变更。

## 解析检查与历史记录

设备详情使用现有面板会话，按映射键在服务端查找当前启用的域名。查询只在点击按钮后发起，使用 PVE 自带的 `getent ahostsv6`，超时 6 秒，同一进程最多两个并发请求。过滤 IPv4 映射地址，代理模式跳过源地址比对。演示模式不访问外部 DNS。

前缀观测写入 DDNS 状态文件的 `prefix_history`，仅在同步取得有效 WAN /64 时追加变化。历史最近 32 段与最近 48 条同步摘要均为可选字段，旧状态无需迁移。
