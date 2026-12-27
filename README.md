# IPv6Sync

**PVE 动态公网 IPv6 前缀自动划分子网 + Cloudflare 自动 DDNS 管理面板**

一套运行在 Proxmox VE (PVE) 宿主机上的轻量工具：当上级交换机/路由器重新拨号、下发的公网 IPv6 前缀变化时，
自动把新的 `/64` 切成多个 `/72` 网段分配给内部网桥；虚拟机通过 DHCPv6 自动获取新地址；
同时按“虚拟机名称 → 子域名”自动维护 Cloudflare AAAA 记录。

> 仓库：https://github.com/Gesoy/pve-ipv6-ddns
>
> Python 3.11+ · PVE 8/9（Debian 12/13）· 零第三方 Python 依赖 · MIT License

---

## 功能特性

- **动态前缀自动跟随**：检测 PVE 外网口当前的公网 `/64`，自动生成各个 `/72` 网段、网关地址和 DHCPv6 地址池
- **/72 子网固定可预测**：第 N 个 `/72` = 第 5 段十六进制 `N×0100`，网关默认 `::1`，首地址可预留/固定分配
- **完整 DHCPv6 + RA**：自动生成 Kea DHCPv6 与 radvd 配置（/72 不能用 SLAAC，必须用 DHCPv6）
- **NDP 代理**：上级把 `/64` 当直连网段时，PVE 代答 NDP，让外部主机能直达 `/72` 内的虚拟机
- **Cloudflare DDNS Web 面板**：填 API Token + 基础域名，自动 `虚拟机名.host.example.com` → AAAA 记录
- **PVE 本机映射**：内置「PVE 本机」条目，把 `pve.<基础域名>` 指向 PVE 宿主机公网 IPv6（同前缀自动跟随）；可选把基础域名根 `host.example.com` 也指向 PVE 本机
- **安全**：密码哈希登录、CSRF 防护、仅改自己创建的 DNS 记录、非本面板记录冲突保护、配置先校验后写入
- **可运维**：`ipv6sync doctor` 体检、systemd 服务、cron 自动巡检、日志轮转、一键安装/卸载、自动备份旧配置
- **已真机验证**：PVE 9.3 / Kea 2.6.3 / radvd 2.20 实测通过（DHCPv6、RA、NDP、外网 ping、Cloudflare 写入）

## 工作原理

```
              上级交换机/路由器（RA 下发 /64，前缀每次重连可能变化）
                              │
                    vmbr0（WAN，自动获取 GUA）
                              │   PVE 开 IPv6 forwarding + NDP Proxy（/72 内的地址）
                      ┌───────┴────────┐
                      │  PVE 宿主机     │
                      │  ipv6sync 定时   │ 检测 /64 → 计算 /72 → 更新：
                      │  每分钟 cron    │  · vmbr1 网关 IP（<prefix>:100::1/72）
                      └───────┬────────┘  · Kea DHCPv6 地址池（<prefix>:100::2..32）
                              │            · radvd 通告前缀 + 默认网关 + DNS
                            vmbr1（内部测试桥）
                              │
                  VM / LXC（DHCPv6 自动获取 <prefix>:100::x/128）
```

**核心流程**（每 60 秒由 cron 执行 `ipv6sync run`）：

1. 读 `ip -6 route get` 得到当前出网源地址 → 取其 `/64` 前缀
2. 与上次 `state.json` 比较：前缀没变且桥地址 / NDP 代理 / 服务都正常 → **直接静默退出**
3. 前缀变了：计算各 `/72` → 先校验新 Kea（`kea-dhcp6 -t /dev/stdin`）和 radvd（`radvd -c -C`）语法 → 原子替换配置 → 增删桥地址与 NDP 代理（先加新后删旧）→ 重启服务 → 写回状态
4. 若装了 DDNS 面板：延迟 25 秒后台触发一次 `ipv6sync sync-ddns`

> 为什么 `/72` 不能用普通 SLAAC：RFC 4862 规定 SLAAC 只支持 `/64`，所以本方案在 `/72` 上使用
> **有状态 DHCPv6（Kea）+ RA（radvd，A 标志关闭、M 标志打开）**。

## 系统要求

- Proxmox VE 8.x / 9.x（Debian 12/13），`python3` ≥ 3.11（系统自带 `tomllib`）
- 上级网络给 PVE 外网口下发公网 IPv6 `/64`（SLAAC 或 DHCPv6 均可）
- 内网网桥需要在 PVE 中提前创建（不接物理口也可以，**不要给内网桥配 gateway6**）
- 安装脚本会自动安装：`kea-dhcp6-server`、`radvd`（从系统 apt 源）

## 一键安装

在 PVE 上用 root 执行（解压发布包后）：

```bash
tar -xzf ipv6sync-1.0.0.tar.gz
cd ipv6sync-1.0.0
sudo bash install.sh --yes --wan-if vmbr0 --segment vmbr1:1
```

- `--wan-if`：外网口（不填会自动探测默认 IPv6 路由接口）
- `--segment IF:INDEX`：内网桥和 `/72` 序号，可重复多次
- 全新安装不传 `--segment` 也可，脚本会提示或生成待填写配置，不会乱改网络
- 安装脚本做的事：备份旧文件 → 装依赖 → 复制程序到 `/opt/ipv6sync` → 写 `/etc/ipv6sync/config.toml`（旧 `config.py` 自动迁移）→ 装 systemd 服务 + `/etc/cron.d/ipv6sync` → 启动面板 → 自检 → 执行一次 `ipv6sync run`

安装完成后：

- Web 面板：`http://<PVE-IP>:18080`
- 首次登录密码：`/etc/ipv6sync/initial_password.txt`（也可以 `sudo ipv6sync set-password 你的密码`）
- 配置：`/etc/ipv6sync/config.toml`
- 常用命令：`ipv6sync doctor`、`ipv6sync run`、`ipv6sync dry-run`、`ipv6sync sync-ddns`

### 升级

```bash
tar -xzf ipv6sync-1.0.0.tar.gz && cd ipv6sync-1.0.0 && sudo bash install.sh --yes
```
配置 `/etc/ipv6sync/`（含 `ddns.json` 的 Token 和面板密码）会完整保留，旧版本自动备份到 `/var/backups/ipv6sync/<时间戳>/`。

### 卸载

```bash
sudo bash uninstall.sh          # 保留配置（可重装恢复）
sudo bash uninstall.sh --purge  # 连同配置和状态一起删除
```

## 配置（`/etc/ipv6sync/config.toml`）

```toml
wan_interface = "vmbr0"          # 外网口
gateway_offset = 1                # 网关在 /72 里的主机偏移（1 => <网段>::1）
dns_servers = ["2400:3200::1", "240c::6666"]
preferred_lifetime = 120          # 首选租期（秒），短一点换前缀更快生效
valid_lifetime = 300
renew_timer = 60
auto_ddns = true                  # 前缀变化后自动触发 DDNS
ddns_delay = 25                   # 延迟多少秒等 VM 换到新 IP 后再同步 DDNS

[[segments]]
interface = "vmbr1"
subnet_index = 1                   # 1 => <前缀>:100::/72
pool_start = 2
pool_end = 50
# reservations = { "bc:24:11:11:22:33" = 10 }   # 可选：MAC → 固定主机偏移
```

**注意**：`subnet_index = 0` 的 `/72`（`<前缀>::/72`）会和 PVE 外网口自己所在的 `/64` 范围重叠，建议从 `1` 开始。
`ipv6sync doctor` 会检测并警告这种重叠。

## Web 管理面板

访问 `http://<PVE-IP>:18080`，包含三个页面：

- **运行概览**显示公网前缀、宿主机 IPv6 和同步进度。点击异常或待同步数量可以筛选映射。同步历史保留最近 48 次的时间、结果和变更数量，点击色条可查看对应摘要。
- **网段归属**显示在每台 QEMU 或 LXC 的 IPv6 下方。按实际映射地址匹配最长前缀，悬停可查看网关与地址池。映射页支持搜索网桥名和 CIDR。跟随 WAN 的条目显示出口，无地址时不推断网桥。
- **设备详情**可从概览或映射页点击设备名称打开。详情展示打开时的状态，含 MAC、地址来源、网关、地址池和上次处理结果。点击检查解析会通过 PVE 的系统解析器查询该映射。结果可能受主机缓存和 hosts 文件影响，无法代表所有公网 DNS 节点。开启代理时只检查是否返回 IPv6。
- **前缀历史**可从公网前缀卡片打开。记录最近 32 次有效的前缀观测段，连续相同的观测合并。首次观测时间不代表运营商实际切换时间。未运行 DDNS 同步时不会产生记录。
- **外观**可在顶栏选择跟随系统、浅色或深色，选择保存在本机浏览器中。
- **刷新策略**为前台每 10 秒读取状态，后端复用 15 秒内的地址探测结果。首屏可先展示不足 120 秒的设备快照，超过 15 秒会提示并自动更新。刷新按钮和同步操作强制重新探测。地址或域名与上次成功结果不同会显示为待同步。
- **域名映射**：每台虚拟机 / LXC 的 `名称 → 子域名 → 当前 IPv6 → 同步状态`，可单独配置子域名前缀、停用、手动 IP
  - 列表第一行是内置的 **PVE 本机**：`pve.<基础域名>` → PVE 公网 IPv6；点「配置」可改子域名、启用开关、或勾选「同时把基础域名指向 PVE 本机」
- **Cloudflare 设置**：填 API Token（推荐，权限 `Zone → DNS → Edit`）和基础域名（如 `host.464688.xyz`）

DDNS 规则说明：
- 默认按 PVE 里的虚拟机/LXC 名称生成 `<name>.<base_host>`（如 `alpine-test.host.464688.xyz`）
- 自动发现 IPv6 地址：QEMU Guest Agent / LXC `pct exec` → Kea DHCPv6 租约（按 MAC）→ IPv6 邻居表，多源交叉验证
- 只接受当前托管 `/72` 网段内的地址，自动过滤换前缀过渡期残留的旧 IP
- 非本面板创建的同名 AAAA 记录默认**跳过不覆盖**（除非开启“允许覆盖同名记录”）
- 换前缀/改名/停用/删除 VM 时自动清理本面板创建的旧记录
- 配置文件 `/etc/ipv6sync/ddns.json`（`0600` root-only，含 Token 与密码哈希）

## 命令行

| 命令 | 说明 |
|---|---|
| `ipv6sync run` | 执行一次前缀同步（cron 每分钟调用，带 flock 防并发） |
| `ipv6sync dry-run` | 预览将要执行的地址/NDP/配置变更，不改动系统 |
| `ipv6sync doctor` | 只读体检：配置、接口、前缀、Kea/radvd、sysctl、state、DDNS、cron |
| `ipv6sync serve` | 启动 Web 面板（systemd 使用它） |
| `ipv6sync sync-ddns` | 立即执行一次 Cloudflare DDNS 同步 |
| `ipv6sync set-password <密码>` | 设置/重置面板登录密码（修改后旧会话全部失效） |
| `ipv6sync self-test` | 离线自检（网络计算 + DDNS 全流程模拟） |
| `ipv6sync migrate-config` | 把旧版 `/etc/ipv6sync/config.py` 迁移为 `config.toml` |
| `ipv6sync cleanup` | 按 state.json 清理曾添加的网桥地址与 NDP 代理（卸载脚本会调用） |
| `ipv6sync --version` | 显示版本 |

## 开发与测试

```bash
python3 -m unittest discover -s tests -v    # 14+ 个自动化用例
make lint                                    # 语法编译检查
make package                                 # 生成 dist/ipv6sync-<ver>.tar.gz
make test                                    # 同 unittest
```

项目结构：

```
src/ipv6sync/        Python 包（core 同步引擎 / panel 面板 / config / cli / doctor）
src/ipv6sync/web/    Web 面板单页应用（无外部 CDN 依赖）
tests/               unittest 自动化测试
packaging/           systemd / cron.d / logrotate 模板
docs/                架构说明与安全说明
examples/            示例配置
install.sh           一键安装/升级
uninstall.sh         一键卸载
```

更多文档：[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) · [docs/SECURITY.md](docs/SECURITY.md) · [CHANGELOG.md](CHANGELOG.md)

## 故障排查（常见坑）

- **运行 `ipv6sync run` 后 `vmbr0` 的 IPv6 消失**：确认 `net.ipv6.conf.vmbr0.accept_ra = 2` 已生效（开启 forwarding 后内核默认忽略 RA）；`ipv6sync run` 会写入 `/etc/sysctl.d/90-ipv6sync.conf` 并立即 `sysctl -p`
- **Kea 起不来**：看 `journalctl -u kea-dhcp6-server -n 30`；Debian 13 的 Kea 配置文件是 `/etc/kea/kea-dhcp6.conf`（不是旧的 `kea-dhcp6-server.conf`）；默认 AppArmor 只允许写 `/var/lib/kea/kea-leases6.csv*`，不要改租约文件名
- **虚拟机拿不到 IPv6**：`ipv6sync doctor`；确认 VM/容器网卡接在配置的 `/72` 内网桥上，`radvd`、`kea-dhcp6-server` 为 active；VM 内需启用 DHCPv6（如 `dhclient -6` / `udhcpc6` / systemd-networkd `DHCP=ipv6`）
- **外部 ping 不通 `/72` 内 VM**：确认 `vmbr0` 上 `proxy_ndp=1` 且 `ip -6 neigh show proxy dev vmbr0` 有条目；上级交换机的 IPv6 防火墙需放行
- **面板能打开但 DDNS 不工作**：在面板「Cloudflare 设置」点“测试 Cloudflare 连接”；Token 需要 `Zone → DNS → Edit` 权限，且区域必须已托管在 Cloudflare
- **PVE 的 `/etc/resolv.conf` 指向不存在的 DNS**：会导致 apt 和 Cloudflare API 解析超时，改成可用 DNS（如网关或 `223.5.5.5`）

## 安全说明

- 面板默认监听 `0.0.0.0:18080` 是 **HTTP**（无 HTTPS）。**请只在内网/管理网络访问**，或将端口通过防火墙限制为可信网段；需要公网访问时请放在带 HTTPS 的反向代理后面
- `/etc/ipv6sync/ddns.json` 权限 `0600`，内含 Cloudflare Token 和面板密码哈希，请勿泄露
- Token 建议只授予单个 Zone 的 `DNS:Edit` 权限
- 完整威胁模型见 [docs/SECURITY.md](docs/SECURITY.md)

## License

[MIT](LICENSE)

## LXC 独享 IPv6 网段

在已有 LAN 网桥上为每个 LXC 指定空闲的独立 /72 编号。先确认上游允许该地址范围，网桥能通过 RA 提供默认路由，PVE 已安装 ndppd，来宾有 Python 3 和 iproute2，并将该接口的 IPv6 模式设为手动。宿主机的 /etc/ndppd.conf 需由 ipv6sync 独占，脚本拒绝覆盖其他配置。来宾使用未绑定地址时需启用 net.ipv6.ip_nonlocal_bind。

在 /etc/ipv6sync/config.toml 追加以下示例，按实际环境调整。每台容器一个 [[lxc]]，编号不能与其他容器或 [[segments]] 重复。offsets = [1] 绑定一个地址，改为 [1, 2, 10] 可绑定三个。

```toml
[[lxc]]
vmid = 101
bridge = "vmbr1"
interface = "eth0"
subnet_index = 2
offsets = [1]
```

先用 ipv6sync dry-run 确认结果，再执行 ipv6sync run。每分钟从 WAN 的 /64 重新计算，PVE 通过容器链路本地地址路由整段并代理 NDP。容器网卡绑定指定的 /128，lo 的 local 路由接收整个 /72 的回包。再次同步时清理旧地址和旧路由，无需额外的 sock-shift 同步脚本。更改容器编号或删除配置时，应让原容器在线完成一次同步。

### LXC 单网卡双栈

若容器已有一张接入 WAN 网桥的 IPv4 网卡，可直接将 [[lxc]] 的 bridge 设为 wan_interface 对应的网桥，interface 填这张网卡的实际名称。保留 IPv4 配置，IPv6 选择手动，在容器中开启该接口的 IPv6、接收上游 RA 并关闭 SLAAC 自动地址生成（autoconf=0）。确认有链路本地地址和默认路由。PVE 仍负责代理 NDP，并通过同一网桥将专用 /72 路由至来宾。此模式要求上游支持 RA、宿主机允许同接口 IPv6 转发，且来宾可直接接入上游二层网络。
