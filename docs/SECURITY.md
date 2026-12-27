# 安全说明

## 信任边界

- 本工具运行在 **PVE 宿主机 root** 上（必需：要读写 `/etc/kea`、`/etc/radvd.conf`、改桥地址、调 `qm/pct`）
- Web 面板监听 `0.0.0.0:18080`（`ddns.json` 可改 `listen_host`）
- 仅建议在可信内网或 VPN 内访问面板；公网访问请在前面套 HTTPS 反向代理

## 已实现的防护

| 项目 | 做法 |
|---|---|
| 登录密码 | PBKDF2-HMAC-SHA256 20万轮随机盐，常量时间比较 |
| 会话 | 随机 256-bit token，HttpOnly + SameSite=Strict Cookie，12h 过期，最多 256 个会话 |
| 改密码 | 网页修改清空旧会话，CLI 修改后下次请求校验密码哈希并注销旧会话 |
| CSRF | POST 必须带 `X-Requested-With: XMLHttpRequest`（跨站表单不可伪造）+ SameSite Cookie |
| 登录爆破 | 同 IP 5 次失败封 60 秒 |
| 敏感值 | `/etc/ipv6sync/ddns.json` 0600；接口不回传 Token（只返回 `****abcd` 掩码） |
| DNS 记录安全 | 默认只修改 `comment == pve-ipv6sync-panel` 或自己 `managed_ids` 的记录；非自己创建的同名记录报“冲突”不覆盖（需显式开启 `overwrite_unmanaged`）；无 IP 时保留旧记录；清理只针对 previously managed |
| 配置校验 | Kea 用官方 `-t`；radvd 用 `-c -C`；失败即中止，不覆盖原配置 |
| 误配保护 | 拒绝 `wan_interface` 同时出现在 `segments`；拒绝重复子网编号及覆盖 WAN 自身地址的 /72；WAN `accept_ra=2` 保证开转发后不会丢地址 |
| 文件权限 | `/etc/ipv6sync` 目录 0700 建议、`ddns.json` 0600、`initial_password.txt` 0600（设置密码后删除，1.3.0 起不写入日志） |
| 安装备份 | 安装/升级前备份到 `/var/backups/ipv6sync/<时间戳>/` |

## 已知限制

- 面板 HTTP 明文：不含 TLS。生产使用请自行反代 HTTPS 或限制来源 IP。
- Cloudflare Token 存于 `/etc/ipv6sync/ddns.json`（root 可读）：建议使用只限定单个 Zone、`DNS:Edit` 的最小权限 Token，并定期轮换。
- 本工具会修改 PVE 宿主机的网络和 systemd/cron；升级 PVE 大版本或重置网络配置后建议先跑 `ipv6sync doctor`。
- 不处理 ISP 对 IPv6 入站的封禁/防火墙；外部能否访问取决于上级设备。
