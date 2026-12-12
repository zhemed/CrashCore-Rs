# 范围与决策（Scope）

> 2026-12-04 定稿，记录本项目**做什么、不做什么**以及里程碑编号。功能细节以代码与
> [kernel-interface.md](kernel-interface.md) 为准；版本时间线见 [README](../README.md)。

## 1. 最终决策

**TProxy 全功能 + hysteria2 全功能，其它一律不做。** 曾评估过 L0/L1/L2 三档方案，结论是：
L0 与 L1 只差约 1.5k 行，但 L0 会在 UDP / 嗅探 / 自动选路三处掉功能，因此按"功能等价"这一档执行，
落点接近 L1，差异见下面的不做清单。

| 模块 | 范围 |
|---|---|
| 入站 | `tproxy`（TCP + UDP，IPv4）、`direct`（DNS 劫持口，TCP+UDP）、`mixed`（HTTP + SOCKS5，含认证） |
| 出站 | `hysteria2`（QUIC + h3 鉴权 + TLS + TCP/UDP + Brutal + 0-RTT）、`direct`、`block`、最小 `selector` |
| DNS | `udp`/`tcp`/`tls`/`https` 上游、`fakeip`、`hosts`、域名规则、本地 `.srs`、缓存、`reverse_mapping` |
| 路由 | `hijack-dns`、`sniff`（TLS/HTTP/QUIC SNI）、`route`/`reject`、`final`（CN 分流由 iptables ipset 负责） |
| 平台 | IPv4-only、musl 静态、aarch64（iKuai arm64） |

## 2. 不做（明确砍掉，不再评估）

1. 其它代理协议：SS / SS-2022 / VMess / VLESS / Trojan / TUIC / AnyTLS / ShadowTLS / SSH /
   WireGuard / Tor / hysteria v1。
2. 其它入站：`tun`、`redirect`、独立 `socks`/`http`、shadowtls 服务端。
3. 路由与出站：`urltest`、`providers`、远程 `rule_set`、`process_name`/`process_path`、
   geosite/geoip 数据库。
4. DNS：`http3`/`quic` 上游、`local` 类型、`detour`（经代理查询）、`client_subnet`。
5. 实验性：`clash_api`、`v2ray_api`、`cache_file`、`services`、`ntp`、`metrics`。
6. hysteria2 内：salamander 混淆、端口跳跃（生产节点未启用）。
7. 平台：IPv6 全部（监听/策略/fakeip `inet6_range`）、非 Linux 平台。
8. 工程：GitHub Actions / CI（构建、打包、发布全在本地）。

## 3. 里程碑与版本

早期里程碑没有单独打 tag，因此版本列留空。

| 里程碑 | 版本 | 内容 |
|---|---|---|
| M1 | — | CLI（`-h`/`version`/`format`/`check`/`run`）、多文件配置合并、日志、校验 |
| M2 | — | TProxy TCP + UDP、`SO_MARK`、DNS 劫持口、SOCKS5、路由与 direct/block/selector |
| M3 | — | DNS 引擎：fakeip、hosts、域名规则、本地 `.srs`、缓存、`reverse_mapping`、策略 |
| M4 | — | sniff：TLS ClientHello SNI / HTTP Host，字节回填、protocol/domain 条件 |
| M5a–M5c | — | hysteria2 三阶段规划：QUIC+h3+TCP → UDP datagram → Brutal/0-RTT（第三阶段落地时独立为 M13） |
| M6a | — | DNS 上游补齐 TCP / DoT / DoH |
| M6b | — | 整机替换 Go 内核（生产切换 2026-12-04） |
| M8 | — | 管理器发行资产切换为 CrashCore-Rs |
| M9 | 0.7.2 | 崩溃诊断（core/信号/panic/健康日志）+ 内核守护 |
| M10 | 0.8.0 | 版本号只报告内核自身版本，去掉 sing-box 兼容版本号 |
| M11 | 0.9.0 | `mixed` 补 HTTP 代理（CONNECT + 普通转发）与 SOCKS5 UDP ASSOCIATE |
| M12 | 0.10.0 | QUIC SNI 嗅探：解密 QUIC Initial、跨包 ClientHello、陈旧 fake-ip 覆盖 |
| M13 | 0.11.0 | Brutal 拥塞控制 + TLS 会话恢复/0-RTT + QUIC 连接复用 |

M7 未启用（历史编号跳号）。管理器侧的配套改动（`listen: 0.0.0.0`、`ipv4_only`、本地 `.srs`、
版本号探测、内核守护）已在 ShellCrash-Rs 2.1.2–2.2.x 落地，契约见
[kernel-interface.md](kernel-interface.md)。

## 4. 工作量与结果

1. 难度评估 6.5~7/10：移植型工程量，不是研究型难题；hysteria2 有 sing-quic 源码可逐行对照。
2. 实际规模：Rust 约 13k 行（`src` + `tests`）。
3. 资源：Go 内核 61.6 MB / RSS 49.0 MB / 8 线程 → 切换时 3.5 MB / 4.8 MB / 3 线程；
   0.13.4 的 aarch64-musl 产物为 5.1 MB（后续版本增加了连接上限、分配器与 DNS 传输层）。
