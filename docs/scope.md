# Rust 内核功能清单（Scope Sheet）

> 目标：用 Rust 复刻 sing-box 1.13.18 中 **ShellCrash-Rs 实际需要的那部分内核行为**，跑在 iKuai arm64（musl 静态）上替换官方 Go 二进制。
>
> 这份单子只定范围，不含实现。每一行请标：**保留 / 砍 / 二期**。

## 0. 依据

| 来源 | 内容 |
|---|---|
| 路由器实时配置 | `/tmp/ShellCrash/jsons/*.json`（内核真正加载的配置）、`/usr/share/ShellCrash/configs/ShellCrash.cfg` |
| ShellCrash-Rs 源码 | `src/core.rs`（内核 CLI 契约）、`src/service.rs`（启停/信号/日志）、`src/singbox/modify.rs`（配置装配）、`src/singbox/dns.rs`（DNS 串解析/fake-ip 过滤）、`src/firewall.rs`（iptables 与内核的配合）、`src/ctx.rs`（全部配置项） |
| sing-box 1.13 官方能力面 | 全套 inbounds/outbounds/dns/route/rule_set/experimental 选项 |

**状态图例**：✅在用（路由器上真实运行） / 🟡项目支持但当前未用 / ⬜sing-box 有、项目也没用

**规模图例**：S（<300 行）/ M（300~800）/ L（800~1500）/ XL（>1500，含协议调试）

---

## 1. 三档方案（先看这个，再逐项勾）

| 档位 | 范围 | 约等于 | 代码量 | 说明 |
|---|---|---|---|---|
| **L0 最小可用** | 只覆盖当前路由器真实跑的链路（IPv4-only、TCP-only TProxy、hysteria2 以外全砍） | 能替代 Go 内核上网 | ~3.5k~4k 行 | 我上一轮提的方案 |
| **L1 功能等价** | L0 + UDP TProxy + sniff + DoH/DoT + urltest + SOCKS/HTTP mixed 完整 + 远程 rule_set | 与现在 Go 内核**行为等价**（协议除外） | ~5k~5.5k 行 | 建议的落点 |
| **L2 协议齐全** | L1 + 常见机场协议（SS/SS2022/VMess/VLESS/Trojan/TUIC/AnyTLS…）+ 传输层（WS/gRPC/REALITY/uTLS） | 可以随便换机场 | +6k~10k 行 | 按需增量，不建议一次做 |

> 关键判断：**L0 与 L1 的差距只有约 1.5k 行，但 L0 会在 UDP/嗅探/自动选路三处掉功能。** 你如果觉得"砍太多"，L1 是性价比最高的落点。

---

## 1.5 已确认决策（2026-12-04，覆盖 §1 的分档）

> **进度（最终，2026-12-04）**：M1~M5（TProxy/DNS/sniff/hysteria2 TCP+UDP）、M6a（DNS DoT/DoH）、M6b（整机替换）、M9（崩溃诊断+守护）、M10（mixed HTTP+SOCKS5）、M12（QUIC SNI 嗅探）、M13（Brutal 拥塞控制 + TLS 会话恢复/0-RTT + 连接复用）全部完成；**iKuai 路由器已运行 CrashCore-Rs**（ShellCrash-Rs 2.2.1 管理），真机验证 DNS/分流/DoH/hysteria2/SOCKS5/UDP/HTTP 代理/QUIC 嗅探正常。M5 阶段 3（Brutal/salamander/0-RTT）与端口跳跃经确认裁剪。代码：github.com/zhemed/CrashCore-Rs (v0.12.2) + ShellCrash-Rs 2.2.x。


用户决定：**TProxy 全功能 + hysteria2 全功能，其它一律不管。** 档位不再是 L0/L1/L2，按下表执行；§2~§9 里标 L2 / 砍 的项全部不做（除非与这两项直接相关）。§12 的勾选表作废。

**做：**

| 模块 | 范围 |
|---|---|
| 入站 | `tproxy` **TCP + UDP**（IPv4）、`direct`（DNS 劫持口，TCP+UDP）、`sniff`（TLS SNI / HTTP Host，TProxy 全功能的必要件） |
| 出站 | `hysteria2` **全功能**（明细见 §13.3；**端口跳跃按用户决定不做**）、`direct`、`block`、最小 `selector` |
| DNS | UDP 上游 + `fakeip` + `hosts` + `domain/domain_suffix/domain_regex` + 本地 `.srs` —— 必要件，不是可选项：没有 fakeip，国外域名会被本地污染解析，hysteria2 会把污染 IP 原样转发出去 |
| 路由 | `hijack-dns` + `final`（CN 分流仍由 iptables ipset 负责，内核不参与） |
| 其它 | CLI（`-h`/`version`/`format -c`/`check -D -C`/`run -D -C`）、配置多文件合并、日志格式、SIGTERM、musl 静态、IPv4-only |

**不做：** 其它协议（SS/SS2022/VMess/VLESS/Trojan/TUIC/AnyTLS/ShadowTLS/SSH/WG/Tor）、其它入站（tun/redirect/独立 socks/http）、urltest、Clash API/面板、DoH/DoT（DNS 全走 UDP）、远程 rule_set、IPv6 全部、providers/endpoints/experimental。

---

## 2. A. CLI 与生命周期契约（不可砍，`src/core.rs`/`src/service.rs` 写死）

| # | 功能 | 现状 | 档位 | 规模 | 不做的后果 |
|---|---|---|---|---|---|
| A1 | `-h` 输出包含 `sing-box` 字样 | ✅ 被 `core_check` 探测 | L0 | S | 内核被判"无法执行"，不安装 |
| A2 | `version` 首行第三字段为版本号 | ✅ `probe_version` | L0 | S | 版本探测失败 → 判定安装失败 |
| A3 | `format -c <file>`：解析用户配置并输出格式化 JSON | ✅ 装配第一步 | L0 | M | 无法导入用户配置 |
| A4 | `check -D <BINDIR> -C <jsons目录>`：校验并返回退出码+错误文本 | ✅ 装配第二步 | L0 | M | 配置错误无法定位；自定义 jsons 回退逻辑失效 |
| A5 | `run -D <BINDIR> -C <jsons目录>` | ✅ 启动命令 | L0 | — | 主流程 |
| A6 | SIGTERM 优雅退出（管理器 `stop` 靠它+killall） | ✅ | L0 | S | 停止残留进程/端口占用 |
| A7 | 前台运行，日志到 stdout/stderr，含 `error`/`fatal` 行 | ✅ `start_error` 靠它抓错误行 | L0 | S | 启动失败时日志为空，排障困难 |
| A8 | `-C` 多文件合并语义（数组追加、对象合并、标量后者覆盖） | ✅ 装配就生成 10 个 fragment | L0 | M | 配置加载不全 |
| A9 | `-D` 工作目录语义（相对路径基准、缓存目录） | ✅ | L0 | S | 规则集/缓存路径不对 |
| A10 | 版本号策略（如 `1.13.18-rs.1`）+ 管理器更新比较 | 🟡 | L0 | S | 更新检查误判（需同步改管理器） |

## 3. B. 配置模型（sing-box 1.13 JSON 子集）

| # | 功能 | 现状 | 档位 | 规模 | 不做的后果 |
|---|---|---|---|---|---|
| B1 | `outbounds` 数组 + `tag` 引用 | ✅ | L0 | S | — |
| B2 | `inbounds` 数组 | ✅ | L0 | S | — |
| B3 | `dns.servers` / `dns.rules` / `dns.final` | ✅ | L0 | L | — |
| B4 | `route.rules` / `route.final` / `route.rule_set` | ✅ | L0 | M | — |
| B5 | `certificate.store: mozilla` | ✅ 装配固定写入 | L0 | S | `check` 报未知字段 |
| B6 | `log: {level, timestamp}` | ✅ | L0 | S | — |
| B7 | **未知字段/未知类型宽容处理**（`format`/`check` 不因不认识就失败） | ✅ 必需 | L0 | M | 用户自定义 jsons 一律校验失败 |
| B8 | `endpoints` / `services` / `experimental` / `ntp` / `inbounds` 覆盖片段 | 🟡 装配允许用户放 | L1 | M | 自定义扩展功能不可用 |

## 4. C. 入站（inbounds）

| # | 功能 | 现状 | 档位 | 规模 | 不做的后果 |
|---|---|---|---|---|---|
| C1 | `tproxy` **TCP**（透明代理，IPv4） | ✅ 7893，局域网主链路 | L0 | M | 不能上网 |
| C2 | `tproxy` **UDP**（含 UDP NAT/会话/超时） | ✅ 7893，iptables 有对应 TPROXY 规则 | L1 | L | UDP 不通代理（游戏/语音/QUIC），需要同步改防火墙，否则 UDP 直接黑洞 |
| C3 | `direct`（DNS 劫持口，UDP+TCP） | ✅ 1053 | L0 | M | 局域网 DNS 全挂 |
| C4 | `mixed` 的 **SOCKS5** 部分（CONNECT + UDP ASSOCIATE） | ✅ 7890 | L0 | M | 手动设代理的客户端不可用 |
| C5 | `mixed` 的 **HTTP 代理**部分（CONNECT + 普通 HTTP 转发） | ✅ 7890 | L1 | M | 只能用 SOCKS5 |
| C6 | `mixed` 用户名密码认证（HTTP Basic + SOCKS5，已实现） | ✅ | L1 | S | 认证功能失效 |
| C7 | 独立 `socks` / `http` 入站 | 🟡 | L2 | M | 兼容老配置 |
| C8 | `redirect` 入站（NAT REDIRECT 模式） | ⬜ 项目无此模式 | 砍 | M | — |
| C9 | `tun` 入站（本机流量接管） | ⬜ 项目明确不做 | 砍 | XL | — |
| C10 | `shadowtls` 服务端入站 | ⬜ | 砍 | L | — |
| C11 | 入站字段：`udp_timeout`/`sniff`/`domain_strategy`/`detour` | 🟡 | L1 | S | 部分行为差异 |

## 5. D. 出站（outbounds）

### D-1 组与基础

| # | 功能 | 现状 | 档位 | 规模 | 不做的后果 |
|---|---|---|---|---|---|
| D1 | `direct` | ✅ | L0 | S | — |
| D2 | `block`（含 `outbound: "REJECT"` 语义） | ✅ | L0 | S | 广告/黑名单规则失效 |
| D3 | `selector`（固定选第一个；无 API 时无法切换） | ✅ | L0 | S | 节点组加载失败 |
| D4 | `urltest`（定时健康检查 + tolerance + interval） | 🟡 机场配置常见，当前配置没有 | L1 | M | "自动选择"组失效 |
| D5 | 出站公共字段：`tag`/`detour`/`domain_resolver`/`routing_mark`/`bind_interface` | 🟡 部分在用 | L1 | M | 部分配置 `check` 失败 |

### D-2 协议（每个协议 = 独立工作量）

| # | 协议 | 现状 | 档位 | 规模 | 依赖/说明 |
|---|---|---|---|---|---|
| D6 | `hysteria2` | ✅ **当前唯一节点** | L1 | XL | QUIC+rustls+鉴权+Brutal/BBR+UDP；crates 有 `hysteria2`/`rsteria2` 但 0.x 且**无 license**，自研是大头 |
| D7 | `shadowsocks`（AEAD 旧版） | 🟡 机场常见 | L2 | M | `shadowsocks-crypto`（成熟 MIT） |
| D8 | `shadowsocks`（SS-2022） | 🟡 建议一期过渡协议 | L1 | M | 同上；服务端 sing-box 开一个入站即可 |
| D9 | `trojan` | 🟡 机场常见 | L2 | M | TLS 之上，结构简单 |
| D10 | `vless` | 🟡 机场常见 | L2 | L | 基础简单，REALITY 另算 |
| D11 | `vmess` | 🟡 机场常见 | L2 | L | 有 KDF/时间戳/多请求格式 |
| D12 | `tuic` | 🟡 | L2 | L | QUIC+鉴权，可参考 tuic crate（0.0.0 占位版，等于自研） |
| D13 | `anytls` | 🟡 | L2 | M | 项目里在节点类型白名单里 |
| D14 | `shadowtls`（客户端） | 🟡 | L2 | M | — |
| D15 | `hysteria` v1 | 🟡 | 砍 | L | 已淘汰 |
| D16 | `socks`/`http` 出站 | 🟡 | L2 | S | — |
| D17 | `ssh` 出站 | 🟡 | 砍 | M | 罕见 |
| D18 | `wireguard` | 🟡 | 砍 | L | 项目里是端点级别用法，未用 |
| D19 | `tor` | 🟡 | 砍 | XL | 需要内置 tor |
| D20 | `providers`（远程订阅出站） | 🟡 | 砍 | M | 项目已移除第三方订阅转换 |

### D-3 传输层（跟协议绑定）

| # | 功能 | 现状 | 档位 | 规模 | 说明 |
|---|---|---|---|---|---|
| E1 | TLS 客户端（根证书 mozilla 库、SNI、ALPN） | ✅ hysteria2 用到 | L0 | M | `rustls`+`webpki-roots` |
| E2 | `insecure` 跳过校验（管理器会强制改写） | ✅ | L0 | S | — |
| E3 | uTLS 指纹伪装 | 🟡 部分机场依赖 | L2 | L | 需要 Chrome 指纹复刻 |
| E4 | REALITY | 🟡 | L2 | L | 与 uTLS 同源 |
| E5 | ECH | 🟡 | 砍 | M | 用户少 |
| E6 | WebSocket / HTTPUpgrade 传输 | 🟡 机场常见 | L2 | M | — |
| E7 | gRPC 传输 | 🟡 | L2 | M | — |
| E8 | mux（smux/yamux/h2mux） | 🟡 | L2 | M | 多路复用 |

## 6. F. DNS 子系统（这是内核第二大块）

| # | 功能 | 现状 | 档位 | 规模 | 不做的后果 |
|---|---|---|---|---|---|
| F1 | `udp` 上游 | ✅ dns_resolver=223.5.5.5 | L0 | S | — |
| F2 | `tcp` 上游 | 🟡 可配 | L1 | S | — |
| F3 | `tls`(DoT) 上游 | 🟡 可配 | L1 | M | — |
| F4 | `https`(DoH) 上游 + 经代理 `detour` | ✅ dns_proxy/dns_direct | L1 | M | 需改配置回退到 udp/tls |
| F5 | `http3`/`quic` 上游 | ⬜ | 砍 | M | — |
| F6 | `hosts` 类型（`path` + `predefined`） | ✅ | L0 | S | hosts 覆盖失效 |
| F7 | `fakeip`（A 记录映射、TTL、过滤范围、reverse_mapping） | ✅ 28.0.0.0/8 | L0 | L | 主链路的核心机制 |
| F8 | `local` 类型（系统解析器） | ⬜ | 砍 | S | — |
| F9 | DNS 规则：`domain`/`domain_suffix`/`domain_keyword`/`domain_regex` | ✅ 大量使用 | L0 | M | 直连/代理 DNS 分流失效 |
| F10 | DNS 规则：`rule_set`（cn geosite） | ✅ | L0 | L | CN 域名会走 fake-ip → CN 网站全绕远路 |
| F11 | DNS 规则：`query_type`/`ip_accept_any`/`inbound`/`client_subnet` | ✅/🟡 | L0 | S | — |
| F12 | `strategy`（`prefer_ipv4`/`ipv4_only`/`prefer_ipv6`…） | ✅ | L0 | S | — |
| F13 | `independent_cache` / `reverse_mapping` / `cache` 容量与 TTL | ✅ | L0 | M | fake-ip 反查失效，域名丢失 |
| F14 | `rewrite_ttl` | ✅ =1 | L0 | S | 客户端缓存过久 |
| F15 | `default_domain_resolver` / `domain_resolver` 字段 | ✅ | L0 | S | 上游域名解析失败 |
| F16 | `client_subnet`（EDNS Client Subnet） | 🟡 | L2 | S | — |
| F17 | fake-ip 过滤列表（管理器把 `*.lan`/`+`通配/regex 转成规则） | ✅ | L0 | S | 局域网/时间同步域名被 fake-ip，功能异常 |

## 7. G. 路由与规则集

| # | 功能 | 现状 | 档位 | 规模 | 不做的后果 |
|---|---|---|---|---|---|
| G1 | `route.final` | ✅ | L0 | S | — |
| G2 | 规则动作：`inbound` + `hijack-dns`（DNS 劫持） | ✅ | L0 | M | 无法劫持 DNS |
| G3 | 规则动作：`sniff`（TLS SNI / HTTP Host / QUIC SNI） | ✅ 配置里有 | L1 | M | 纯 IP 直连流量拿不到域名，规则/代理只能按 IP |
| G4 | `route.default_mark` / `default_domain_resolver` / `auto_detect_interface` | ✅/🟡 | L0 | S | fwmark 不对 → 路由环路 |
| G5 | 路由规则域名/IP/端口匹配（`domain*`/`ip_cidr`/`port`/`network`） | 🟡 当前配置没用到，但用户自定义 json 可能写 | L1 | M | 自定义路由规则不生效 |
| G6 | `process_name`/`process_path` 匹配 | ⬜（管理器会主动删掉） | 砍 | M | — |
| G7 | `rule_set`：**local + binary（.srs）** 解析 | ✅ 需改为本地引用 | L0 | L | CN 域名分流不可用 |
| G8 | `rule_set`：local + source（json） | 🟡 | L2 | S | — |
| G9 | `rule_set`：remote（http 下载 + 缓存 + `download_detour`） | ✅ 现在就是 remote | L1 | M | 改本地后可砍 |
| G10 | `geosite`/`geoip` 数据库路径规则 | ⬜ | 砍 | M | — |
| G11 | 规则 `action: resolve/reject/route-options` 等新动作 | ⬜ | 砍 | S | — |

## 8. H. 系统层与内核协作（跟 iptables 强相关）

| # | 功能 | 现状 | 档位 | 规模 | 说明 |
|---|---|---|---|---|---|
| H1 | TPROXY 套接字：`IP_TRANSPARENT`、`getsockname()` 取原始目的地址（TCP） | ✅ | L0 | M | Linux 4.19+ 无需额外权限 |
| H2 | UDP 透明收包：`IP_RECVORIGDSTADDR` + `recvmsg` cmsg 取原始目的 | ✅ | L1 | L | UDP 代理的前提 |
| H3 | 出站 `SO_MARK` = `routing_mark`(7894)，避免路由环路 | ✅ | L0 | S | 流量回环/断网 |
| H4 | 与 policy routing 表（`table`/`fwmark`）配合 | ✅ 管理器已配 | L0 | S | — |
| H5 | IPv4-only 监听 `0.0.0.0`（砍 IPv6 后） | 需管理器改 | L0 | S | — |
| H6 | DNS 劫持链路：iptables DNAT 到 1053 → `direct` 入站 → `hijack-dns` | ✅ | L0 | M | — |
| H7 | CN IP 绕过（ipset） | ✅ **防火墙做，内核不参与** | 砍 | 0 | 侧证：route 里根本没有 ip_cidr 规则 |
| H8 | QUIC 过滤 / 常用端口过滤 / 局域网 MAC 黑白名单 | ✅ 防火墙做 | 砍 | 0 | 内核不参与 |
| H9 | 单进程资源目标（arm64 路由器，内存/句柄） | 需求 | L0 | M | 内存倒挂不如 Go 版就没意义 |
| H10 | 静态 musl 链接（iKuai 无 glibc） | 必须 | L0 | S | 无法运行 |

## 9. I. 实验性 / 其他

| # | 功能 | 现状 | 档位 | 规模 | 说明 |
|---|---|---|---|---|---|
| I1 | `experimental.clash_api`（面板） | ⬜ 管理器没有此功能 | 砍 | M | 顺带砍掉节点切换 API |
| I2 | `experimental.v2ray_api` | ⬜ | 砍 | M | — |
| I3 | `experimental.cache_file`（fake-ip 持久化） | ⬜ | 砍 | S | 重启后 fake-ip 记忆丢失（无影响） |
| I4 | `services` / `ntp` / `metrics` | ⬜ | 砍 | M | — |
| I5 | 日志级别/格式（`log.level`、`timestamp`、结构化输出） | ✅ info | L0 | S | 管理器按文本抓 error/fatal |

---

## 10. 管理器侧要跟着改的（不改进不了内核）

| # | 位置 | 改动 | 原因 |
|---|---|---|---|
| M1 | `singbox/modify.rs` `build_inbounds` | `listen: "::"` → `"0.0.0.0"` | IPv4-only |
| M2 | `singbox/modify.rs` `build_dns` | `strategy` 固定 `ipv4_only`；删 `inet6_range` | IPv4-only |
| M3 | `singbox/modify.rs` `build_rule_set` | `remote+url` → `local+path`（`$BINDIR/ruleset/cn.srs`） | 省下载/缓存逻辑；资产已本地存在 |
| M4 | `singbox/modify.rs` `build_add_route` | 视协议/嗅探选择是否保留 `sniff` | L0 无嗅探 |
| M5 | `firewall.rs` | 若不做 UDP TProxy：删/关 UDP TPROXY 规则 | 否则 UDP 被送进不存在的监听口 → 黑洞 |
| M6 | `configs` 默认值 | `dns_nameserver`/`dns_fallback` 改 `udp://` 或 `tls://` | 若 L1 不做 DoH |
| M7 | `core.rs` `probe_version`/`update.rs` | 适配 `x.y.z-rs` 版本号 | 更新比较 |
| M8 | 内核资产 | `bin/singbox/singbox-linux-arm64.tar.gz` 换成 Rust 产物（文件名含 `sing` 或 `crashcore` 才会被识别） | 分发 |
| M9 | `ipv6_support`/`ipv6_redir`/`ipv6_dns` 默认值 | 全 OFF | IPv6 全砍 |
| M10 | `check_config_dir` 依赖的报错文本 | 保证错误输出里带出错文件名（`cust_*.json`） | 自定义配置回退逻辑 |

---

## 11. 我的建议（按落地顺序）

1. **P0 = L0 的 A/B/C1/C3/C4/D1/D2/D3/F1/F6/F7/F9/F12/F13/F14/G1/G2/G7 + H1/H3/H5/H6/H10**：先把"直连也能上网"的整条链路跑通，在路由器上用 direct 当出口实测。
2. **P1 = L1 增补**：UDP TProxy、sniff、DoH/DoT、urltest、HTTP CONNECT、远程 rule_set —— 这一步完成后与 Go 内核行为等价。
3. **P2 = 协议**：SS-2022（1 天级）作为过渡 → hysteria2（最大单块，建议最后做或调研 crate）。协议层做接口隔离，后续加协议不动主干。
4. 每一步都在路由器上真机验证，M 里程碑内不替换生产内核（先另起测试端口/测试进程）。

---

## 12. 请你勾选

- [ ] 档位：**L0 / L1 / L2**（建议 L1）
- [ ] UDP 代理：**L1 就做 / 先不做**
- [ ] 嗅探 sniff：**L1 就做 / 二期**
- [ ] DoH：**保留 / 换 DoT / 换 UDP**
- [ ] 一期协议：**direct-only 验证 / SS-2022 过渡 / 直接 hysteria2**
- [ ] 其余标"砍"的项里，有哪些要保留（追加进 L1/L2）

---

## 13. 难度评估（TProxy 全功能 + hysteria2 全功能）

### 13.1 结论

**难度 6.5~7 / 10：不是研究型难题，是移植型工程量。** 三件事都有现成参照：

1. hysteria2 有完整 Go 源码可逐行对照（sing-box 1.13.18 + `sing-quic v0.6.4`）；
2. 有真服务器可测（zrco.cc 是你自己的节点）；
3. Rust 侧关键能力已在本机核实存在（见 §13.4）。

风险不在"能不能做"，在"做多久 + QUIC 行为差异调兼容"。

### 13.2 工作量拆解（Rust 行数，含测试）

| 模块 | 内容 | 行数 | 难度 |
|---|---|---|---|
| M1 骨架 | CLI、配置合并、日志、`version`/`format`/`check`、信号 | ~1400 | 4 |
| M2 TProxy | TCP（`IP_TRANSPARENT` + `getsockname`）、UDP（`IP_RECVORIGDSTADDR` + cmsg + 每流 socket + NAT 表 + 超时）、`SO_MARK`、fwmark 协作 | ~1500 | 6 |
| M3 DNS | UDP 上游、fakeip、hosts、`domain/domain_suffix/domain_regex`、`.srs` 解析、`reverse_mapping`、`ipv4_only` | ~1500 | 5 |
| M4 sniff | TLS ClientHello SNI、HTTP Host（QUIC SNI 可选） | ~450 | 4 |
| M5 hysteria2 | QUIC 连接、h3 鉴权、TLS、TCP 流转发、UDP datagram 分片/重组、Brutal、salamander、端口跳跃、0-RTT | ~2800~3400 | 7.5 |
| M6 联调 | 路由器真机、hysteria2 服务端交叉验证、性能/内存 | ~400+ | 6 |
| **合计** | | **~8.5k~9k** | |

节奏估算（按我的推进方式，不是人天）：M1 1~2 轮、M2 2~3 轮、M3 2~3 轮、M4 1 轮、M5 5~8 轮、M6 3~5 轮 → 约 15~20 轮，会有波动。

### 13.3 hysteria2「全功能」的移植源

Go 侧客户端相关源码（`sing-quic@v0.6.4`，本机已下载核对行数）：

| 文件 | 行数 | 作用 |
|---|---|---|
| `hysteria2/client.go` | 471 | QUIC/h3 连接、0-RTT offer、握手、端口跳跃 |
| `hysteria2/packet.go` | 433 | UDP datagram 帧、会话/分片/重组 |
| `hysteria2/salamander.go` | 109 | obfs（BLAKE2b keyed XOR） |
| `hysteria2/client_packet.go` + `packet_wait.go` | 87 | UDP 收发辅助 |
| `hysteria2/internal/protocol/{proxy,http,padding}.go` | 382 | 地址帧、h3 鉴权请求头、padding |
| `hysteria/congestion/brutal.go` | 184 | Brutal 拥塞控制 |
| **客户端合计** | **~1670** | `service*.go`（~422 行）是服务端，不需要 |

sing-box 侧配置面：`option/hysteria2.go`（`up_mbps`/`down_mbps`/`obfs`/`server_ports`/`hop_interval`/`password`/`tls`/`network`/`ignore_client_bandwidth`）+ `protocol/hysteria2/outbound.go`。

### 13.4 Rust 侧能力核实（本机实测已拉取源码）

| 需要的能力 | Rust 落点 | 证据（registry 源码路径） |
|---|---|---|
| 自定义 UDP socket（salamander 混淆必须包在最底层） | `quinn::AsyncUdpSocket` + `Endpoint::new_with_abstract_socket` | `quinn-0.11.12/src/runtime.rs:42`、`src/endpoint.rs:133` |
| Brutal 拥塞控制 | `quinn_proto::congestion::Controller` / `ControllerFactory` + `TransportConfig::congestion_controller_factory` | `quinn-proto-0.11.19/src/congestion.rs:17,100`、`src/config/transport.rs:333` |
| UDP over QUIC | `Connection::send_datagram` / `read_datagram` | `quinn-0.11.12/src/connection.rs:448/364` |
| HTTP/3 鉴权握手 | `h3` + `h3-quinn` | 0.0.8 / 0.0.10 |
| TLS（ALPN=h3、insecure、SNI） | `rustls` + `webpki-roots` | `rustls 0.23.48` |

### 13.5 真正的风险点（从高到低）

1. **Brutal 的配速**：quinn 的 Controller 只有窗口语义、没有 pacing；Brutal 要按 `up/down_bps` 固定速率发，得自己算窗口或应用层节流，可能额外 200~400 行。
2. **salamander 接入点**：`AsyncUdpSocket` 包装要处理 GSO/批量收发；与端口跳跃/连接迁移叠加时要小心。
3. **h3 鉴权细节**：sing-quic 用自定义 h3 请求（`protocol/http.go`），Rust `h3` crate 未必原样支持自定义 headers 与 padding 时序，最坏要手写 QUIC stream + QPACK 静态表（hysteria2 头名字都是静态的，不难）。
4. **UDP 分片/会话**：MTU、分片序号、乱序、超时清理，bug 细碎。
5. **0-RTT / 端口跳跃**：当前节点没启用 `server_ports`，可后置；0-RTT 看服务端是否开启。
6. **quic-go ↔ quinn 行为差异**：对端是 sing-box 的 quic-go 实现，需真机交叉验证（好在服务器是你自己的，可看服务端日志）。

### 13.6 降级路径（不影响最终目标）

1. hysteria2 先做到 **TCP-only**（QUIC 流 + h3 鉴权 + TLS）：能上网，约占总工作量 50%。
2. 再加 **UDP datagram**。
3. 再加 **Brutal / salamander / 端口跳跃 / 0-RTT**。

每一档都能在路由器上真机验证。

### 13.7 目标指标（对比现在路由器上的 Go 版）

| 指标 | Go 版实测 | Rust 版目标 |
|---|---|---|
| 二进制体积 | 61.6 MB（`/tmp/ShellCrash/CrashCore`） | < 12 MB |
| RSS | 49.0 MB（VmRSS，PID 2099） | < 30 MB |
| 线程 | 8 | ≤ 8 |
| 平台 | iKuai arm64，Linux 5.10.194，musl，内存 1 GB | 同 |
