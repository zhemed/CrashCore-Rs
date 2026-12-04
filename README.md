# CrashCore-Rs

sing-box 兼容内核的 **Rust 重写（子集）**，目标是替换 iKuai arm64 路由器上的官方 Go 内核，
由 [ShellCrash-Rs](https://github.com/zhemed/ShellCrash-Rs) 安装与管理。

> 上游行为参照 [SagerNet/sing-box](https://github.com/SagerNet/sing-box) **v1.13.18**（GPL-3.0）。
> 本项目只实现 ShellCrash-Rs 实际需要的那部分配置子集，不是 sing-box 的完整替代品。

## 范围

| 模块 | 实现 |
|---|---|
| 入站 | `tproxy`（TCP + UDP，IPv4，原始目的地址 / `SO_MARK` / UDP 透明写回）、`direct`（DNS 劫持口，TCP+UDP）、`mixed`（**HTTP 代理 + SOCKS5**，同一端口按首字节分流；HTTP CONNECT/普通 HTTP 转发、SOCKS5 CONNECT/UDP ASSOCIATE，可选用户名密码认证） |
| 出站 | `hysteria2`（QUIC + h3 鉴权 + TLS + TCP/UDP + **Brutal 拥塞控制** + TLS 会话恢复/0-RTT + 自动重连；salamander 混淆与端口跳跃不做）、`direct`、`block`、`selector` |
| DNS | UDP/TCP/**DoT/DoH** 上游、`fakeip`（分配/反查/TTL 改写，映射容量可配）、`hosts`（path + predefined）、`domain`/`domain_suffix`/`domain_keyword`/`domain_regex`、本地 `.srs` 规则集、`ip_accept_any` 地址限制、缓存（`independent_cache`/TTL）、`reverse_mapping`、IPv4-only 策略 |
| 路由 | `hijack-dns`、`sniff`（TCP：TLS SNI / HTTP Host；UDP：**QUIC Initial SNI**，含跨包 ClientHello 重组与陈旧 fake-ip 覆盖）、`route`/`reject` 动作、`final`（CN 分流由 iptables ipset 负责，内核不参与） |
| 平台 | IPv4-only、musl 静态、aarch64（iKuai） |

完整清单与难度评估见 [docs/scope.md](docs/scope.md)。

## 当前状态

| 里程碑 | 内容 | 状态 |
|---|---|---|
| M1 | CLI（`-h`/`version`/`format`/`check`/`run`）、多文件配置合并、日志、校验 | ✅ 完成 |
| M2 | TProxy TCP + UDP（`IP_TRANSPARENT`/`IP_RECVORIGDSTADDR`/cmsg/透明写回）、`SO_MARK`、DNS 劫持口、SOCKS5 CONNECT、路由与 direct/block/selector 出站 | ✅ 完成 |
| M3 | DNS 引擎：fakeip / hosts / 域名规则 / 本地 `.srs`（含 succinct-set 域名匹配器）/ 缓存 / reverse_mapping / 策略 | ✅ 完成 |
| M4 | sniff：TLS ClientHello SNI / HTTP Host，按规则位置嗅探、字节回填、protocol/domain 条件 | ✅ 完成 |
| M5a | hysteria2 阶段 1：QUIC(quinn) + TLS(ALPN h3) + h3 鉴权 + TCP 流转发 | ✅ 完成 |
| M5b | hysteria2 阶段 2：UDP datagram（会话 ID、分片/重组、多流并发） | ✅ 完成 |
| M5c | hysteria2 阶段 3：Brutal 拥塞控制 + TLS 会话恢复/0-RTT | ✅ 完成（0.11.0）；salamander 混淆/端口跳跃不做（生产未启用） |
| M6a | DNS 上游补齐 TCP/DoT/DoH（生产管理器实际用 DoH 的 alidns，行为等价必需） | ✅ 完成 |
| M6b | 整机替换 Go 内核：管理器配置改动、真机切换、性能与内存对比 | ✅ 完成 |
| M8 | 管理器发行资产切换为 CrashCore-Rs（ShellCrash-Rs 2.1.1） | ✅ 完成 |
| M9 | 生产稳定性加固：内核守护（退出码/信号记录 + 自动重启）、崩溃诊断（core/信号/panic 日志/健康日志） | ✅ 完成（0.7.2） |
| M10 | 版本号策略：去掉 sing-box 兼容版本号，`version` 只报告内核自身版本（配合 ShellCrash-Rs 2.2.0） | ✅ 完成（0.8.0） |
| M11 | `mixed` 入站补齐 HTTP 代理（CONNECT + 普通 HTTP 转发）与 SOCKS5 UDP ASSOCIATE，认证对两种协议生效 | ✅ 完成（0.9.0） |
| M12 | QUIC SNI 嗅探：解密 QUIC Initial、跨包重组 ClientHello、陈旧 fake-ip 用 SNI 覆盖成域名 | ✅ 完成（0.10.0） |

M2/M3 已在本地 netns（`tools/test-tproxy.sh` 9 项、`tools/test-dns.sh` 12 项全过）与 iKuai arm64 真机验证：

- M2：TCP / UDP 透明转发、TCP + UDP DNS 劫持、SOCKS5 认证、block 出站；
- M3：真实 `cn.srs` 规则集分流（baidu.com → dns_direct 真实 IP，zrco.cc → fakeip 28.0.0.x）、
  hosts、域名后缀/正则规则、ipv4_only（AAAA 空响应）、缓存、reverse_mapping；
  真机 LAN 客户端（192.168.1.2）连 fake IP → 内核反查域名 → DNS 解析 → 外网源站，TCP/UDP 均打通。
- M4：真机 LAN 客户端（192.168.1.2）发 HTTP/TLS 到外网源站，内核嗅出 `Host` / SNI 后按域名规则
  REJECT / 放行；被拒绝的连接没有到达源站，放行的连接源站收到完整请求；分片 ClientHello 也能识别。

- M5a：本地 sing-box 1.13.18 服务端（自签证书）上验证 QUIC 握手、h3 鉴权、TCP 流转发、
  1MB 数据 sha256 一致、20 并发连接；iKuai 真机上用生产 VPS 节点（zrco.cc:443）验证：
  经 Rust hy2 隧道访问外网出口 IP 为 VPS、1MB 数据完整、`insecure=false` 的 webpki 证书校验路径也通过。
- M5b：UDP datagram 本地 8/8 通过（100B/1200B/3000B/4000B 回显、8 流并发）；iKuai 真机经生产
  VPS 节点验证 UDP 100/1200/1400/3000/4000 字节回显全部一致（`1400B` 已超过 hysteria2 的
  1197B 数据报 MTU，必然走分片/重组；VPS 日志按长度统计与发送完全一致）。
- M6a：在 iKuai 上用**未修改的生产 DNS 配置**（`583320.alidns.com` DoH、fakeip、hosts、
  本地 `cn.srs`、独立缓存、reverse_mapping）实测：baidu.com 走 DoH 返回真实 CN IP、
  hosts 命中 203.107.6.88、google.com/apple.com 返回 fakeip 28.0.0.x、AAAA 空回答、
  HTTPS 记录经 DoH 正常返回；DoH 的 TLS 证书用 webpki 根正规校验通过。

arm64 静态产物 3.2 MB（Go 版 61.6 MB）。

## 生产替换记录（2026-12-04，iKuai 192.168.1.1）

路由器已从官方 Go 内核切换为本项目 Rust 内核，由 ShellCrash-Rs 2.1.1 管理（管理器会自动
识别内核类型并生成 IPv4-only 配置：`listen 0.0.0.0`、DNS `ipv4_only`、本地 `cn.srs`）。

| 指标 | Go 内核（切换前） | CrashCore-Rs（切换后） |
|---|---|---|
| 二进制 | 61.6 MB | **3.5 MB** |
| 常驻内存 VmRSS | 49.0 MB | **4.8 MB** |
| 线程数 | 8 | **3** |
| TCP 入站 | 7893（TProxy，IPv4+IPv6） | 7893（TProxy，TCP+UDP，IPv4） |
| DNS 入站 | 1053 | 1053（DoH 上游 + fakeip） |
| mixed 入站（HTTP + SOCKS5） | 7890 | 7890 |

真机验证（LAN 客户端 192.168.1.2）：

- DNS：`baidu.com` 走 cn.srs → DoH 返回真实 IP；`google.com`/`www.apple.com` 返回 fakeip
  （`rewrite_ttl=1`）；`time.android.com` 命中 hosts；
- 流量：CN 站点直连 200；Google 经 hysteria2 隧道 200；`api.ipify.org` 出口 IP 为 VPS；
  SOCKS5 7890 同样经隧道；UDP（含 1200/1400/3000 字节，走分片/重组）回显正常；
- 重启恢复：内核重启后不需要清客户端缓存即可继续访问（fakeip TTL=1 生效）；
- 内核日志无 ERROR/FATAL。

回滚：切换前的管理器、Go 内核包与配置已备份在路由器 `/root/sc-rollback-backup/`
（`crash.old`、`CrashCore-go.tar.gz`、`configs/`、`jsons/`）。回滚步骤：
把 `crash.old` 覆盖回 `/usr/share/ShellCrash/crash`、`CrashCore-go.tar.gz` 覆盖回
`/usr/share/ShellCrash/CrashCore.tar.gz`，删除 `/tmp/ShellCrash/CrashCore`，执行
`/usr/share/ShellCrash/crash -s restart` 即可（管理器会自动切回官方内核配置分支）。

## 给管理器/SC 的接口契约

内核 CLI、配置子集、版本号语义见 [docs/kernel-interface.md](docs/kernel-interface.md)。
0.8.0 起内核版本号只报告自身版本（`CrashCore-Rs version 0.9.0`），不再输出 sing-box
兼容版本号；管理器需为 ShellCrash-Rs 2.2.0+。SC 侧适配请先读这份文档。

## 崩溃诊断与内核守护（0.7.2）

2026-12-04 生产环境出现过一次内核**静默退出**：`CrashCore.log` 停在一条普通 INFO 行，
没有 panic、没有 OOM、没有 dmesg、没有 core（当时 `exception-trace=0`、`ulimit -c=0`、
管理器也没有守护进程），因此事后无法还原具体原因。为避免再次"无现场、长时间断网"，已加固：

内核侧（0.7.2）：

- 启动时尽量打开 core dump（`RLIMIT_CORE` 提到硬上限）、打开内核
  `/proc/sys/debug/exception-trace`（段错误会进 dmesg）；
- 致命信号（SEGV/BUS/ILL/FPE/ABRT/SYS）写入 `$TMPDIR/CrashCore-crash.log` 后按原信号终止；
- panic hook 把 panic 消息写入同一崩溃日志（同时保留 stderr 输出）；
- 每 10 分钟输出 `health: rss=... threads=... fds=...` 健康日志，便于回溯资源趋势。

管理器侧（ShellCrash-Rs 2.1.2）：

- 内核由 `kernel-supervisor.sh` 守护启动：每次退出的退出码/信号记录到
  `$TMPDIR/CrashCore-exit.log`，非管理器停止时 **3 秒后自动重启**（连续崩溃 20 次后放慢到 15 秒）；
- 实测：`kill -SEGV` → `rc=139 signal=11` + core dumped + 3 秒自动恢复；
  `kill -KILL` → `rc=137 signal=9` + 自动恢复；`crash -s stop` 正常结束守护进程不再拉起。

下次再出现异常退出，保留以下文件即可离线定位：
`/tmp/ShellCrash/CrashCore-exit.log`、`CrashCore-crash.log`、`/tmp/coredump/CrashCore`
（core 需与对应版本内核二进制匹配，仓库 tag 可提供）。

## 构建（本地编译，不使用 GitHub CI）

依赖：

- Rust 1.85+（本仓库在 1.99 上开发）
- `rustup target add aarch64-unknown-linux-musl`
- `apt install gcc-aarch64-linux-gnu`（只作为链接器驱动，musl CRT/libc 由 Rust 自带）

```sh
# 交叉编译到 iKuai（arm64-musl）
tools/build.sh

# x86_64 本机调试
TARGET=x86_64-unknown-linux-gnu tools/build.sh

# 打包成运行包（dist/CrashCore-linux-aarch64-musl.tar.gz，内含 CrashCore）
tools/pack.sh
```

> 本仓库不配置 GitHub Actions：构建、打包、发布都在本地完成，产物按需提交或上传。

## 测试

```sh
# 单元测试（配置合并/校验、路由匹配、cmsg 解析、DNS 报文等）
cargo test

# TProxy 端到端测试：自动建 netns + iptables TPROXY，
# 覆盖 TCP / UDP / DNS 劫持(TCP+UDP) / SOCKS5 / block 出站
tools/test-tproxy.sh

# DNS 引擎端到端测试：fakeip / hosts / 域名规则 / .srs / ipv4_only /
# 缓存 / reverse_mapping / fakeip TCP+UDP 建连
tools/test-dns.sh

# sniff 端到端测试：TLS SNI / HTTP Host / 域名与 protocol 规则 /
# 非 TLS-HTTP 流量字节回填 / 分片 ClientHello
tools/test-sniff.sh

# hysteria2 端到端测试：本地起 sing-box 服务端（需 SB_BIN），
# 覆盖 QUIC/h3 鉴权 / TCP 流 / UDP datagram 分片重组
SB_BIN=/path/to/sing-box tools/test-hy2.sh

# mixed 入站端到端测试：HTTP CONNECT / 普通 HTTP / SOCKS5 CONNECT /
# SOCKS5 UDP ASSOCIATE / 用户名密码认证（两种协议）
tools/test-mixed.sh

# QUIC SNI 嗅探端到端测试（官方 sing-box 真实抓包向量）：
# 多包 ClientHello 嗅探 / 域名 reject / 陈旧 fake-ip 覆盖 / 非 QUIC 不阻塞
tools/test-quic-sniff.sh

# QUIC 0-RTT 集成测试（自带 quinn 测试服务端，验证会话恢复 + 0-RTT 数据）
cargo test --test quic_0rtt
```

端到端测试拓扑：

```
宿主机 ── wan ── [ccrouter: crashcore(tproxy)] ── lan ── [cccli: 客户端]
                         │
                       源站 10.98.0.100（TCP 8080 / UDP 8081）
```

## 与管理器的契约

ShellCrash-Rs（`src/core.rs`）对内核的调用：

| 调用 | 要求 |
|---|---|
| `CrashCore -h` | 输出必须包含 `Rust kernel` 字样（管理器据此识别 Rust 内核；官方 Go 内核没有该字样） |
| `CrashCore version` | 首行 `CrashCore-Rs version 0.9.0`；第二行 `Environment: rust kernel 0.9.0 <target>`（管理器从该行取版本） |
| `CrashCore format -c <文件>` | 解析用户配置并输出格式化 JSON |
| `CrashCore check -D <BINDIR> -C <jsons目录>` | 校验合并后的配置目录，失败时 stderr 带出错文件名（`cust_*.json`） |
| `CrashCore run -D <BINDIR> -C <jsons目录>` | 前台运行，日志含 `error`/`fatal`，响应 SIGTERM 优雅退出 |

日志格式对齐 sing-box：`+0800 2026-12-04 05:36:00 INFO message`（`log.timestamp=false` 时省略时间）。

## 目录结构

```
src/cli.rs                 CLI 入口与命令分发
src/config.rs              配置加载、多文件合并（数组追加/对象递归/标量覆盖）
src/validate.rs            配置子集校验（check 命令）
src/runtime.rs             运行期：构建路由、启动入站、信号处理
src/router.rs              路由规则匹配与动作分发（含 TCP sniff 流程）
src/outbound.rs            出站：direct / block / selector（hysteria2 占位）
src/net/mod.rs             底层 socket：TProxy / cmsg 原始目的地址 / SO_MARK / 透明写回
src/inbound/tproxy.rs      tproxy 入站（TCP + UDP 流表）
src/inbound/direct.rs      direct 入站（DNS 劫持口）
src/inbound/mixed/         mixed 入站（HTTP + SOCKS5，mod/socks5/http/udp）
src/dns/mod.rs             DNS 服务：规则选择上游、fakeip、hosts、缓存、reverse_mapping
src/dns/wire.rs            DNS 报文编解码 / TTL 处理
src/dns/upstream.rs         DoT/DoH/TCP 上游（TLS + HTTP/2 POST）
src/dns/rules.rs           DNS 规则编译与匹配（含 ip_accept_any 地址限制）
src/dns/fakeip.rs          fake-ip 地址池
src/dns/hosts.rs           hosts 文件与 predefined 表
src/srs.rs                 sing-box 二进制规则集（.srs）解析，含 succinct-set 域名匹配器
src/ruleset.rs             本地规则集加载与共享
src/cidr.rs                IP CIDR 匹配
src/sniff.rs               流量嗅探：TLS ClientHello SNI / HTTP Host
src/quic_sniff.rs          QUIC Initial 解密与跨包 ClientHello/SNI 嗅探
src/hysteria2/mod.rs       hysteria2 出站（M5）
src/hysteria2/client.rs    QUIC 连接复用、h3 鉴权、TCP 流转发
src/hysteria2/protocol.rs  hysteria2 线协议（varint/TCP 帧/认证头/UDP 帧）
src/hysteria2/packet.rs    UDP 数据报分片与重组（10s 超时、防重放/重复片）
src/hysteria2/brutal.rs    Brutal 拥塞控制（固定速率 + ACK 率补偿 + Reno fallback）
src/tls_client.rs          rustls 配置（insecure / webpki roots / ALPN / 会话票据）
tools/build.sh             本地交叉编译
tools/pack.sh              运行包打包
tools/test-tproxy.sh       netns 端到端测试
docs/scope.md              功能清单、难度评估、里程碑
```

## 已知边界（M3 阶段）

- IPv4-only；IPv6 监听/策略直接报错（管理器侧需同步改 `listen: 0.0.0.0`）。
- UDP TProxy 暂不处理 IP 分片（IPv4 大包分片）；QUIC/游戏等正常大小的 UDP 包不受影响。
- sniff 已实现 TCP 的 TLS SNI / HTTP Host 与 UDP 的 QUIC SNI（QUIC v1/v2/draft-29，
  ClientHello 跨多个 Initial 包也能重组）；SSH/RDP/BitTorrent/STUN 等其它嗅探器未实现，
  这类流量按「嗅探不到域名」继续按后续规则/`final` 处理。
- 嗅探到域名后，若原始目标是 fake-ip 段内的地址（例如内核重启后 DNS 映射丢失、
  客户端仍缓存 28.0.0.x），会把出站目标覆盖为嗅探出的域名，避免把 fake IP 发给代理
  （TCP 用 TLS SNI / HTTP Host，UDP 用 QUIC SNI）；非 fake-ip 的真实 IP 目标不会改写。
- `mixed` 入站 HTTP 代理每条连接只处理一个请求（转发时带 `Connection: close`），不支持
  HTTP keep-alive 多请求复用；CONNECT 隧道不受影响。
- `mixed` 的 SOCKS5 UDP ASSOCIATE 只接受与 TCP 控制连接同 IP 的客户端，不支持 FRAG 分片。
- 服务端先说话的端口（25/465/587/143/993/110/995）跳过嗅探。
- hysteria2 已实现 TCP + UDP（含 ≥1.2KB 数据报的分片/重组，QUIC 流量可正常通过）；
  **Brutal 拥塞控制**已实现（速率取 auth 响应的服务端接收带宽，服务端要求自动探测时回退 Reno）；
  **TLS 会话恢复 / 0-RTT**已实现（复用同一份 TLS 配置的会话票据；服务端开启 0-RTT 时生效，
  官方 sing-box 服务端未开启 `Allow0RTT`，此时自动回退完整握手，不影响功能）；
  单个 QUIC 连接复用于所有 TCP/UDP 流，缓存连接失效会自动丢弃并重连一次；
  TCP 请求头与客户端首包流水线发送（不等服务端响应帧），小请求少一个 RTT；
  TCP 入站/出站关闭 Nagle、双向转发使用 32KiB 缓冲（大流量吞吐/CPU 更优）；
  salamander 混淆与端口跳跃按用户决定不做。
- UDP 单条数据报上限 4096 字节（与 hysteria2 协议一致）。
- DNS 上游支持 `udp`/`tcp`/`tls`(DoT)/`https`(DoH)；DNS 服务器的 `detour`（经代理查询）
  暂不支持，会记 warning 后直连查询；fakeip 只有 IPv4 段（`inet6_range` 忽略）。
- 远程 `rule_set`（remote + url）不支持，需管理器改为本地 `.srs`。
- `.srs` 只解析规则集里的域名/IP/端口类条件；AdGuard 规则项、逻辑规则、网卡地址项会报错。
- 域名解析（出站建连用）只走普通 UDP 上游，不支持 `detour` 经代理查询。

## 许可证

GPL-3.0-only。本项目移植/参照了 sing-box（GPL-3.0）与 sing-quic 的实现，衍生作品必须同样以 GPL 发布。
