# CrashCore-Rs

sing-box 配置子集的 **Rust 重写内核**，替换 iKuai arm64 路由器上的官方 Go 内核，
由 [ShellCrash-Rs](https://github.com/zhemed/ShellCrash-Rs) 安装与管理。

> 行为参照 [SagerNet/sing-box](https://github.com/SagerNet/sing-box) **v1.13.18**（GPL-3.0）。
> 只实现 ShellCrash-Rs 实际需要的配置子集，不是 sing-box 的完整替代品；范围取舍见
> [docs/scope.md](docs/scope.md)。

## 范围

| 模块 | 实现 |
|---|---|
| 入站 | `tproxy`（TCP + UDP，IPv4，原始目的地址 / `SO_MARK` / UDP 透明写回）、`direct`（DNS 劫持口）、`mixed`（HTTP 代理 + SOCKS5，同端口按首字节 `0x05` 分流；HTTP CONNECT/普通 HTTP 转发、SOCKS5 CONNECT/UDP ASSOCIATE、可选用户名密码认证） |
| 出站 | `hysteria2`（QUIC + h3 鉴权 + TLS + TCP/UDP + **Brutal** + TLS 会话恢复 + 自动重连）、`direct`、`block`、`selector` |
| DNS | UDP/TCP/DoT/DoH 上游、`fakeip`（分配/反查/TTL 改写，容量可配）、`hosts`、`domain`/`domain_suffix`/`domain_keyword`/`domain_regex`、本地 `.srs` 规则集、`ip_accept_any`、缓存（`independent_cache`/TTL）、`reverse_mapping`、IPv4-only 策略 |
| 路由 | `hijack-dns`、`sniff`（TCP：TLS SNI / HTTP Host；UDP：**QUIC Initial SNI**，含跨包 ClientHello 重组与陈旧 fake-ip 覆盖）、`route`/`reject`、`final`（CN 分流由 iptables ipset 负责，内核不参与） |
| 平台 | IPv4-only、musl 静态、aarch64（iKuai arm64） |

## 版本

| 版本 | 日期（2026） | 内容 |
|---|---|---|
| 0.7.1 | 12-03 | fakeip `rewrite_ttl` 修复 |
| 0.7.2 | 12-04 | M9：崩溃诊断 + 健康日志 |
| 0.8.0 | 12-04 | M10：版本输出只报自身版本 |
| 0.9.0 | 12-04 | M11：mixed 补 HTTP 代理 + SOCKS5 UDP ASSOCIATE |
| 0.10.0 | 12-04 | M12：QUIC SNI 嗅探 |
| 0.11.0–0.11.4 | 12-04 | M13：Brutal、TLS 恢复/0-RTT、连接复用；请求流水线、`TCP_NODELAY` |
| 0.12.0–0.12.8 | 12-04~05 | 资源上限、DNS UDP 多路复用/EDNS/TC 回退、WAN 切换恢复、fakeip 容量可配 |
| 0.13.0–0.13.4 | 12-05~11 | mmap 分配器、连接/QUIC 窗口上限、UDP 缓冲池、DNS 上游 fallback、QUIC 单流窗口 4MB |
| 0.13.5 | 12-13 | UDP 多会话分片重组修复（并发流丢包/串包）、worker 线程默认降到 2（UDP 转发 CPU 约减半） |
| 0.13.6 | 12-13 | 可用性加固：入站连接/流上限（mixed、direct、tproxy UDP 按 fd 预算自适应）、超长 UDP 报文不再卡住接收循环、DNS 应答校验（防投毒）、HTTP 头注入拦截、nofile 软上限提升 |
| 0.13.7 | 12-13 | 数据面维护：UDP 已建流内联发送（去掉每包一次任务唤醒，CPU 约 -9%）、DNS 内部 ID 随机化、自环端口拒绝、mixed 握手超时、域名长度校验、Brutal 时间基准 |
| 0.13.8 | 12-13 | hysteria2 UDP 健康信号：发送致命错误立即标记不健康；持续发包但 15s 收不到任何 UDP（含 ACK）→ 下次请求重连；新增 UDP 发送/错误计数 |
| 0.13.9 | 12-13 | 高 RTT 单流吞吐：QUIC 接收窗口 4MB/6MB → **8MB/16MB**（200ms RTT 下单流 17.3→22.5MB/s，与 Go sing-box 持平）；新增 `CRASHCORE_QUIC_STATS=1` 排障统计 |
| 0.13.10 | 12-14 | 关闭 0-RTT：sing-box 服务端默认不接受 early data，尝试只会被拒后回退、白费一次往返，且早数据可被重放；重连仍走 1-RTT 的 TLS 恢复 |
| 0.13.11 | 12-14 | socket 缓冲放大：QUIC 客户端 `SO_RCVBUF` 2MB / `SO_SNDBUF` 1MB（FORCE 绕过 sysctl 上限），入站/写回 socket 同步放大；100Mbps×190ms 的 BDP 约 2.4MB，默认 224KB 会丢包重传 |
| 0.13.12 | 12-14 | 去掉 `SO_*BUFFFORCE`，改为普通 `SO_*BUF`：缓冲上限交给系统的 `net.core.{r,w}mem_max`（爱快固件已编译进 8MB/4MB），代码更简单、不依赖 CAP_NET_ADMIN |

早期里程碑（M1–M8）没有单独打 tag，编号与版本对照见 [docs/scope.md](docs/scope.md)。

## 构建与测试

依赖 Rust 1.85+（本仓库在 1.100 上构建/测试通过）、`rustup target add aarch64-unknown-linux-musl`、
`apt install gcc-aarch64-linux-gnu`（只作链接器驱动，musl CRT/libc 由 Rust 自带）。

```sh
tools/build.sh                                  # 交叉编译到 iKuai（arm64-musl）→ dist/crashcore
TARGET=x86_64-unknown-linux-gnu tools/build.sh  # x86_64 本机调试
tools/pack.sh                                   # → dist/CrashCore-linux-arm64-musl.tar.gz（内含 CrashCore）
```

仓库不使用 GitHub CI：构建、打包、发布都在本地完成，产物按需提交或上传。

运行参数（环境变量）：

| 变量 | 默认 | 说明 |
|---|---|---|
| `CRASHCORE_WORKER_THREADS` | `min(核数-1, 2)` | tokio worker 线程数。单条流的处理要在「收包 → 流 → 回写」三个任务间接力，核数 ≥3 时这些任务被分到不同核，跨核唤醒比干活还贵：实测 8 核机器 UDP 转发 2 worker 比 8 worker 少用约一半 CPU、pps 高约一倍，TCP/QUIC 吞吐不变；大机器可用该变量调高 |
| `CRASHCORE_CRASH_LOG` | `/tmp/ShellCrash/CrashCore-crash.log` | 崩溃日志路径 |

测试（单测 + netns 端到端）：

| 测试 | 覆盖 | 项数 |
|---|---|---|
| `cargo test` | 配置合并/校验、路由、cmsg、DNS 报文/应答校验/ID、`.srs`、分片重组、连接限流、UDP 健康等单测 | 120 |
| `cargo test --test parser_fuzz` | 解析器随机输入不 panic | 2 |
| `cargo test --test parser_mutation` | 合法样本变异后解析器不 panic（TLS/HTTP/DNS/QUIC） | 1 |
| `tools/test-tproxy.sh` | TProxy TCP/UDP、`SO_MARK`、透明写回 | 9 |
| `tools/test-dns.sh` | fakeip / hosts / 域名规则 / `.srs` / 缓存 / reverse_mapping / ipv4_only | 12 |
| `tools/test-sniff.sh` | TLS SNI / HTTP Host / 字节回填 / 分片 ClientHello | 10 |
| `tools/test-mixed.sh` | HTTP CONNECT/普通 HTTP、SOCKS5 CONNECT/UDP ASSOCIATE、认证 | 17 |
| `tools/test-quic-sniff.sh` | QUIC SNI、多包 ClientHello、陈旧 fake-ip 覆盖 | 5 |
| `SB_BIN=/path/to/sing-box tools/test-hy2.sh` | hysteria2 鉴权 / TCP / UDP 分片重组 / 断线重连 | 10 |

性能基准：`tools/bench.sh`（netns + TPROXY，UDP 回显/单向突发，输出 pps 与内核 CPU；
`--compare <另一个二进制>` 交替跑 3 轮做 A/B）。长跑观察内存/句柄用
`tools/soak.sh`（在设备上每 60s 采样 RSS/线程/fd/CPU，结束时给汇总和泄漏判断）。端到端脚本与基准都需要 root、iptables 与 netns；拓扑：

```
宿主机 ── wan ── [ccrouter: crashcore(tproxy)] ── lan ── [cccli: 客户端]
                         │
                       源站 10.98.0.100（TCP 8080 / UDP 8081）
```

## 已验证

1. netns 端到端：TProxy 9 项、DNS 12 项、sniff 10 项、mixed 17 项、QUIC 嗅探 5 项全过。
2. 真机 iKuai（LAN 客户端 192.168.1.2）：DoH + fakeip + hosts + 本地 `cn.srs` 的 DNS 链路
   （baidu.com 返回真实 CN IP、google.com 返回 fakeip、AAAA 空回答）、CN 直连、hysteria2 隧道
   （出口 IP 为 VPS、1MB 数据 sha256 一致、20 并发）、SOCKS5/HTTP 代理、QUIC 嗅探、
   UDP 100–4000B 回显（含分片重组）；`insecure=false` 的 webpki 证书校验通过。
3. hysteria2 对端：本地 sing-box 1.13.18 服务端（自签证书）+ 生产 VPS（`zrco.cc:443`）。
4. 崩溃路径：`kill -SEGV` → `rc=139 signal=11` + core，管理器守护 3 秒拉起；`kill -KILL` 同理。

## 生产替换记录

2026-12-04 在 iKuai 192.168.1.1 上用 ShellCrash-Rs 切换到本内核，切换时版本 v0.7.1：

| 指标 | Go 内核（切换前） | CrashCore-Rs（切换时） |
|---|---|---|
| 二进制 | 61.6 MB | 3.5 MB |
| VmRSS | 49.0 MB | 4.8 MB |
| 线程 | 8 | 3 |
| 监听 | TCP 7893（IPv4+IPv6）、DNS 1053、mixed 7890 | TProxy 7893（TCP+UDP，IPv4）、DNS 1053、mixed 7890 |

当前 0.13.7 的 aarch64-musl 产物为 **5.1 MB**（本地构建，strip + LTO），比切换时的 3.5 MB 大，
主要是 0.12/0.13 增加的分配器、DNS 传输层与资源上限。

回滚：切换前的管理器、Go 内核与配置备份在路由器 `/root/sc-rollback-backup/`
（`crash.old`、`CrashCore-go.tar.gz`、`configs/`、`jsons/`）。把 `crash.old` 覆盖回
`/usr/share/ShellCrash/crash`、`CrashCore-go.tar.gz` 覆盖回
`/usr/share/ShellCrash/CrashCore.tar.gz`，删除 `/tmp/ShellCrash/CrashCore`，执行
`/usr/share/ShellCrash/crash -s restart` 即可（管理器会自动切回官方内核配置分支）。

## 接口契约

CLI、版本号、配置子集、日志格式与崩溃诊断见 [docs/kernel-interface.md](docs/kernel-interface.md)。
管理器（ShellCrash-Rs 2.2.x）按该文档适配；改动接口前先读它。

## 已知边界

1. IPv4-only：不监听 IPv6、不返回 AAAA；`listen: "::"` 会直接校验失败，需要 `0.0.0.0`。
2. UDP TProxy 不处理 IP 分片；单条 UDP 数据报上限 4096 字节（与 hysteria2 协议一致）。
3. 入站上限（按 fd 预算）：tproxy TCP 256（单客户端 96）、mixed TCP 192（96）、direct TCP 64（16）；
   tproxy UDP 流上限按 `RLIMIT_NOFILE` 自适应（`(nofile-640)`，256~4096），接收缓冲池 4MiB；
   启动时会把 nofile 软上限提到硬上限（≤65535）。超限的新连接直接丢弃（对端看到 RST）。
4. 超过 4096 字节的 UDP 报文会被丢弃（不转发、不阻塞后续报文），计数每 1000 条记一次 debug。
5. 嗅探只实现 TCP 的 TLS SNI / HTTP Host 与 UDP 的 QUIC SNI（v1/v2/draft-29，跨多个 Initial 包
   也能重组）；SSH/RDP/BitTorrent/STUN 等未实现，嗅探不到域名时按后续规则/`final` 处理。
6. 服务端先说话的端口（25/465/587/143/993/110/995）跳过嗅探。
7. 嗅探到域名后，若原始目标是 fake-ip 段内的地址（如内核重启后映射丢失、客户端仍缓存
   `28.0.0.x`），出站目标会覆盖为域名，避免把 fake IP 发给代理；真实 IP 目标不改写。
8. `mixed` 的 HTTP 代理每条连接只处理一个请求（转发时带 `Connection: close`），不支持
   keep-alive 多请求复用；SOCKS5 UDP ASSOCIATE 只接受与 TCP 控制连接同 IP 的客户端，
   不支持 FRAG 分片。
9. hysteria2 单连接复用于所有 TCP/UDP 流，连接失效自动丢弃并重连一次；Brutal 速率取 auth 响应的
   服务端接收带宽（服务端要求自动探测时回退 Reno）；不开启 0-RTT（sing-box 服务端默认不接受早数据，尝试只会被拒后回退）；
   salamander 混淆与端口跳跃不做。
10. DNS 上游支持 `udp`/`tcp`/`tls`(DoT)/`https`(DoH)；服务器的 `detour`（经代理查询）不支持，
   忽略 `detour` 并直连查询（只记 debug）；fakeip 只有 IPv4 段（`inet6_range` 忽略）。
11. 远程 `rule_set`（remote + url）不支持，需改用本地 `.srs`；`.srs` 只解析域名/IP/端口类条件，
    AdGuard 规则项、逻辑规则、网卡地址项会报错。
12. 目标端口若等于本进程任一入站端口（7890/7893/1053 等），直接拒绝（防自环）；
    代价是无法通过代理访问"远端恰好也用这些端口"的服务。
13. `mixed` 的握手阶段（首字节 / SOCKS5 协商 / HTTP 请求头）限时 10 秒；建立后的长连接不受影响。
14. 出站代理协议只有 hysteria2，不支持 ss/vmess/trojan 等。

已知但暂不做的优化（UDP recvmmsg 批处理、真机复核、管理器 `ulimit -n`）见
[docs/backlog.md](docs/backlog.md)。

## 目录结构

```
src/
  cli.rs config.rs validate.rs runtime.rs      CLI、配置加载/合并/校验、运行期
  router.rs outbound.rs net/ inbound/          路由、出站、socket 层、三种入站
  dns/                                         DNS 服务/上游/规则/fakeip/hosts/报文/udp 传输
  hysteria2/                                   client / protocol / packet / brutal
  sniff.rs quic_sniff.rs srs.rs ruleset.rs     sniff、QUIC 嗅探、.srs、规则集
  cidr.rs tls_client.rs log.rs crash.rs        CIDR、rustls 配置、日志、崩溃诊断
  allocator.rs lib.rs main.rs                  大块内存分配器、库入口、二进制入口
docs/    scope.md（范围决策）、kernel-interface.md（管理器契约）、backlog.md（待办）
tools/   build.sh、pack.sh、bench.sh、soak.sh + 6 个端到端测试脚本
tests/   parser_fuzz.rs、parser_mutation.rs、fixtures/
```

## 许可证

GPL-3.0-only。本项目移植/参照了 sing-box（GPL-3.0）与 sing-quic 的实现，衍生作品必须同样以
GPL 发布。
