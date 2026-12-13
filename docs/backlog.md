# 待办（已知但暂不做的优化）

记录 0.13.5 ~ 0.13.7 之后的评估结论与仍需动手的项。每条都带数据，捡起来时不用重新摸底。

> 已闭环，别再当待办：
> - 0.13.5：hysteria2 UDP 多会话分片重组、worker 线程默认 2；
> - 0.13.6：入站连接/流上限、超长 UDP 报文卡顿、DNS 应答校验、HTTP 头注入、nofile 软上限；
> - 0.13.7：UDP 已建流内联发送、DNS 内部 ID 随机化、自环端口拒绝、mixed 握手超时、
>   域名长度校验、Brutal ACK 率时间基准、DNS 查询并发上限。
> - 管理器侧：ShellCrash-Rs 2.2.20 已同步内核 0.13.7，并在守护脚本里抬 `RLIMIT_NOFILE`
>   （`ulimit -Hn/-Sn`）和把重启退避改为 3s/15s/300s。

## 1. 已评估、不采用：UDP recvmmsg/sendmmsg 批处理

**结论**：实测无效，已回退（不引入这批 unsafe 代码）。

**实测**（同一 aarch64 8 核 VM、netns + TPROXY、2 worker、每次 100k 包）：

| 负载 | 单包 `recvmsg`（0.13.7） | `recvmmsg` 16/批 | 结论 |
|---|---|---|---|
| 请求-响应回显（64 窗口） | 1.30–1.38s | 1.27–1.66s（中位 1.44s） | 略差 |
| 单向突发 100k 包 | 0.82–0.88s | 0.72–1.05s（中位 0.86s） | 持平 |

**原因**：入口根本不排队——这条路径单核约 8–12µs/包（≈10 万 pps），而 1Gbps 线速的
1200B 报文只有约 8 万 pps，收发两侧本来就接近；`recvmmsg` 每次只能拿到 1–2 个包，
反而要多付一次 16 组 `mmsghdr/iovec/cmsg`（约 5KB 栈）的构造开销。只有入口被打到
明显高于内核处理能力（如 DDoS）才会攒批，而那种场景本来就该丢包。

**复现方式**：`tools/bench.sh --mode echo|blast`（`--compare` 可做 A/B），数据见上表。

**如果将来要重开**：先证明入口确实在排队（`ss -u -a` 的 Recv-Q 持续 >0，或
`/proc/net/udp` 的 drops 增长），再考虑持久化 mmsghdr 数组 + 自适应批大小；
出站方向（direct 收包任务）也可以用 `sendmmsg`，但同样要先证明排队。

## 2. 路由器真机复核（0.13.5 ~ 0.13.7 的默认值）

**现状**：worker 默认值、连接/流上限、超长报文行为、UDP 内联发送都来自 aarch64 8 核 VM，
iKuai（Cortex-A53）的核间代价与 fd 上限不同，需要真机确认。

**做法**：
1. 用 `CRASHCORE_WORKER_THREADS=1/2/4` 各跑一轮，对比 UDP 并发回显、单流吞吐、RSS、CPU；
2. 确认 `RLIMIT_NOFILE` 实际值（启动日志 `RLIMIT_NOFILE soft limit` 或 `/proc/PID/limits`）：
   管理器 2.2.20 的守护脚本已 `ulimit -Hn/-Sn 65535`，确认内核拿到的是 65535 而不是 1024；
3. 在 MTU 9000 的内网发一个大 UDP 包，确认不再拖慢其它 UDP 流量；
4. 并发多流 UDP（如 8 条）看新流表 + 负缓存是否正常回收。

**验证**：`tools/test-hy2.sh` 并发项 + 一次单流测速 + 大包注入 + 8 流并发。

**2026-12-13 只读核对结果**（iKuai 192.168.1.1，SSH 只读，未改动/未加压）：

| 项 | 实测 | 结论 |
|---|---|---|
| 内核/管理器 | `CrashCore-Rs 0.13.7`，ShellCrash-Rs 2.2.20 | 与仓库一致 |
| 硬件 | 2 核，236 MB 内存，Linux 5.10.194 | 比预想的 4 核/1GB 更小 |
| `RLIMIT_NOFILE` | **65535 / 65535** | 管理器 2.2.20 的 `ulimit -Hn/-Sn` 生效 |
| worker | `threads=2` → 1 worker（`min(2-1,2)`） | 自适应默认值正确 |
| 资源 | RSS 7.7→8.3 MB，HWM 10.6 MB，fds 47–51，mmap_live 3.7 MB | 远低于 16 MB 目标 |
| CPU | 5 分钟 0.64 s（≈0.2% 单核） | 空闲开销可忽略 |
| 日志 | 重启后 WARN/ERROR/FATAL = 0；无 OOM/segfault | 干净 |
| DNS 实测 | baidu→真实 CN IP；google/apple→fakeip `ttl=1`；hosts 命中 | 主链路正常 |
| hysteria2 | 已鉴权、`udp_enabled=true`、brutal 12.5 MB/s（100 Mbps） | 与配置一致 |
| 环境 | r8152 USB 网卡 `dev_watchdog` 栈 + USB reset（9.5h 前）；系统 UDP RcvbufErrors 421/21h | 驱动/硬件侧，与本内核无关 |

链路分层（容易混淆，先看这个）：

```
客户端 --TCP(LAN)--> 路由器 tproxy --hysteria2/QUIC(UDP 443)--> VPS sing-box --TCP--> 目标站
```

隧道里**没有 TCP**；TCP 只出现在两端（客户端到路由器、VPS 到目标站）。
所以"TCP 连接上限"限的是 LAN 侧客户端连接，"TCP 重传"也只是本机 TCP 栈的计数，
都不是隧道指标；隧道侧要看 UDP 计数与 QUIC 行为。

**2026-12-13 线速验收（生产主路由，透明代理 → hysteria2 → VPS → Cloudflare）**：

| 场景 | 结果 |
|---|---|
| 6 并发 × 50MB | 300MB / 25.5s = **11.8MB/s ≈ 94.5Mbps**（线路 100Mbps 的 94%） |
| 2 并发 × 50MB | **89.5Mbps** |
| 单流 50MB | **72Mbps**（瓶颈在 VPS→目标站那段 TCP 或对端单连接限速；路由器↔VPS 是 QUIC，单流窗口 4MB/196ms≈163Mbps 仍有余量） |
| 95Mbps 时内核 CPU | 2.49s / 22s = **11.3% 单核**（整机 5.7%） |
| 负载中 RSS / 峰值 | 8.8–9.0MB / **HWM 12.1MB**（16MB 预算内，剩 4MB 余量） |
| fd / 线程 | 40（空闲 32–33）/ 2 |
| 路由器本机 TCP 重传 | 2166 / 23.75M 段 = **0.009%**（这是 LAN 侧客户端连接与路由器自身 TCP；隧道是 QUIC/UDP，重传由 QUIC 负责，不在这个计数器里） |
| 日志 | 吞吐测试期间 WARN/ERROR = 0 |

连接上限实测：单客户端开 120 条 → **96 条被接住、24 条被拒**，日志有
`tcp connection limit reached`；客户端侧因为内核 backlog 会先 connect 成功，随后被 RST。

**结论**：100Mbps 下 16MB 目标不是瓶颈（峰值 12.1MB，CPU 11% 单核）。
唯一可调的是 TCP 连接上限（96/客户端）：P2P 或多标签浏览器可能触顶，放宽到 192–256
的成本约 +10–15MB（这台 236MB、可用 95MB 的机器完全放得下），但当前家庭用量（约 19 条）远未到。

**2026-12-13 UDP 真机验收**（VPS 上临时起 UDP echo 8443，经隧道回显）：

| 速率 | 丢包 | 备注 |
|---|---|---|
| 500 pps（4.7Mbps） | 2.7% | 直连 WAN 同速率约 2.9%，隧道几乎不额外丢 |
| 1000 pps（9.3Mbps） | 3.3–5.2% | |
| 2000 pps（17.9Mbps） | 6.7–7.9% | 直连 WAN 同速率 10%，隧道反而略好 |
| 4000 pps（33.4Mbps） | 13.1% | |

- 3000B 数据报（hy2 分片/重组）20/20 回显一致；
- 5000B（>4KB）按预期丢弃：8/8 无回显，且之后 1200B 的 RTT 223→226ms（**无 20ms/包 的停顿**，
  0.13.6 的修复在真机生效）；
- UDP 负载下 CPU 约 6–8%（18Mbps），RSS 10.0–10.3MB；
- **异常观察**：两次高 rate 测试（2048 包瞬时突发、2000pps）出现整段 100% 丢包，持续数秒后
  自行恢复；同期 TCP 隧道 98Mbps 正常、路由器 UDP socket 的 drops=0、无 WARN/ERROR。
  未复现（后续同样参数 6.7–7.9% 丢包），暂记为待观察项，见 §3。

**仍未验的**：MTU 9000 内网（当前 LAN 1500，生产不存在该场景）。

## 3. 待观察：UDP 洪泛后偶发整段丢包

**现象**：两次高 rate UDP 测试（瞬时 2048 包 / 2000pps×15s）整段 100% 丢包，持续到测试结束，
之后几秒内自行恢复；同时间 TCP 下载 98Mbps 正常，路由器 `/proc/net/udp` 的 drops 为 0，
内核日志无 WARN/ERROR，也没有触发 hysteria2 重连（日志里只有 10:05 的首次连接）。

**已排除**：路由器 UDP 接收 socket 丢弃（drops=0）、隧道 TCP 路径（正常）、WAN 直连丢包
（同速率 3–10%，不会 100%）。

**待查方向**：hysteria2 UDP 会话在服务端的创建/替换（sing-box 日志在 socket 里，未留存）、
quinn datagram 发送缓冲满时的错误处理（`send_now` 返回 Err 后 tproxy 会删流重建，
但底层 QUIC 连接若已半死不会触发重连——UDP 没有 TCP 那样的 `note_stream_timeout` 健康信号）。

**复现方式**：VPS 起 UDP echo，从 LAN 用 2000pps 连发 10–15s；若复现，先看服务端日志与
客户端是否重建连接。

**带宽前提（2026-12-13 确认）**：宽带 **100Mbps**，hysteria2 的 `up/down_mbps=100` 与线路一致，
不需要改。这个带宽下 16MB 内存目标**不构成瓶颈**：

- QUIC 单流窗口 4MB / 196ms RTT ≈ 163Mbps（1.6× 余量），连接窗口 6MB ≈ 245Mbps（2.4×）；
- CPU 实测约 1 核/1.4Gbps，100Mbps 只需约 7% 单核；
- 内核当前 RSS 8.5MB、峰值 10.8MB，满载预计 12–14MB，仍在 16MB 内。

因此上面的加压项从"验证内存上限"降级为**可选的线速验收**（确认真机能跑满 ~95Mbps、
CPU/RSS 峰值符合预期）；带宽升到 300Mbps+ 时再调窗口与连接上限，仍不需要加内存。
