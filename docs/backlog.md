# 待办（已知但暂不做的优化）

记录 0.13.5 / 0.13.6 之后发现、评估过但没动手的项。每条都带现状数据和验证方式，捡起来时不用重新摸底。

> 已闭环，别再当待办：0.13.5 修 hysteria2 UDP 多会话分片重组 + worker 线程默认 2；
> 0.13.6 加入站连接/流上限（mixed/direct/tproxy UDP）、超长 UDP 报文不再卡住接收循环、
> DNS 应答校验、HTTP 头注入拦截、nofile 软上限提升。

## 1. UDP 路径批处理：recvmmsg/sendmmsg + 减少任务跳数

**现状**：2 worker 下 UDP 1200B 回显约 **20µs/包**（pps 73k）；同机 TCP 直连 1.1–1.4 GB/s。
单包要经过「recvmsg → to_vec → 全局 flow 表锁 → mpsc → 流任务 → socket send」，
返回再走「出站收包任务 → writeback send_to」，共 2 次 recv + 2 次 send + 3 个任务。

**做法**：`OrigDstSocket` 增加 `recvmmsg` 批量收包；hy2 的 `send_datagram` 本身是同步的，
可在收包循环里直接发（direct 出站用 `try_send` 兜底），去掉一档 mpsc/任务跳转；写回侧用 `sendmmsg`。

**位置**：`src/net/mod.rs`（`recvmsg_orig_dst`/`OrigDstSocket`）、`src/inbound/tproxy.rs`
（`serve_udp`/`run_udp_flow`）、`src/hysteria2/client.rs`（`datagram_loop`、session 写回任务）、
`src/outbound.rs`（direct 收包任务）。

**风险**：收包循环与 flow 表耦合、顺序与背压语义要保证；建议单开一轮、只动这一条链路。

**验证**：基准拓扑（netns + TPROXY，见 `/tmp/ccbench/bench2.sh` 的思路）对比 µs/包 与 pps；目标 <10µs/包。

## 2. Brutal ACK 率的时间基准

**现状**：`ack_rate()` 用 `start + srtt` 冒充"现在"，没用 `on_ack`/`on_congestion_event` 的真实
`now`，统计窗口最多偏几百毫秒；只会轻微影响窗口补偿，不是功能问题。

**做法**：把 `now` 透传进 `recompute_window`/`ack_rate`。

**位置**：`src/hysteria2/brutal.rs`。

**验证**：现有 `brutal_*` 单测 + 一轮 VPS 单流吞吐对比。

## 3. 路由器真机复核（0.13.5 默认值 + 0.13.6 限流）

**现状**：worker 默认值、连接/流上限、超长报文行为都来自 aarch64 8 核 VM，
iKuai（Cortex-A53）的核间代价与 fd 上限不同，需要真机确认。

**做法**：
1. 用 `CRASHCORE_WORKER_THREADS=1/2/4` 各跑一轮，对比 UDP 并发回显、单流吞吐、RSS、CPU；
2. 确认 `RLIMIT_NOFILE` 实际值（看启动日志 `RLIMIT_NOFILE soft limit` 或 `/proc/PID/limits`），
   若硬上限只有 1024，按第 4.6 条让管理器抬到 4096；
3. 在 MTU 9000 的内网发一个大 UDP 包，确认不再拖慢其它 UDP 流量。

**验证**：`tools/test-hy2.sh` 并发项 + 一次单流测速 + 大包注入。

## 4. 低优先遗留（0.13.6 审查，已知不严重）

### 4.1 tproxy 自环

局域网扫到 tproxy 监听端口（7893）时，连接会被当成代理请求、目标就是监听地址本身，
形成自环（最多 256 条，受 TCP 限流约束）。做法：启动时记下本进程监听的地址集，
目标命中时直接拒绝。**位置**：`src/inbound/tproxy.rs`。

### 4.2 DNS 内部事务 ID 随机化

内部 ID 目前顺序递增（`udp_transport::register`），靠 0.13.6 的应答校验兜底。
改成随机/哈希生成可再加一层纵深防御。**位置**：`src/dns/udp_transport.rs`。

### 4.3 direct 入站每查询 spawn 一个任务

DNS UDP 查询每个数据报 spawn 一个任务，洪泛时任务量级 = qps × 上游超时（有超时兜底）。
可换信号量/固定 worker 收敛。**位置**：`src/inbound/direct.rs`。

### 4.4 `build_query` 对超长 label 截断

`Name::encode` 用 `label.len() as u8`，>255 字节的标签会被截断成畸形查询（不崩，连接会失败）。
做法：构造查询前校验标签/总长度并返回明确错误。**位置**：`src/dns/wire.rs`。

### 4.5 mixed 握手 idle 超时

已用连接上限挡住 fd 耗尽；再加"首字节/首请求"超时能更快回收半开连接。
注意别误杀合法空闲的 CONNECT 隧道（只在握手阶段计时）。**位置**：`src/inbound/mixed/`。

### 4.6 管理器侧抬高 `ulimit -n`

ShellCrash-Rs 的 `kernel-supervisor.sh` 拉起内核前没有 `ulimit -n`，内核继承的软上限常见是
1024（0.13.6 已尽量把软上限提到硬上限并告警）。建议管理器显式 `ulimit -n 4096`，
让 tproxy UDP 流表回到 3456。**位置**：ShellCrash-Rs 仓库，非本仓库。
