# 待办（已知但暂不做的优化）

记录 0.13.5 之后发现、评估过但没动手的项。每条都带现状数据和验证方式，捡起来时不用重新摸底。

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

**验证**：先把本次用的 netns 基准固化成 `tools/bench.sh`（未提交），再对比 µs/包 与 pps；目标 <10µs/包。

## 2. TCP 连接上限触顶时的行为

**现状**：`serve_tcp` 超限时直接 `continue` 丢掉已 accept 的 socket，客户端表现为页面卡住/重试，
日志只有 debug 且每 1000 次才打一条，现场很难判断是"限流"还是"网络断了"。

**做法**：显式 RST（`SO_LINGER=0` + close）或至少 warn 一条；顺带复核 256/96 两个上限是否仍合适。

**位置**：`src/inbound/tproxy.rs`（`ConnectionLimiter`、`serve_tcp`）。

**验证**：并发压 300 条连接，看客户端报错类型是否立刻可见、RSS 是否仍在上限内。

## 3. Brutal ACK 率的时间基准

**现状**：`ack_rate()` 用 `start + srtt` 冒充"现在"，没用 `on_ack`/`on_congestion_event` 的真实
`now`，统计窗口最多偏几百毫秒；只会轻微影响窗口补偿，不是功能问题。

**做法**：把 `now` 透传进 `recompute_window`/`ack_rate`。

**位置**：`src/hysteria2/brutal.rs`。

**验证**：现有 `brutal_*` 单测 + 一轮 VPS 单流吞吐对比。

## 4. 路由器上 A/B 确认 0.13.5 的 worker 默认值

**现状**：默认已从"核数"改为 `min(核数-1, 2)`，结论来自 aarch64 8 核 VM；
iKuai（Cortex-A53）的核间代价不同，需要在真机复核。

**做法**：同一套测试在路由器上跑 `CRASHCORE_WORKER_THREADS=2` 与 `4`（或 `1`），
对比 UDP 并发回显成功率、单流吞吐、RSS、CPU。

**验证**：`tools/test-hy2.sh` 的并发项 + 一次单流下载测速。

---

备注：4KB 级 UDP 报文（需 IP 分片）实测 86µs/包、约 10k pps，但生产 QUIC 报文 ≤1500B，
只要不超 MTU 就不是问题，暂不列待办。
