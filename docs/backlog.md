# 待办（已知但暂不做的优化）

记录 0.13.5 ~ 0.13.7 之后发现、评估过但没动手的项。每条都带现状数据和验证方式，捡起来时不用重新摸底。

> 已闭环，别再当待办：
> - 0.13.5：hysteria2 UDP 多会话分片重组、worker 线程默认 2；
> - 0.13.6：入站连接/流上限、超长 UDP 报文卡顿、DNS 应答校验、HTTP 头注入、nofile 软上限；
> - 0.13.7：UDP 已建流内联发送、DNS 内部 ID 随机化、自环端口拒绝、mixed 握手超时、
>   域名长度校验、Brutal ACK 率时间基准、DNS 查询并发上限。

## 1. UDP 数据面第二阶段：recvmmsg/sendmmsg 批处理

**现状**：第一阶段的"内联发送"已完成——已建流不再走 mpsc + 每流发送任务，收包循环直接
`try_send`。实测 100k 包、2 worker：**13.5µs/包 → 12.2µs/包（CPU 约 -9%）**，pps 116–128k → 126–129k。
剩余成本主要是每包 4 次 syscall（2 recv + 2 send）+ 2 次任务唤醒（收包循环、出站收包任务）。

**做法**：`OrigDstSocket` 增加 `recvmmsg` 批量收包（一次取 N 个，连同 cmsg 原始目的地址），
出站回包侧用 `sendmmsg`；需要保证每包的打点/计数语义不变。预期再省 15~20%，达不到数量级变化。

**位置**：`src/net/mod.rs`（`recvmsg_orig_dst`/`OrigDstSocket`）、`src/inbound/tproxy.rs`
（`serve_udp` 的收包循环）、`src/outbound.rs`（direct 收包任务）。

**风险**：unsafe 的 cmsg/iovec 批处理容易写错；建议单开一轮并补边界单测。

**验证**：同机 netns + TPROXY 基准（`/tmp/ccbench/bench2.sh` 思路），对比 µs/包 与 pps。

## 2. 路由器真机复核（0.13.5 ~ 0.13.7 的默认值）

**现状**：worker 默认值、连接/流上限、超长报文行为、UDP 内联发送都来自 aarch64 8 核 VM，
iKuai（Cortex-A53）的核间代价与 fd 上限不同，需要真机确认。

**做法**：
1. 用 `CRASHCORE_WORKER_THREADS=1/2/4` 各跑一轮，对比 UDP 并发回显、单流吞吐、RSS、CPU；
2. 确认 `RLIMIT_NOFILE` 实际值（启动日志 `RLIMIT_NOFILE soft limit` 或 `/proc/PID/limits`），
   若硬上限只有 1024，按第 3 条让管理器抬到 4096；
3. 在 MTU 9000 的内网发一个大 UDP 包，确认不再拖慢其它 UDP 流量；
4. 并发多流 UDP（如 8 条）看新流表 + 负缓存是否正常回收。

**验证**：`tools/test-hy2.sh` 并发项 + 一次单流测速 + 大包注入 + 8 流并发。

## 3. 管理器侧抬高 `ulimit -n`

ShellCrash-Rs 的 `kernel-supervisor.sh` 拉起内核前没有 `ulimit -n`，内核继承的软上限常见是
1024（0.13.6 已尽量把软上限提到硬上限并告警）。建议管理器显式 `ulimit -n 4096`，
让 tproxy UDP 流表回到 3456。**位置**：ShellCrash-Rs 仓库，非本仓库。
