# 测速方法（固定流程，避免混用）

测速之前先明确两件事：**从哪条路径**、**源在哪**。不同组合测的东西不一样，数字不能直接比。

## 1. 两条路径

| 路径 | 命令 | 测的是什么 |
|---|---|---|
| **A. LAN 透明代理**（真实用户路径） | 在 LAN 客户端上：`curl -o /dev/null -w '%{size_download} %{time_total}' <url>` | tproxy 入口 + 隧道 + 线路，完整生产路径 |
| **B. 路由器本地 mixed** | 在路由器上：`curl -x http://127.0.0.1:7890 -o /dev/null -w '%{size_download} %{time_total}' <url>` | 绕过 tproxy，只测隧道 + 线路 |

A 和 B 都走同一条 hysteria2 隧道；区别只在入口。**对外报告用 A**，B 用于隔离 tproxy 问题。

## 2. 两个源

| 源 | URL | 特点 |
|---|---|---|
| **互联网源**（端到端） | `https://ash-speed.hetzner.com/1GB.bin`，用 `-r 0-524287999` 取 500MB | 包含 VPS→源站那段，最接近真实；但源站/路径有波动，晚高峰会偏低 |
| **VPS 本地源**（隧道隔离） | `http://107.148.156.73:8081/big.bin`（VPS 上 `python3 -m http.server` 提供） | 源就在 VPS 上，只测隧道+线路，稳定可复现；VPS 的 rx≈0，流量只算出方向 |

**对比配置/内核版本时用 VPS 本地源**（排除源站波动）；**报告"用户实际能跑多快"用互联网源**。

## 3. 标准流程

```sh
# 端到端，500MB，单流（在 LAN 客户端上跑）
curl -s -o /dev/null \
  -w 'bytes=%{size_download} time=%{time_total} MBps=%{speed_download}\n' \
  --max-time 180 -r 0-524287999 https://ash-speed.hetzner.com/1GB.bin

# 同时看 VPS 流量（两个方向都要记）
ssh vps 'awk "/ens7/{print \"rx=\"\$2\" tx=\"\$10}" /proc/net/dev'
```

- 跑 3 轮取平均，轮次之间至少隔 1 分钟；
- 必须记录**当时的线路状态**（时间段、家里是否在用网），否则跨时间的数字没有可比性；
- 对比 100/200 这类配置时，必须**交替**跑（A→B→A→B），不能"先测 A 再测 B"；
- 单流测完可以再测 6 并发，区分"单流上限"和"线路总能力"。

## 4. 指标口径

| 指标 | 含义 |
|---|---|
| MBps / Mbps | `size_download / time_total`，是**文件有效载荷**，不含协议开销 |
| VPS rx | 源站→VPS；VPS 本地源时≈0 是正常的 |
| VPS tx | VPS→路由器（隧道出口） |
| 有效载荷 ÷ VPS tx | 协议+重传开销，正常 1.05–1.10；到 1.25+ 说明 Brutal 超发导致大量重传 |

**流量估算**：互联网下载 500MB ≈ VPS 双向 1.1GB（2.1×）；VPS 本地源 ≈ 出方向 0.55GB（1.1×）。

## 5. 常见坑

1. **fake-ip 过期**：内核重启后 fake-ip 映射会变，测试脚本必须每次重新解析域名，不要缓存 IP；
2. **Range 不支持**：`python3 -m http.server` 会忽略 Range，VPS 本地源要固定文件大小（用 256MB 的 big.bin 直接整文件下载）；
3. **测速时源站在别处**：Hetzner 单流会受 VPS→Hetzner 的 TCP 影响，别把它的波动算到内核头上；
4. **路由器本地 curl 不走 tproxy**：因为 OUTPUT 链不经过 PREROUTING，这是正常的，不是"没走代理"；
5. **晚高峰**：同一配置白天/晚上能差 10%+，跨时段比较等于没测。

## 6. 解读

- 单流 ~93Mbps、VPS tx/payload ≈ 1.1：线路 100Mbps 基本吃满，差的是协议开销；
- 单流 ~93Mbps、VPS tx/payload ≥ 1.25：Brutal 超发、重传浪费，可尝试调低上报带宽；
- 100/100 与 200/200 平均接近：200 靠线路突发偶尔更高，但方差大；
- 单流上不去但 6 并发能上去：单流窗口/慢启动问题，不是线路；
- 全部上不去且 VPS tx 很低：隧道/服务端问题，查 hysteria2 连接状态。
