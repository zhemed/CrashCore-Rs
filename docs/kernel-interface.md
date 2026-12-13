# 内核接口契约（供 SC / 管理器适配）

本文档面向负责 ShellCrash-Rs（下文简称 SC）等管理器的同学，说明 CrashCore-Rs（Rust 内核，
下文简称内核）对外暴露的接口与版本约定。

> **2026-12-04 起内核只报告自身版本**（见第 5 节）：0.8.0 起不再输出 sing-box 兼容版本号，
> 管理器需 ShellCrash-Rs 2.2.0+。`1.13.18` 仅作为**配置格式参考版本**保留在文档/测试里，
> 不再出现在任何版本输出中。

- 内核仓库：<https://github.com/zhemed/CrashCore-Rs>（当前 tag `v0.13.9`）
- 管理器参考实现：<https://github.com/zhemed/ShellCrash-Rs>（2.2.x，本文以 2.2.0 的契约为准，
  当前 2.2.18）
- 内核版本：`0.13.9`；配置格式参考：sing-box `1.13.18` 子集（仅文档语义，不对外输出）

## 1. 版本号说明

| 版本号 | 含义 | 出现位置 |
|---|---|---|
| `0.13.9` | **内核自身版本**（CrashCore-Rs），唯一对外版本号 | `CrashCore version` 首行 `CrashCore-Rs version 0.13.9`、第二行 `Environment: rust kernel 0.13.9 …`；`-h` 首行含 `Rust kernel`；SC 配置里的 `core_v` |
| `2.2.0`+ | **SC 管理器版本**，与内核版本无关（当前 2.2.18） | SC 二进制 `crash -v`、`$CRASHDIR/version`、仓库 `version` 文件 |
| `1.13.18` | 仅作为**配置格式参考**（字段/语义对齐的上游版本），**不输出、不比较** | 文档、测试样本、代码注释 |

## 2. CLI 契约（必须保持稳定）

内核是单二进制，兼容 sing-box 的命令行形态：

```
CrashCore run    [-D <BINDIR>] [-C <jsons目录>] | [-c <配置文件>]
CrashCore check  [-D <BINDIR>] [-C <jsons目录>] | [-c <配置文件>]
CrashCore format [-c <配置文件>]
CrashCore version
CrashCore -h / --help
```

- `-D/--directory`：先 `chdir` 到该目录（相对路径与规则集路径的基准）。SC 传 `$BINDIR`。
- `-C/--config-directory`：加载目录下所有 `*.json` 并按 sing-box 规则合并（SC 的启动目录）。
- `-c/--config`：加载单个配置文件。
- `check`：校验失败时退出码非 0，**错误文本打印到 stderr**，包含具体字段/原因（SC 可原样展示）。
- `run`：前台运行，日志写 stderr（SC 负责重定向）。收到 SIGTERM/SIGINT 会打印
  `received SIGTERM, shutting down` 后正常退出（退出码 0）。
- 退出码：0 正常；1 参数/配置/校验错误；内核崩溃时由信号决定（如 139=SIGSEGV）。

### 2.1 SC 2.2.0+ 依赖的输出格式

- `version` 首行 `CrashCore-Rs version <ver>`，第二行 `Environment: rust kernel <ver> <target>`；
  SC 从 `rust kernel` 行取版本填 `core_v`、做更新比较、生成 `CrashCore-Rs/<ver>` User-Agent；
- `-h` 输出里含 `Rust kernel` 字样，SC 用它区分"Rust 内核 vs 官方 Go 内核"
  （不同内核生成的配置不同，见第 3 节）；
- 兼容：SC 2.2.0 遇到旧版内核（0.7.x，首行 `sing-box version <ver>`）或官方 sing-box 时，
  仍可回退取第三字段，便于回滚/过渡。

## 3. 配置子集与"必须由 SC 保证的写法"

内核只接受 sing-box 配置的一个子集，**校验是严格的**（不支持的字段/取值会直接报错，
避免启动时才失败）。SC 装配配置时必须按下面的写法生成：

| 配置块 | 支持范围 | SC 侧注意事项 |
|---|---|---|
| 入站 | `tproxy`（TCP+UDP）、`direct`（DNS 劫持口）、`mixed`（HTTP 代理 + SOCKS5：HTTP CONNECT/普通 HTTP 转发、SOCKS5 CONNECT/UDP ASSOCIATE） | `listen` 必须是 `0.0.0.0`（**IPv4-only，不接受 `::`**）；`users` 对 HTTP Basic 与 SOCKS5 用户名密码都生效 |
| 出站 | `hysteria2`、`direct`、`block`、`selector` | `hysteria2` 必须 `tls.enabled=true`；`server` 可域名（用 `domain_resolver` 解析） |
| DNS 服务器 | `udp`、`tcp`、`tls`(DoT)、`https`(DoH)、`hosts`、`fakeip` | `udp` 的 `server` 必须是 IP；DoT/DoH 的 `server` 可域名，用 `domain_resolver` 解析；`hosts` 支持 `path`/`predefined` |
| DNS 策略 | `ipv4_only`（推荐）/`prefer_ipv4` | IPv4-only 内核建议 `ipv4_only`；AAAA 查询返回空 |
| fakeip | `inet4_range`；可选 `cache_capacity`（映射上限，0=默认 16384，FIFO 淘汰） | **不要写 `inet6_range`**（内核会忽略，但没必要） |
| DNS 规则 | `domain`/`domain_suffix`/`domain_keyword`/`domain_regex`/`query_type`/`rule_set`/`inbound`/`ip_accept_any`/`rewrite_ttl`/`strategy`/`disable_cache`/`server`/`action` | 规则里的 `rewrite_ttl` 会生效（生产 fakeip 规则用 `rewrite_ttl:1`，避免客户端缓存旧 fake IP） |
| DNS detour | 不支持（忽略 `detour`，只记 debug，直连查询） | SC 若想 DNS 走代理，目前做不到；fakeip 模式下 A/AAAA 基本不走 upstream，影响小 |
| 路由规则 | `inbound`/`domain`/`domain_suffix`/`domain_keyword`/`domain_regex`/`ip_cidr`/`rule_set`/`protocol`/`sniffer`/`port`/`network` + action `hijack-dns`/`sniff`/`route`/`reject` | `rule_set` 只支持**本地 binary .srs**，不支持 remote URL；`sniff` 对 TCP 嗅 TLS/HTTP、对 UDP 嗅 QUIC（`sniffer: ["quic"]` 或默认） |
| 其他 | `log`、`route.final`/`default_mark`/`default_domain_resolver`、`certificate`（接受但不读取，内核用内置 webpki 根） | 未知顶层字段会被忽略；未知枚举值会报错 |

**参考写法**：SC 2.1.2 起 `src/singbox/modify.rs` 里 `build_inbounds` / `build_dns` /
`build_rule_set` 的 `crashcore` 分支就是按本内核要求生成的，可以直接照抄字段。

## 4. 内核运行时行为（SC 可选择使用）

- **日志**：全部写 stderr，格式 `+0000 2026-12-04 05:30:00 LEVEL message`；
  SC 负责重定向到 `$TMPDIR/CrashCore.log`（追加写，每次启动可用
  `CrashCore-Rs <版本> starting` 行区分实例）。
- **内核守护（可选）**：SC 2.1.2 起用 `kernel-supervisor.sh` 守护内核：
  记录每次退出的退出码/信号到 `$TMPDIR/CrashCore-exit.log`，异常退出 3 秒自动重启，
  管理器 stop 时写 `$TMPDIR/.kernel-stop` 让守护进程退出。SC 新版若自己实现守护，
  保留"退出码/信号落盘 + 自动重启"即可。
- **崩溃诊断**：内核 0.7.2 起支持：
  - 通过环境变量 `CRASHCORE_CRASH_LOG` 指定崩溃日志路径（默认
    `/tmp/ShellCrash/CrashCore-crash.log`）；
  - 致命信号会写崩溃日志 + 按原信号终止（配合 core dump）；
  - 启动时自动把 `RLIMIT_CORE` 提到硬上限、打开 `/proc/sys/debug/exception-trace`；
  - 每 10 分钟输出 `health: rss=… threads=… fds=…` 健康日志。
  - 建议 SC 启动内核时设置 `ulimit -c unlimited` 并传 `CRASHCORE_CRASH_LOG`，
    这样出问题能拿到 `/tmp/coredump/CrashCore` + 崩溃日志（core 需与内核版本匹配，
    仓库 tag `v0.13.9` 提供对应二进制）。
- **并发度（0.13.5 起）**：`CRASHCORE_WORKER_THREADS` 控制 tokio worker 线程数，默认
  `min(CPU 核数 - 1, 2)`；路由器上默认值比"线程数 = 核数"省约一半 UDP 转发 CPU，吞吐不变。
  大机器可显式调高。

## 5. 版本号方案（已定）

曾评估两种方案：一是内核保留 `sing-box version 1.13.18` 首行、SC 侧改读第二行；二是内核直接报告
自身版本、SC 同步切换。最终采用第二种（内核 0.8.0 / SC 2.2.0 起生效），当前输出：

```
$ CrashCore version
CrashCore-Rs version 0.13.9

Environment: rust kernel 0.13.9 aarch64-linux
Tags: with_hysteria2,with_tproxy,with_fakeip,with_srs,with_sniff
CGO: disabled
```

- `-h` 首行：`CrashCore-Rs (Rust kernel) — 兼容 sing-box 配置子集的内核`（保留 `Rust kernel` 标识；
  SC 的 `-h` 校验接受 `sing-box` 或 `rust kernel` 之一，见其 `core.rs`）；
- 启动日志：`CrashCore-Rs 0.13.9 starting, N inbound(s), M outbound(s)`；
- 旧 SC（≤2.1.2）读不到第三个字段 → `core_v` 为空、更新菜单显示"未知"，服务启停不受影响；
  且旧 SC 的 `-h` 校验要求 `sing-box` 字样，新内核下会拒装——因此**必须 SC 先升级到 2.2.0，
  再更新内核**（SC 2.2.0 同时兼容新旧内核）；
- 官方 sing-box 工具链不再识别该内核，回滚到官方内核时走 SC 2.2.0 的 `singbox` 兼容分支。

## 6. 自测与验收

```sh
# 单元测试
cargo test                                  # 120 项单测（另有 tests/parser_fuzz.rs 2 项、tests/parser_mutation.rs 1 项）
# 端到端（需 root / iptables / netns）
tools/test-tproxy.sh                        # 9 项：TProxy TCP+UDP、SO_MARK、透明写回
tools/test-dns.sh                           # 12 项：fakeip/hosts/.srs/缓存/reverse_mapping 等
tools/test-sniff.sh                         # 10 项：TLS SNI / HTTP Host
tools/test-mixed.sh                         # 17 项：HTTP CONNECT/普通 HTTP、SOCKS5 CONNECT/UDP ASSOCIATE、认证
tools/test-quic-sniff.sh                    # 5 项：QUIC SNI（多包 ClientHello）/陈旧 fake-ip 覆盖/非 QUIC 转发
SB_BIN=/path/to/sing-box tools/test-hy2.sh  # 10 项：hysteria2 TCP/UDP/分片/重连
```

生产参考：iKuai arm64（192.168.1.1）上以 `CrashCore run -D /usr/share/ShellCrash
-C /tmp/ShellCrash/jsons` 运行，RSS 约 5 MB、线程 3，CN 直连/hysteria2/DoH/SOCKS5/UDP
均已在真机验证。

## 7. 已知边界（适配时不要踩）

- IPv4-only：不监听 IPv6、不返回 AAAA；SC 生成 `listen: "::"`、`prefer_ipv4` +
  `inet6_range`、`remote` 规则集会直接校验失败/行为不符（这正是 SC 2.1.2 里
  `core_flavor` 自动探测要处理的事）；
- `mixed` 入站（0.9.0 起）：HTTP 代理每条连接只处理一个请求（带 `Connection: close`），
  SOCKS5 UDP ASSOCIATE 不支持 FRAG 分片、只接受同 IP 客户端；
- 出站只有 `hysteria2` 一种代理协议（不支持 ss/vmess/trojan 等）；
- hysteria2 不做 salamander 混淆与端口跳跃；0-RTT 在 0.13.10 移除（服务端默认不接受早数据，尝试只会被拒后回退），
  未开启则回落完整握手；
- DNS 服务器 `detour`（经代理查询）不支持；`tls`/`https` 证书校验走内置 webpki 根，
  可用 `tls.insecure` 关闭。
