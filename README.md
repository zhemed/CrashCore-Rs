# CrashCore-Rs

sing-box 兼容内核的 **Rust 重写（子集）**，目标是替换 iKuai arm64 路由器上的官方 Go 内核，
由 [ShellCrash-Rs](https://github.com/zhemed/ShellCrash-Rs) 安装与管理。

> 上游行为参照 [SagerNet/sing-box](https://github.com/SagerNet/sing-box) **v1.13.18**（GPL-3.0）。
> 本项目只实现 ShellCrash-Rs 实际需要的那部分配置子集，不是 sing-box 的完整替代品。

## 范围

| 模块 | 实现 |
|---|---|
| 入站 | `tproxy`（TCP + UDP，IPv4，原始目的地址 / `SO_MARK` / UDP 透明写回）、`direct`（DNS 劫持口，TCP+UDP）、`mixed`（SOCKS5 CONNECT，可选用户名密码） |
| 出站 | `hysteria2`（M5：QUIC/h3 鉴权/TLS/TCP 流转发/UDP datagram/Brutal/salamander/端口跳跃）、`direct`、`block`、`selector` |
| DNS | UDP 上游、`fakeip`、`hosts`、`domain`/`domain_suffix`/`domain_regex`、本地 `.srs` 规则集、`reverse_mapping` |
| 路由 | `hijack-dns`、`sniff`、`route`/`reject` 动作、`final`（CN 分流由 iptables ipset 负责，内核不参与） |
| 平台 | IPv4-only、musl 静态、aarch64（iKuai） |

完整清单与难度评估见 [docs/scope.md](docs/scope.md)。

## 当前状态

| 里程碑 | 内容 | 状态 |
|---|---|---|
| M1 | CLI（`-h`/`version`/`format`/`check`/`run`）、多文件配置合并、日志、校验 | ✅ 完成 |
| M2 | TProxy TCP + UDP（`IP_TRANSPARENT`/`IP_RECVORIGDSTADDR`/cmsg/透明写回）、`SO_MARK`、DNS 劫持口、SOCKS5 CONNECT、路由与 direct/block/selector 出站 | ✅ 完成 |
| M3 | DNS 引擎（fakeip / hosts / 域名规则 / `.srs` / reverse_mapping / 缓存） | 🚧 下一步 |
| M4 | sniff（TLS SNI / HTTP Host） | ⬜ |
| M5 | hysteria2（QUIC + h3 鉴权 → UDP → Brutal/混淆/端口跳跃） | ⬜ |
| M6 | 路由器真机联调、性能与内存 | ⬜ |

M2 已在本地 netns（`tools/test-tproxy.sh`，9 项全过）与 iKuai arm64 真机上验证：
TCP / UDP 透明转发、TCP + UDP DNS 劫持、SOCKS5 认证、block 出站均正常，
arm64 静态产物 1.8 MB（Go 版 61.6 MB）。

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
| `CrashCore -h` | 输出必须包含 `sing-box` 字样 |
| `CrashCore version` | 首行第 3 个字段为版本号，这里固定输出 `1.13.18`（与上游发行版一致，避免管理器误判需要更新） |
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
src/router.rs              路由规则匹配与动作分发
src/outbound.rs            出站：direct / block / selector（hysteria2 占位）
src/net/mod.rs             底层 socket：TProxy / cmsg 原始目的地址 / SO_MARK / 透明写回
src/inbound/tproxy.rs      tproxy 入站（TCP + UDP 流表）
src/inbound/direct.rs      direct 入站（DNS 劫持口）
src/inbound/mixed.rs       mixed 入站（SOCKS5 CONNECT）
src/dns.rs                 DNS 转发（M2 最小闭环，M3 扩展 fakeip 等）
tools/build.sh             本地交叉编译
tools/pack.sh              运行包打包
tools/test-tproxy.sh       netns 端到端测试
docs/scope.md              功能清单、难度评估、里程碑
```

## 已知边界（M2 阶段）

- IPv4-only；IPv6 监听/策略直接报错（管理器侧需同步改 `listen: 0.0.0.0`）。
- UDP TProxy 暂不处理 IP 分片（IPv4 大包分片）；QUIC/游戏等正常大小的 UDP 包不受影响。
- `sniff` 动作目前只表示「继续匹配」，M4 才真正解析 TLS SNI / HTTP Host。
- hysteria2 出站是占位实现：配置能加载，路由到它会返回明确错误，M5 落地。
- 远程 `rule_set`（remote + url）不支持，需管理器改为本地 `.srs`。
- DNS 阶段 M2 只支持 UDP 上游直通（选第一个 `type: udp` 服务器）；M3 补齐规则/fakeip/hosts。

## 许可证

GPL-3.0-only。本项目移植/参照了 sing-box（GPL-3.0）与 sing-quic 的实现，衍生作品必须同样以 GPL 发布。
