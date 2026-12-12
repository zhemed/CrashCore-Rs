#!/bin/bash
# CrashCore-Rs hysteria2 端到端测试（netns + 本地 sing-box 服务端，不依赖公网）。
#
# 覆盖：QUIC/TLS(ALPN h3)/h3 鉴权、TCP 流转发（小包 + 1MB 完整性）、
#       UDP datagram（小包、1200/3000/4000 字节分片与重组、多流并发）、
#       远端不可达错误帧、断线重连（失效连接丢弃后重新握手）。
#
# 依赖：root、iptables(TPROXY)、python3、curl、openssl、sing-box 官方二进制。
#   默认在 /tmp/sbpkg/sing-box-1.13.18-linux-amd64/sing-box 找，或设置：
#   SB_BIN=/path/to/sing-box tools/test-hy2.sh
set -uo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/target/debug/crashcore}
SB_BIN=${SB_BIN:-/tmp/sbpkg/sing-box-1.13.18-linux-amd64/sing-box}
WORK=$(mktemp -d /tmp/crashcore-hy2-test-XXXXXX)
CLI_NS=cccli
ROUTER_NS=ccrouter
PASS=0
FAIL=0
# 供 cleanup 使用；未确定前为空，避免 set -u 下 trap 报错
WAN_IF=""

log() { printf '%s\n' "$*"; }
pass() { PASS=$((PASS + 1)); log "  PASS  $*"; }
fail() { FAIL=$((FAIL + 1)); log "  FAIL  $*"; }

cleanup() {
    set +e
    [ -n "${CORE_PID:-}" ] && kill "$CORE_PID" 2>/dev/null
    [ -n "${SB_PID:-}" ] && kill "$SB_PID" 2>/dev/null
    [ -n "${SERVER_PID:-}" ] && kill "$SERVER_PID" 2>/dev/null
    iptables -D FORWARD -s 10.98.0.0/24 -j ACCEPT 2>/dev/null
    iptables -D FORWARD -d 10.98.0.0/24 -j ACCEPT 2>/dev/null
    [ -n "$WAN_IF" ] && iptables -t nat -D POSTROUTING -s 10.98.0.0/24 -o "$WAN_IF" -j MASQUERADE 2>/dev/null
    ip netns del "$CLI_NS" 2>/dev/null
    ip netns del "$ROUTER_NS" 2>/dev/null
    ip link del wan0 2>/dev/null
    ip link del lan1 2>/dev/null
    if [ -n "${KEEP:-}" ]; then
        echo "保留测试现场：$WORK"
    else
        rm -rf "$WORK"
    fi
}
trap cleanup EXIT INT TERM

if [ ! -x "$BIN" ]; then
    log "crashcore 不存在，先构建：$BIN"
    (cd "$ROOT" && cargo build) || exit 1
fi
if [ ! -x "$SB_BIN" ]; then
    log "找不到 sing-box 服务端二进制：$SB_BIN"
    log "可设置 SB_BIN=/path/to/sing-box；或从 GitHub release v1.13.18 下载 linux-amd64 包解压到 /tmp/sbpkg/"
    exit 1
fi
WAN_IF=$(ip route get 223.5.5.5 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -1)
[ -n "$WAN_IF" ] || { log "无法确定默认出口网卡"; exit 1; }

log "== 建立测试拓扑 =="
cleanup >/dev/null 2>&1
ip netns add "$CLI_NS"
ip netns add "$ROUTER_NS"
ip link add wan0 type veth peer name wan1
ip link set wan1 netns "$ROUTER_NS"
ip link add lan1 type veth peer name lan0
ip link set lan1 netns "$ROUTER_NS"
ip link set lan0 netns "$CLI_NS"
ip addr add 10.98.0.1/24 dev wan0
ip link set wan0 up
ip -n "$ROUTER_NS" addr add 10.98.0.2/24 dev wan1
ip -n "$ROUTER_NS" link set wan1 up
ip -n "$ROUTER_NS" addr add 10.99.0.1/24 dev lan1
ip -n "$ROUTER_NS" link set lan1 up
ip -n "$ROUTER_NS" link set lo up
ip -n "$CLI_NS" addr add 10.99.0.2/24 dev lan0
ip -n "$CLI_NS" link set lan0 up
ip -n "$CLI_NS" link set lo up
ip -n "$ROUTER_NS" route add default via 10.98.0.1
ip -n "$CLI_NS" route add default via 10.99.0.1
iptables -I FORWARD 1 -s 10.98.0.0/24 -j ACCEPT
iptables -I FORWARD 1 -d 10.98.0.0/24 -j ACCEPT
iptables -t nat -A POSTROUTING -s 10.98.0.0/24 -o "$WAN_IF" -j MASQUERADE
sysctl -q -w net.ipv4.ip_forward=1

log "== 启动本地 sing-box hysteria2 服务端 =="
mkdir -p "$WORK/server"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/server/key.pem" -out "$WORK/server/cert.pem" \
    -days 1 -subj "/CN=hy2.test" >/dev/null 2>&1 || { log "生成自签证书失败"; exit 1; }
cat > "$WORK/server/config.json" <<EOF
{
  "log": { "level": "debug", "timestamp": true },
  "inbounds": [
    {
      "type": "hysteria2",
      "tag": "hy2-in",
      "listen": "10.98.0.1",
      "listen_port": 24443,
      "users": [ { "password": "test-pass-123" } ],
      "ignore_client_bandwidth": false,
      "tls": {
        "enabled": true,
        "alpn": [ "h3" ],
        "certificate_path": "$WORK/server/cert.pem",
        "key_path": "$WORK/server/key.pem"
      }
    }
  ],
  "outbounds": [ { "type": "direct", "tag": "direct" } ],
  "route": { "final": "direct" }
}
EOF
"$SB_BIN" run -c "$WORK/server/config.json" > "$WORK/server/server.log" 2>&1 &
SB_PID=$!
sleep 1.2
if ! kill -0 "$SB_PID" 2>/dev/null; then
    log "sing-box 服务端启动失败："
    cat "$WORK/server/server.log"
    exit 1
fi

log "== 启动源站（TCP 18080 / UDP 18081） =="
cat > "$WORK/servers.py" <<'PYEOF'
import socket, threading, sys, hashlib

BODY = bytes((i * 37 + 11) % 256 for i in range(1024 * 1024))

def http_handle(c):
    try:
        data = c.recv(4096)
        if b"/big" in data:
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(BODY) + BODY)
        else:
            body = b"hy2-ok\n"
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body))
    finally:
        c.close()

def tcp_server():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("10.98.0.1", 18080)); s.listen(64)
    while True:
        c, _ = s.accept()
        threading.Thread(target=http_handle, args=(c,), daemon=True).start()

def udp_echo():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("10.98.0.1", 18081))
    while True:
        data, a = s.recvfrom(65535)
        s.sendto(data, a)

print("sha256", hashlib.sha256(BODY).hexdigest(), flush=True)
threading.Thread(target=tcp_server, daemon=True).start()
udp_echo()
PYEOF
python3 "$WORK/servers.py" > "$WORK/servers.log" 2>&1 &
SERVER_PID=$!
sleep 0.6
EXPECTED_SHA=$(awk '{print $2}' "$WORK/servers.log")
log "1MB 期望 sha256：$EXPECTED_SHA"

log "== 安装 TPROXY 规则（仅 ccrouter netns） =="
ip netns exec "$ROUTER_NS" ip rule add fwmark 7892 lookup 100
ip netns exec "$ROUTER_NS" ip route add local default dev lo table 100
ip netns exec "$ROUTER_NS" iptables -t mangle -A PREROUTING -i lan1 -p tcp -m multiport --dports 9,18080 -j TPROXY --on-port 17893 --tproxy-mark 7892
ip netns exec "$ROUTER_NS" iptables -t mangle -A PREROUTING -i lan1 -p udp -m multiport --dports 18081 -j TPROXY --on-port 17893 --tproxy-mark 7892

log "== 生成 crashcore 配置 =="
mkdir -p "$WORK/jsons"
cat > "$WORK/jsons/config.json" <<EOF
{
  "log": { "level": "debug", "timestamp": true },
  "inbounds": [
    { "type": "tproxy", "tag": "tproxy-in", "listen": "0.0.0.0", "listen_port": 17893 }
  ],
  "outbounds": [
    { "type": "selector", "tag": "proxy", "outbounds": ["node"] },
    { "type": "hysteria2", "tag": "node", "server": "10.98.0.1", "server_port": 24443,
      "password": "test-pass-123", "up_mbps": 100, "down_mbps": 100,
      "tls": { "enabled": true, "server_name": "hy2.test", "insecure": true, "alpn": "h3" } },
    { "type": "direct", "tag": "DIRECT" }
  ],
  "route": { "final": "proxy" }
}
EOF
ip netns exec "$ROUTER_NS" "$BIN" run -C "$WORK/jsons" > "$WORK/crashcore.log" 2>&1 &
CORE_PID=$!
sleep 1.2
if ! kill -0 "$CORE_PID" 2>/dev/null; then
    log "crashcore 启动失败："
    cat "$WORK/crashcore.log"
    exit 1
fi

log "== 测试 =="

# 1. TCP 小包
TCP_SMALL=$(ip netns exec "$CLI_NS" curl -s -m 15 http://10.98.0.1:18080/ 2>/dev/null)
if [ "$TCP_SMALL" = "hy2-ok" ]; then
    pass "hysteria2 TCP：小包转发"
else
    fail "hysteria2 TCP 小包（$TCP_SMALL）"
fi

# 2. TCP 1MB 完整性
ip netns exec "$CLI_NS" curl -s -m 60 http://10.98.0.1:18080/big -o "$WORK/big.bin" 2>/dev/null
GOT_SHA=$(sha256sum "$WORK/big.bin" 2>/dev/null | awk '{print $1}')
if [ "$GOT_SHA" = "$EXPECTED_SHA" ]; then
    pass "hysteria2 TCP：1MB 数据 sha256 一致"
else
    fail "hysteria2 TCP 1MB（got=$GOT_SHA expected=$EXPECTED_SHA）"
fi

# UDP 辅助：发送 N 个指定长度数据报并校验回显
udp_echo_test() { # $1=名称 $2=payload长度 $3=包数
    local name="$1" size="$2" count="$3"
    local result
    result=$(ip netns exec "$CLI_NS" python3 - "$size" "$count" <<'EOF'
import socket, sys
size, count = int(sys.argv[1]), int(sys.argv[2])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(8)
ok = 0
for i in range(count):
    payload = bytes([i % 256]) * size
    try:
        s.sendto(payload, ("10.98.0.1", 18081))
        data, _ = s.recvfrom(65535)
        if data == payload:
            ok += 1
    except socket.timeout:
        pass
print(ok)
EOF
)
    if [ "$result" = "$count" ]; then
        pass "$name：$count/$count 包回显一致（$size 字节）"
    else
        fail "$name（$result/$count）"
    fi
}

udp_echo_test "hysteria2 UDP 小包（100B，20 包）" 100 20
udp_echo_test "hysteria2 UDP 分片（1200B，10 包）" 1200 10
udp_echo_test "hysteria2 UDP 分片（3000B，10 包）" 3000 10
udp_echo_test "hysteria2 UDP 分片（4000B，5 包）" 4000 5

# 多流并发
CONCURRENT=$(ip netns exec "$CLI_NS" python3 - <<'EOF'
import socket, threading
ok = 0
lock = threading.Lock()
def worker(index):
    global ok
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(8)
    payload = bytes([index]) * 1500
    try:
        s.sendto(payload, ("10.98.0.1", 18081))
        data, _ = s.recvfrom(65535)
        if data == payload:
            with lock:
                ok += 1
    except socket.timeout:
        pass
threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
[t.start() for t in threads]
[t.join() for t in threads]
print(ok)
EOF
)
if [ "$CONCURRENT" = "8" ]; then
    pass "hysteria2 UDP：8 条并发流全部回显"
else
    fail "hysteria2 UDP 并发（$CONCURRENT/8）"
fi

# 远端拒绝/不可达：服务端返回 TCP 响应错误时客户端应干净失败（不挂死）
REMOTE_OUT=$(ip netns exec "$CLI_NS" curl -s -m 10 -o /dev/null -w '%{http_code}' http://10.98.0.1:9/ 2>/dev/null; echo " rc=$?")
if grep -q "hysteria2 remote error" "$WORK/crashcore.log"; then
    pass "远端不可达：服务端错误帧被正确解析（$REMOTE_OUT）"
else
    fail "远端不可达错误处理（$REMOTE_OUT）"
fi

# 9) 断线重连：重启服务端后，客户端应丢弃失效的 QUIC 连接并重新握手
kill "$SB_PID" 2>/dev/null
sleep 0.3
"$SB_BIN" run -c "$WORK/server/config.json" >> "$WORK/server/server.log" 2>&1 &
SB_PID=$!
sleep 1
ip netns exec "$CLI_NS" curl -s -m 20 http://10.98.0.1:18080/reconnect-first >/dev/null 2>&1
sleep 1
RECONNECT_BODY=$(ip netns exec "$CLI_NS" curl -s -m 30 http://10.98.0.1:18080/reconnect 2>/dev/null)
AUTH_COUNT=$(grep -c "hysteria2: authenticated" "$WORK/crashcore.log")
if [ "$RECONNECT_BODY" = "hy2-ok" ] && [ "$AUTH_COUNT" -ge 2 ] \
    && grep -q "reconnecting" "$WORK/crashcore.log" \
    && grep -q "congestion control = brutal" "$WORK/crashcore.log"; then
    pass "断线重连：失效连接被丢弃、重新握手并恢复转发（Brutal 生效）"
else
    fail "断线重连（body=$RECONNECT_BODY auth=$AUTH_COUNT）"
fi

# 日志确认
if grep -q "hysteria2: authenticated" "$WORK/crashcore.log" \
    && grep -q "congestion control = brutal (rate=" "$WORK/crashcore.log" \
    && grep -q "tcp stream to 10.98.0.1:18080 opened" "$WORK/crashcore.log" \
    && grep -q "udp session .* opened to 10.98.0.1:18081" "$WORK/crashcore.log" \
    && grep -q "inbound connection to 10.98.0.1:18080" "$WORK/server/server.log"; then
    pass "日志确认鉴权 / TCP 流 / UDP 会话 / 服务端转发"
else
    fail "日志确认"
fi

log ""
log "== 结果：PASS=$PASS FAIL=$FAIL =="
[ "$FAIL" -eq 0 ]
