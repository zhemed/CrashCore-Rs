#!/bin/bash
# CrashCore-Rs 本地 TProxy 端到端测试（纯 netns，不依赖真机/生产环境）。
#
# 拓扑：
#   宿主机 ── wan0/wan1 ── [ccrouter: 跑 crashcore，做 tproxy] ── lan1/lan0 ── [cccli: 客户端]
#   源站在宿主机 10.98.0.100（TCP 8080 / UDP 8081），客户端 10.99.0.2 访问它，
#   流量必须在 ccrouter 被 TPROXY 截获后由 crashcore 转发。
#
# 用法：
#   tools/test-tproxy.sh            # 用 target/debug/crashcore（不存在会先 cargo build）
#   BIN=dist/crashcore tools/test-tproxy.sh
#
# 依赖：root 权限、iptables（含 xt_TPROXY）、iproute2、python3、curl。
set -uo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/target/debug/crashcore}
WORK=$(mktemp -d /tmp/crashcore-tproxy-test-XXXXXX)
CLI_NS=cccli
ROUTER_NS=ccrouter
PASS=0
FAIL=0

log() { printf '%s\n' "$*"; }
pass() { PASS=$((PASS + 1)); log "  PASS  $*"; }
fail() { FAIL=$((FAIL + 1)); log "  FAIL  $*"; }

cleanup() {
    set +e
    [ -n "${CORE_PID:-}" ] && kill "$CORE_PID" 2>/dev/null
    [ -n "${SERVER_PID:-}" ] && kill "$SERVER_PID" 2>/dev/null
    iptables -D FORWARD -s 10.98.0.0/24 -j ACCEPT 2>/dev/null
    iptables -D FORWARD -d 10.98.0.0/24 -j ACCEPT 2>/dev/null
    iptables -t nat -D POSTROUTING -s 10.98.0.0/24 -o "$WAN_IF" -j MASQUERADE 2>/dev/null
    ip addr del 10.98.0.100/32 dev lo 2>/dev/null
    ip netns del "$CLI_NS" 2>/dev/null
    ip netns del "$ROUTER_NS" 2>/dev/null
    ip link del wan0 2>/dev/null
    ip link del lan1 2>/dev/null
    rm -rf "$WORK"
}
trap cleanup EXIT INT TERM

if [ ! -x "$BIN" ]; then
    log "crashcore 不存在，先构建：$BIN"
    (cd "$ROOT" && cargo build) || exit 1
fi

if ! command -v ip >/dev/null || ! command -v iptables >/dev/null; then
    log "缺少 ip/iptables，无法运行 netns 测试"
    exit 1
fi

WAN_IF=$(ip route get 223.5.5.5 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -1)
if [ -z "$WAN_IF" ]; then
    log "无法确定默认出口网卡"
    exit 1
fi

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
ip addr add 10.98.0.100/32 dev lo
iptables -I FORWARD 1 -s 10.98.0.0/24 -j ACCEPT
iptables -I FORWARD 1 -d 10.98.0.0/24 -j ACCEPT
iptables -t nat -A POSTROUTING -s 10.98.0.0/24 -o "$WAN_IF" -j MASQUERADE
sysctl -q -w net.ipv4.ip_forward=1

log "== 安装 TPROXY / DNS 劫持规则（仅 ccrouter netns 内）=="
ip netns exec "$ROUTER_NS" ip rule add fwmark 7892 lookup 100
ip netns exec "$ROUTER_NS" ip route add local default dev lo table 100
# 8080/8081 是源站端口；DNS 53 走 REDIRECT 到 1053（与生产管理器一致）
ip netns exec "$ROUTER_NS" iptables -t mangle -A PREROUTING -i lan1 -p tcp -m multiport --dports 8080,8081,8082 -j TPROXY --on-port 7893 --tproxy-mark 7892
ip netns exec "$ROUTER_NS" iptables -t mangle -A PREROUTING -i lan1 -p udp -m multiport --dports 8080,8081,8082 -j TPROXY --on-port 7893 --tproxy-mark 7892
ip netns exec "$ROUTER_NS" iptables -t nat -A PREROUTING -i lan1 -p udp --dport 53 -j REDIRECT --to-ports 1053
ip netns exec "$ROUTER_NS" iptables -t nat -A PREROUTING -i lan1 -p tcp --dport 53 -j REDIRECT --to-ports 1053

log "== 生成测试配置 =="
mkdir -p "$WORK/jsons"
cat > "$WORK/jsons/config.json" <<'EOF'
{
  "log": { "level": "debug", "timestamp": true },
  "inbounds": [
    { "type": "tproxy", "tag": "tproxy-in", "listen": "0.0.0.0", "listen_port": 7893 },
    { "type": "direct", "tag": "dns-in", "listen": "0.0.0.0", "listen_port": 1053 },
    { "type": "mixed", "tag": "mixed-in", "listen": "0.0.0.0", "listen_port": 7890,
      "users": [{"username": "u1", "password": "p1"}] }
  ],
  "outbounds": [
    { "type": "direct", "tag": "DIRECT" },
    { "type": "block", "tag": "REJECT" }
  ],
  "route": {
    "default_mark": 7894,
    "final": "DIRECT",
    "rules": [
      { "inbound": ["dns-in"], "action": "hijack-dns" },
      { "ip_cidr": ["10.98.0.100/32"], "port": 8082, "action": "reject" }
    ]
  },
  "dns": {
    "servers": [
      { "tag": "dns_direct", "type": "udp", "server": "223.5.5.5", "server_port": 53, "routing_mark": 7894 }
    ],
    "final": "dns_direct",
    "strategy": "ipv4_only"
  }
}
EOF

cat > "$WORK/servers.py" <<'EOF'
import socket, threading

BIND = "10.98.0.100"
BIG = b"x" * (1024 * 1024)

def handle(c):
    try:
        data = c.recv(4096)
        body = BIG if b"big" in data else b"hello-from-origin-server\n"
        resp = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body)
        c.sendall(resp)
    finally:
        c.close()

def tcp_server():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((BIND, 8080)); s.listen(64)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()

def udp_server():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((BIND, 8081))
    while True:
        data, a = s.recvfrom(65535)
        s.sendto(b"udp-echo:" + data, a)

threading.Thread(target=tcp_server, daemon=True).start()
udp_server()
EOF

log "== 启动源站与内核 =="
python3 "$WORK/servers.py" > "$WORK/servers.log" 2>&1 &
SERVER_PID=$!
ip netns exec "$ROUTER_NS" "$BIN" run -C "$WORK/jsons" > "$WORK/crashcore.log" 2>&1 &
CORE_PID=$!
sleep 1.5
if ! kill -0 "$CORE_PID" 2>/dev/null; then
    log "内核启动失败："
    cat "$WORK/crashcore.log"
    exit 1
fi

log "== 测试 =="

# 1. TCP 透明代理
if ip netns exec "$CLI_NS" curl -s -m 10 http://10.98.0.100:8080/ | grep -q "hello-from-origin-server"; then
    pass "tproxy TCP：客户端请求被内核截获并转发"
else
    fail "tproxy TCP"
fi

# 2. 1MB 大响应（验证双向 copy 正确）
if [ "$(ip netns exec "$CLI_NS" curl -s -m 30 http://10.98.0.100:8080/big | wc -c)" = "1048576" ]; then
    pass "tproxy TCP：1MB 响应完整"
else
    fail "tproxy TCP 大响应"
fi

# 3. UDP 透明代理（同一流 50 个包）
UDP_RESULT=$(ip netns exec "$CLI_NS" python3 - <<'EOF'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
ok = 0
for i in range(50):
    payload = (b"%04d" % i) + b"y" * 1200
    try:
        s.sendto(payload, ("10.98.0.100", 8081))
        data, _ = s.recvfrom(65535)
        if data == b"udp-echo:" + payload:
            ok += 1
    except socket.timeout:
        pass
print(ok)
EOF
)
if [ "$UDP_RESULT" = "50" ]; then
    pass "tproxy UDP：同一流 50/50 包收发"
else
    fail "tproxy UDP（成功 $UDP_RESULT/50）"
fi

# 4. DNS 劫持（UDP，经 dns-in → hijack-dns → UDP 上游）
DNS_RESULT=$(ip netns exec "$CLI_NS" python3 - <<'EOF'
import socket
q = b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00' + b'\x07example\x03com\x00' + b'\x00\x01\x00\x01'
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(6)
try:
    s.sendto(q, ("10.98.0.100", 53))
    data, _ = s.recvfrom(4096)
    print("ok" if len(data) > 12 and (data[3] & 0x0f) == 0 else "bad")
except socket.timeout:
    print("timeout")
EOF
)
if [ "$DNS_RESULT" = "ok" ]; then
    pass "DNS 劫持：dns-in + hijack-dns + UDP 上游"
else
    fail "DNS 劫持（$DNS_RESULT）"
fi

# 4b. DNS 劫持（TCP，经 dns-in → hijack-dns）
DNS_TCP_RESULT=$(ip netns exec "$CLI_NS" python3 - <<'EOF'
import socket, struct
q = b'\x12\x35\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00' + b'\x07example\x03com\x00' + b'\x00\x01\x00\x01'
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM); s.settimeout(6)
try:
    s.connect(("10.98.0.100", 53))
    s.sendall(struct.pack("!H", len(q)) + q)
    head = s.recv(2)
    length = struct.unpack("!H", head)[0]
    data = b""
    while len(data) < length:
        chunk = s.recv(length - len(data))
        if not chunk:
            break
        data += chunk
    print("ok" if len(data) >= 12 and (data[3] & 0x0f) == 0 else "bad")
except Exception:
    print("timeout")
EOF
)
if [ "$DNS_TCP_RESULT" = "ok" ]; then
    pass "DNS 劫持：TCP 查询（dns-in TCP + hijack-dns）"
else
    fail "DNS 劫持（TCP，$DNS_TCP_RESULT）"
fi

# 5. SOCKS5（带认证）
if ip netns exec "$CLI_NS" curl -s -m 10 --socks5 u1:p1@10.99.0.1:7890 http://10.98.0.100:8080/ | grep -q "hello-from-origin-server"; then
    pass "mixed 入站：SOCKS5 认证 + CONNECT"
else
    fail "SOCKS5 CONNECT"
fi

# 6. SOCKS5 错误密码必须失败
if ip netns exec "$CLI_NS" curl -s -m 5 -o /dev/null --socks5 u1:bad@10.99.0.1:7890 http://10.98.0.100:8080/ 2>/dev/null; then
    fail "SOCKS5 错误密码未被拒绝"
else
    pass "mixed 入站：SOCKS5 错误密码被拒绝"
fi

# 7. block 出站（route 规则 reject 到 8082）
if ip netns exec "$CLI_NS" curl -s -m 5 -o /dev/null http://10.98.0.100:8082/ 2>/dev/null; then
    fail "block 出站未拦截"
else
    pass "block 出站：route reject 生效"
fi

# 8. 内核日志里必须有真实截获记录（防止测试假阳性：直连绕过）
if grep -q "inbound connection from 10.99.0.2" "$WORK/crashcore.log" \
    && grep -q "outbound\[DIRECT\] udp flow" "$WORK/crashcore.log" \
    && grep -q "hijack-dns" "$WORK/crashcore.log"; then
    pass "日志确认流量经过内核（非直连绕过）"
else
    fail "日志未确认流量经过内核"
fi

log ""
log "== 结果：PASS=$PASS FAIL=$FAIL =="
[ "$FAIL" -eq 0 ]
