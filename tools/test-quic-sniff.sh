#!/bin/bash
# QUIC SNI 嗅探（tproxy UDP）端到端测试。
#
# 用官方 sing-box 测试向量（真实 Chrome/Chromium/Firefox/Safari 的 QUIC Initial 包）
# 走 netns + iptables TPROXY，覆盖：
# 1. ClientHello 跨多个 Initial 包 → 嗅探出 SNI → 按域名规则 reject；
# 2. 陈旧 fake-ip 目标（28.0.0.x，无域名映射）→ 用 SNI 覆盖成域名（从根上解决）；
# 3. 非 QUIC UDP 不被嗅探阻塞、正常转发；
# 4. 允许路径下 QUIC 数据报完整转发（echo 校验）。
set -uo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/target/debug/crashcore}
WORK=$(mktemp -d /tmp/crashcore-quic-test-XXXXXX)
CLI_NS=cccli
ROUTER_NS=ccrouter
PASS=0
FAIL=0
FIXTURES="$ROOT/tests/fixtures/quic"
WAN_IF=""

log() { printf '%s\n' "$*"; }
pass() { PASS=$((PASS + 1)); log "  PASS  $*"; }
fail() { FAIL=$((FAIL + 1)); log "  FAIL  $*"; }

cleanup() {
    set +e
    [ -n "${CORE_PID:-}" ] && kill "$CORE_PID" 2>/dev/null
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

[ -x "$BIN" ] || { log "crashcore 不存在，先构建：$BIN"; (cd "$ROOT" && cargo build) || exit 1; }
WAN_IF=$(ip route get 223.5.5.5 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -1)
[ -n "$WAN_IF" ] || { log "无法确定默认出口网卡"; exit 1; }

log "== 建立测试拓扑 =="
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
ip netns exec "$ROUTER_NS" ip rule add fwmark 7892 lookup 100
ip netns exec "$ROUTER_NS" ip route add local default dev lo table 100
ip netns exec "$ROUTER_NS" iptables -t mangle -A PREROUTING -i lan1 -p udp --dport 443 -j TPROXY --on-port 17893 --tproxy-mark 7892
ip netns exec "$ROUTER_NS" iptables -t mangle -A PREROUTING -i lan1 -p udp --dport 18082 -j TPROXY --on-port 17893 --tproxy-mark 7892

log "== 启动源站（UDP echo 10.98.0.1:18082） =="
python3 - <<'PYEOF' > "$WORK/server.log" 2>&1 &
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.98.0.1", 18082))
print("echo ready", flush=True)
while True:
    data, addr = s.recvfrom(65535)
    s.sendto(data, addr)
PYEOF
SERVER_PID=$!
sleep 0.5

cat > "$WORK/config-reject.json" <<EOF
{
  "log": { "level": "debug", "timestamp": true },
  "inbounds": [
    { "type": "tproxy", "tag": "tproxy-in", "listen": "0.0.0.0", "listen_port": 17893 }
  ],
  "outbounds": [ { "type": "direct", "tag": "DIRECT" } ],
  "route": {
    "rules": [
      { "action": "sniff", "timeout": "500ms" },
      { "domain": ["www.google.com", "google.com"], "action": "reject" }
    ],
    "final": "DIRECT"
  },
  "dns": { "servers": [ { "tag": "fakeip", "type": "fakeip", "inet4_range": "28.0.0.0/8" } ], "rules": [], "strategy": "ipv4_only" }
}
EOF
cat > "$WORK/config-direct.json" <<EOF
{
  "log": { "level": "debug", "timestamp": true },
  "inbounds": [
    { "type": "tproxy", "tag": "tproxy-in", "listen": "0.0.0.0", "listen_port": 17893 }
  ],
  "outbounds": [ { "type": "direct", "tag": "DIRECT" } ],
  "route": {
    "rules": [ { "action": "sniff", "timeout": "500ms" } ],
    "final": "DIRECT"
  },
  "dns": { "servers": [ { "tag": "fakeip", "type": "fakeip", "inet4_range": "28.0.0.0/8" } ], "rules": [], "strategy": "ipv4_only" }
}
EOF

cat > "$WORK/client.py" <<'PYEOF'
import socket, struct, sys, time

def read_hex(path):
    return bytes.fromhex(open(path).read().strip())

def send_packets(src_dir, names, dest, port, wait_echo=0, timeout=2.0):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    packets = [read_hex("%s/%s" % (src_dir, name)) for name in names]
    for packet in packets:
        sock.sendto(packet, (dest, port))
        time.sleep(0.15)
    if wait_echo == 0:
        sock.close()
        return 0
    received = []
    try:
        while len(received) < wait_echo:
            data, _ = sock.recvfrom(65535)
            received.append(data)
    except socket.timeout:
        pass
    sock.close()
    return received

if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "send":
        src_dir = sys.argv[2]
        dest = sys.argv[3]
        port = int(sys.argv[4])
        names = sys.argv[5:]
        send_packets(src_dir, names, dest, port)
        print("sent")
    elif cmd == "echo":
        src_dir = sys.argv[2]
        dest = sys.argv[3]
        port = int(sys.argv[4])
        count = int(sys.argv[5])
        names = sys.argv[6:]
        received = send_packets(src_dir, names, dest, port, wait_echo=count)
        expected = [read_hex("%s/%s" % (src_dir, name)) for name in names]
        if len(received) != count:
            print("echo count mismatch: got %d want %d" % (len(received), count))
            sys.exit(1)
        for index, (got, want) in enumerate(zip(received, expected)):
            if got != want:
                print("echo payload %d mismatch" % index)
                sys.exit(1)
        print("echo ok")
PYEOF

start_kernel() { # $1=config file $2=log file
    ip netns exec "$ROUTER_NS" "$BIN" run -c "$1" > "$2" 2>&1 &
    CORE_PID=$!
    sleep 0.8
    kill -0 "$CORE_PID" 2>/dev/null || { log "内核启动失败"; cat "$2"; exit 1; }
}

log "== 测试 1/2：嗅探 + 域名 reject =="
start_kernel "$WORK/config-reject.json" "$WORK/core-reject.log"
CLIENT="ip netns exec $CLI_NS python3 $WORK/client.py"

# 1) 正常目的 IP:443，Chrome ClientHello 跨 3 个 Initial 包
$CLIENT send "$FIXTURES" 10.98.0.1 443 chrome_new_1.hex chrome_new_2.hex chrome_new_3.hex >/dev/null 2>&1
sleep 0.5
if grep -q "sniffed packet protocol=quic domain=www.google.com" "$WORK/core-reject.log" \
    && grep -q "rejected udp flow" "$WORK/core-reject.log"; then
    pass "多包 ClientHello 嗅探出 SNI 并按域名 reject"
else
    fail "多包 ClientHello 嗅探/reject"
    tail -8 "$WORK/core-reject.log"
fi

# 2) 陈旧 fake-ip 目标：无映射，用 SNI 覆盖成域名
$CLIENT send "$FIXTURES" 28.0.0.123 443 chrome_new_1.hex chrome_new_2.hex chrome_new_3.hex >/dev/null 2>&1
sleep 0.5
if grep -q "stale fake-ip 28.0.0.123:443 -> www.google.com:443" "$WORK/core-reject.log"; then
    pass "陈旧 fake-ip 目标被 SNI 覆盖为域名"
else
    fail "陈旧 fake-ip 覆盖"
    grep "udp sniff" "$WORK/core-reject.log" | tail -5
fi

kill "$CORE_PID" 2>/dev/null
sleep 0.3

log "== 测试 3/4：嗅探后正常转发 =="
start_kernel "$WORK/config-direct.json" "$WORK/core-direct.log"
CLIENT="ip netns exec $CLI_NS python3 $WORK/client.py"

# 3) QUIC 数据报完整转发（3 个包 echo 一致）
if $CLIENT echo "$FIXTURES" 10.98.0.1 18082 3 chrome_new_1.hex chrome_new_2.hex chrome_new_3.hex 2>/dev/null | grep -q "echo ok"; then
    pass "嗅探后 QUIC 数据报完整转发（echo 一致）"
else
    fail "QUIC 数据报转发"
fi
if grep -q "sniffed packet protocol=quic domain=www.google.com" "$WORK/core-direct.log"; then
    pass "转发路径同样嗅探出 SNI"
else
    fail "转发路径嗅探"
fi

# 4) 非 QUIC UDP 不被阻塞：直接 echo 一条随机数据
RESULT=$(ip netns exec "$CLI_NS" python3 - <<'PYEOF'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2)
payload = b"not-quic-datagram-" + b"x" * 64
s.sendto(payload, ("10.98.0.1", 18082))
try:
    data, _ = s.recvfrom(65535)
    print("ok" if data == payload else "mismatch")
except socket.timeout:
    print("timeout")
PYEOF
)
if [ "$RESULT" = "ok" ]; then
    pass "非 QUIC UDP 正常转发（嗅探不阻塞）"
else
    fail "非 QUIC UDP 转发（$RESULT）"
fi

log ""
log "== 结果：PASS=$PASS FAIL=$FAIL =="
[ "$FAIL" -eq 0 ]
