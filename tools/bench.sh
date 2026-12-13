#!/bin/bash
# CrashCore-Rs UDP 数据面基准（netns + TPROXY，不依赖真机/公网）。
#
# 用法：
#   tools/bench.sh                          # 请求-响应回显，10 万包
#   tools/bench.sh --packets 200000
#   tools/bench.sh --mode blast             # 单向突发：客户端不等回显，测入口批量能力
#   tools/bench.sh --compare dist/crashcore-0.13.7   # 与另一个二进制交替跑（各 3 轮）
#
# 指标：pps、CrashCore 进程 CPU（utime+stime，秒）、µs/包。CPU 只统计内核进程本身。
# 需要：root、iptables(TPROXY)、iproute2、python3。默认用 target/release/crashcore。
set -uo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/target/release/crashcore}
MODE=echo
PACKETS=100000
COMPARE=""
CLI_NS=cccli
ROUTER_NS=ccrouter

while [ $# -gt 0 ]; do
    case "$1" in
    --bin) BIN=$2; shift 2 ;;
    --mode) MODE=$2; shift 2 ;;
    --packets) PACKETS=$2; shift 2 ;;
    --compare) COMPARE=$2; shift 2 ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) echo "未知参数：$1" >&2; exit 1 ;;
    esac
done

[ -x "$BIN" ] || { echo "找不到可执行文件：$BIN（先 cargo build --release）" >&2; exit 1; }
command -v ip >/dev/null && command -v iptables >/dev/null || { echo "需要 root + ip/iptables" >&2; exit 1; }

WORK=$(mktemp -d /tmp/crashcore-bench-XXXXXX)
WAN_IF=$(ip route get 223.5.5.5 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -1)
[ -n "$WAN_IF" ] || { echo "无法确定默认出口网卡" >&2; exit 1; }

cleanup() {
    set +e
    [ -n "${CORE_PID:-}" ] && kill "$CORE_PID" 2>/dev/null
    [ -n "${SRV_PID:-}" ] && kill "$SRV_PID" 2>/dev/null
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
cleanup >/dev/null 2>&1
mkdir -p "$WORK"

setup_topology() {
    ip netns add "$CLI_NS"
    ip netns add "$ROUTER_NS"
    ip link add wan0 type veth peer name wan1
    ip link set wan1 netns "$ROUTER_NS"
    ip link add lan1 type veth peer name lan0
    ip link set lan1 netns "$ROUTER_NS"
    ip link set lan0 netns "$CLI_NS"
    ip addr add 10.98.0.1/24 dev wan0; ip link set wan0 up
    ip -n "$ROUTER_NS" addr add 10.98.0.2/24 dev wan1; ip -n "$ROUTER_NS" link set wan1 up
    ip -n "$ROUTER_NS" addr add 10.99.0.1/24 dev lan1; ip -n "$ROUTER_NS" link set lan1 up
    ip -n "$ROUTER_NS" link set lo up
    ip -n "$CLI_NS" addr add 10.99.0.2/24 dev lan0; ip -n "$CLI_NS" link set lan0 up
    ip -n "$CLI_NS" link set lo up
    ip -n "$ROUTER_NS" route add default via 10.98.0.1
    ip -n "$CLI_NS" route add default via 10.99.0.1
    ip addr add 10.98.0.100/32 dev lo
    iptables -I FORWARD 1 -s 10.98.0.0/24 -j ACCEPT
    iptables -I FORWARD 1 -d 10.98.0.0/24 -j ACCEPT
    iptables -t nat -A POSTROUTING -s 10.98.0.0/24 -o "$WAN_IF" -j MASQUERADE
    sysctl -q -w net.ipv4.ip_forward=1
    ip netns exec "$ROUTER_NS" ip rule add fwmark 7892 lookup 100
    ip netns exec "$ROUTER_NS" ip route add local default dev lo table 100
    ip netns exec "$ROUTER_NS" iptables -t mangle -A PREROUTING -i lan1 -p udp \
        -m multiport --dports 8081 -j TPROXY --on-port 7893 --tproxy-mark 7892
    mkdir -p "$WORK/jsons"
    cat > "$WORK/jsons/config.json" <<'EOF'
{
  "log": { "level": "info", "timestamp": false },
  "inbounds": [ { "type": "tproxy", "tag": "tproxy-in", "listen": "0.0.0.0", "listen_port": 7893 } ],
  "outbounds": [ { "type": "direct", "tag": "DIRECT" } ],
  "route": { "default_mark": 7894, "final": "DIRECT", "rules": [] }
}
EOF
}

start_server() {
    python3 - <<'PY' >/dev/null 2>&1 &
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(('10.98.0.100', 8081))
while True:
    d, a = s.recvfrom(65535)
    s.sendto(d, a)
PY
    SRV_PID=$!
}

start_core() {
    ip netns exec "$ROUTER_NS" "$BIN" run -C "$WORK/jsons" >"$WORK/core.log" 2>&1 &
    CORE_PID=$!
    sleep 1.2
    [ -d "/proc/$CORE_PID" ] || { echo "内核启动失败：" >&2; cat "$WORK/core.log" >&2; exit 1; }
}

stop_core() {
    kill "$CORE_PID" 2>/dev/null
    wait "$CORE_PID" 2>/dev/null
    CORE_PID=""
}

ticks() { awk '{print $14+$15}' "/proc/$CORE_PID/stat"; }

run_once() { # $1=binary $2=mode $3=packets
    BIN=$1 start_core
    local t0 t1 cpu out pkts
    t0=$(ticks)
    out=$(ip netns exec "$CLI_NS" python3 "$WORK/client.py" "$2" "$3")
    t1=$(ticks)
    cpu=$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.2f", (b-a)/100}')
    stop_core
    pkts=$(printf '%s' "$out" | sed -n 's/.*pkts=\([0-9]*\).*/\1/p')
    echo "$out cpu=${cpu}s us_per_pkt=$(awk -v p="${pkts:-0}" -v c="$cpu" 'BEGIN{printf "%.1f", c*1e6/(p>0?p:1)}')"
}

cat > "$WORK/client.py" <<'PY'
import select, socket, sys, time
mode, n = sys.argv[1], int(sys.argv[2])
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4*1024*1024)
p = b'x' * 1200
t0 = time.perf_counter()
if mode == 'blast':
    s.setblocking(False); sent = 0
    while sent < n:
        try:
            s.sendto(p, ('10.98.0.100', 8081)); sent += 1
        except BlockingIOError:
            time.sleep(0.0005)
    pkts = sent
else:
    # 保持 64 个在途包：模拟真实突发（单包串行会把每包的唤醒成本算高）
    s.setblocking(False); sent = recvd = 0
    while recvd < n:
        while sent < n and sent - recvd < 64:
            s.sendto(p, ('10.98.0.100', 8081)); sent += 1
        ready, _, _ = select.select([s], [], [], 2.0)
        if not ready:
            break
        while True:
            try:
                s.recvfrom(65535)
            except BlockingIOError:
                break
            recvd += 1
    pkts = recvd
dt = time.perf_counter() - t0
print("pkts=%d secs=%.3f pps=%.0f" % (pkts, dt, pkts/dt if dt > 0 else 0))
PY

echo "== 基准：mode=$MODE packets=$PACKETS =="
setup_topology
start_server

if [ -n "$COMPARE" ]; then
    [ -x "$COMPARE" ] || { echo "对比二进制不可执行：$COMPARE" >&2; exit 1; }
    for round in 1 2 3; do
        printf '%-28s ' "round$round $(basename "$BIN")"; run_once "$BIN" "$MODE" "$PACKETS"
        printf '%-28s ' "round$round $(basename "$COMPARE")"; run_once "$COMPARE" "$MODE" "$PACKETS"
    done
else
    run_once "$BIN" "$MODE" "$PACKETS"
fi
