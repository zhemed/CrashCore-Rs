#!/bin/bash
# CrashCore-Rs DNS 引擎端到端测试（netns，不依赖真机/公网）。
#
# 覆盖：fakeip（分配 + 反查 + TCP/UDP 透明建连）、hosts、domain/domain_suffix/
# domain_regex/rule_set 规则、ipv4_only 策略、缓存、reverse_mapping。
#
# 拓扑：
#   宿主机：源站 10.98.0.100（TCP 8080 / UDP 8081）、假 DNS 上游 10.98.0.1:5353
#   ccrouter：跑 crashcore（tproxy + dns-in）
#   cccli：客户端
set -uo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/target/debug/crashcore}
WORK=$(mktemp -d /tmp/crashcore-dns-test-XXXXXX)
CLI_NS=cccli
ROUTER_NS=ccrouter
CN_SRS="$ROOT/tests/fixtures/test-geosite.srs"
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
if [ ! -f "$CN_SRS" ]; then
    log "缺少测试规则集：$CN_SRS"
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
ip addr add 10.98.0.100/32 dev lo
iptables -I FORWARD 1 -s 10.98.0.0/24 -j ACCEPT
iptables -I FORWARD 1 -d 10.98.0.0/24 -j ACCEPT
iptables -t nat -A POSTROUTING -s 10.98.0.0/24 -o "$WAN_IF" -j MASQUERADE
sysctl -q -w net.ipv4.ip_forward=1

log "== 安装 TPROXY / DNS 劫持规则（仅在 ccrouter netns 内）=="
ip netns exec "$ROUTER_NS" ip rule add fwmark 7892 lookup 100
ip netns exec "$ROUTER_NS" ip route add local default dev lo table 100
# 常规端口 8080/8081
ip netns exec "$ROUTER_NS" iptables -t mangle -A PREROUTING -i lan1 -p tcp -m multiport --dports 8080,8081 -j TPROXY --on-port 17893 --tproxy-mark 7892
ip netns exec "$ROUTER_NS" iptables -t mangle -A PREROUTING -i lan1 -p udp -m multiport --dports 8080,8081 -j TPROXY --on-port 17893 --tproxy-mark 7892
# fakeip 段全端口（与生产 shellcrash 规则一致：-d 28.0.0.0/8 -p tcp/udp -j shellcrash_mark）
ip netns exec "$ROUTER_NS" iptables -t mangle -A PREROUTING -i lan1 -d 28.0.0.0/8 -p tcp -j TPROXY --on-port 17893 --tproxy-mark 7892
ip netns exec "$ROUTER_NS" iptables -t mangle -A PREROUTING -i lan1 -d 28.0.0.0/8 -p udp -j TPROXY --on-port 17893 --tproxy-mark 7892
# DNS 53 → 11053
ip netns exec "$ROUTER_NS" iptables -t nat -A PREROUTING -i lan1 -p udp --dport 53 -j REDIRECT --to-ports 11053
ip netns exec "$ROUTER_NS" iptables -t nat -A PREROUTING -i lan1 -p tcp --dport 53 -j REDIRECT --to-ports 11053

log "== 生成配置 =="
mkdir -p "$WORK/jsons"
cat > "$WORK/jsons/config.json" <<EOF
{
  "log": { "level": "debug", "timestamp": true },
  "inbounds": [
    { "type": "tproxy", "tag": "tproxy-in", "listen": "0.0.0.0", "listen_port": 17893 },
    { "type": "direct", "tag": "dns-in", "listen": "0.0.0.0", "listen_port": 11053 }
  ],
  "outbounds": [
    { "type": "direct", "tag": "DIRECT" },
    { "type": "block", "tag": "REJECT" }
  ],
  "route": {
    "default_domain_resolver": "dns_resolver",
    "default_mark": 7894,
    "final": "DIRECT",
    "rule_set": [
      { "tag": "cn", "type": "local", "format": "binary", "path": "$CN_SRS" }
    ],
    "rules": [
      { "inbound": ["dns-in"], "action": "hijack-dns" },
      { "action": "sniff" }
    ]
  },
  "dns": {
    "servers": [
      { "tag": "hosts", "type": "hosts", "predefined": { "time.android.com": "203.107.6.88" } },
      { "tag": "dns_proxy", "type": "udp", "server": "10.98.0.1", "server_port": 5353, "routing_mark": 7894 },
      { "tag": "dns_direct", "type": "udp", "server": "10.98.0.1", "server_port": 5353, "routing_mark": 7894 },
      { "tag": "dns_fakeip", "type": "fakeip", "inet4_range": "28.0.0.0/8" },
      { "tag": "dns_resolver", "type": "udp", "server": "10.98.0.1", "server_port": 5353, "routing_mark": 7894 }
    ],
    "rules": [
      { "ip_accept_any": true, "server": "hosts" },
      { "domain_suffix": ["services.googleapis.cn"], "server": "dns_fakeip", "strategy": "prefer_ipv4", "rewrite_ttl": 1 },
      { "domain": ["time-ios.apple.com", "mesu.apple.com"], "server": "dns_direct" },
      { "domain_suffix": ["*", "lan", "localdomain", "local"], "server": "dns_direct" },
      { "domain_regex": ["time\\\\..*\\\\.com"], "server": "dns_direct" },
      { "domain_suffix": ["google.com", "example.org"], "server": "dns_fakeip", "strategy": "prefer_ipv4", "rewrite_ttl": 1 },
      { "rule_set": ["cn"], "server": "dns_direct" },
      { "query_type": ["A", "AAAA"], "server": "dns_fakeip", "strategy": "prefer_ipv4", "rewrite_ttl": 1 }
    ],
    "final": "dns_proxy",
    "strategy": "ipv4_only",
    "independent_cache": true,
    "reverse_mapping": true
  }
}
EOF

log "== 启动源站、假 DNS 上游与内核 =="
cat > "$WORK/servers.py" <<'EOF'
import socket, threading, struct

ORIGIN = "10.98.0.100"
DNS_UPSTREAM_LOG = open("/tmp/cc-dns-upstream.log", "w", buffering=1)

def handle(c):
    try:
        data = c.recv(4096)
        body = b"hello-from-origin-server\n"
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body))
    finally:
        c.close()

def tcp_server():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((ORIGIN, 8080)); s.listen(64)
    while True:
        c, _ = s.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()

def udp_echo():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ORIGIN, 8081))
    while True:
        data, a = s.recvfrom(65535)
        s.sendto(b"udp-echo:" + data, a)

def dns_upstream():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", 5353))
    while True:
        data, a = s.recvfrom(65535)
        # 解析问题名与类型
        offset = 12
        labels = []
        while True:
            length = data[offset]; offset += 1
            if length == 0: break
            labels.append(data[offset:offset+length].decode(errors="replace")); offset += length
        qtype = struct.unpack("!H", data[offset:offset+2])[0]
        qname = ".".join(labels)
        DNS_UPSTREAM_LOG.write("query %s type=%d\n" % (qname, qtype))
        question = data[12:offset+4]
        if qname == "nx.test":
            # NXDOMAIN
            header = data[0:2] + b"\x81\x83" + b"\x00\x01" + b"\x00\x00" + b"\x00\x00" + b"\x00\x00"
            s.sendto(header + question, a)
            continue
        if qtype == 1:
            answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(ORIGIN)
            header = data[0:2] + b"\x81\x80" + b"\x00\x01" + b"\x00\x01" + b"\x00\x00" + b"\x00\x00"
            s.sendto(header + question + answer, a)
        else:
            header = data[0:2] + b"\x81\x80" + b"\x00\x01" + b"\x00\x00" + b"\x00\x00" + b"\x00\x00"
            s.sendto(header + question, a)

threading.Thread(target=tcp_server, daemon=True).start()
threading.Thread(target=udp_echo, daemon=True).start()
dns_upstream()
EOF
: > /tmp/cc-dns-upstream.log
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

# 工具函数：发一条 DNS 查询，输出 "地址列表|rcode"
dns_query() { # $1=域名 $2=类型(1=A,28=AAAA)
    ip netns exec "$CLI_NS" python3 - "$1" "$2" <<'EOF'
import socket, struct, sys, json
name, qtype = sys.argv[1], int(sys.argv[2])
q = b"\x12\x34" + b"\x01\x00" + b"\x00\x01" + b"\x00\x00" + b"\x00\x00" + b"\x00\x00"
for label in name.split("."):
    q += bytes([len(label)]) + label.encode()
q += b"\x00" + struct.pack("!HH", qtype, 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(5)
s.sendto(q, ("10.98.0.100", 53))
try:
    data, _ = s.recvfrom(65535)
except socket.timeout:
    print(json.dumps({"error": "timeout"})); sys.exit(0)
rcode = data[3] & 0x0F
ancount = int.from_bytes(data[6:8], "big")
# 跳过问题
off = 12
while data[off] != 0:
    off += 1 + data[off]
off += 5
addrs = []
for _ in range(ancount):
    # 名字（指针或标签）
    if data[off] & 0xC0 == 0xC0:
        off += 2
    else:
        while data[off] != 0:
            off += 1 + data[off]
        off += 1
    rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", data[off:off+10]); off += 10
    rdata = data[off:off+rdlen]; off += rdlen
    if rtype == 1 and rdlen == 4:
        addrs.append(".".join(str(b) for b in rdata))
    elif rtype == 28 and rdlen == 16:
        addrs.append(socket.inet_ntop(socket.AF_INET6, rdata))
print(json.dumps({"rcode": rcode, "addrs": addrs, "ancount": ancount}))
EOF
}

# 1. 域名后缀规则 → fakeip
RESULT=$(dns_query google.com 1)
if echo "$RESULT" | grep -q '"addrs": \["28\.'; then
    pass "domain_suffix 规则 → fakeip（$RESULT）"
    FAKE_GOOGLE=$(echo "$RESULT" | python3 -c 'import json,sys; print(json.load(sys.stdin)["addrs"][0])')
else
    fail "domain_suffix 规则 → fakeip（$RESULT）"
    FAKE_GOOGLE="28.0.0.2"
fi

# 2. rule_set（cn）→ dns_direct（真实上游 IP，不是 fake）
RESULT=$(dns_query baidu.com 1)
if echo "$RESULT" | grep -q '10.98.0.100' && ! echo "$RESULT" | grep -q '28\.'; then
    pass "rule_set(cn) → dns_direct（$RESULT）"
else
    fail "rule_set(cn) → dns_direct（$RESULT）"
fi

# 3. hosts
RESULT=$(dns_query time.android.com 1)
if echo "$RESULT" | grep -q '203.107.6.88'; then
    pass "hosts 服务器（$RESULT）"
else
    fail "hosts 服务器（$RESULT）"
fi

# 4. domain_regex
RESULT=$(dns_query time.example.com 1)
if echo "$RESULT" | grep -q '10.98.0.100'; then
    pass "domain_regex → dns_direct（$RESULT）"
else
    fail "domain_regex → dns_direct（$RESULT）"
fi

# 5. domain_suffix 单值（lan）
RESULT=$(dns_query lan 1)
if echo "$RESULT" | grep -q '10.98.0.100'; then
    pass "domain_suffix 精确项 → dns_direct（$RESULT）"
else
    fail "domain_suffix 精确项 → dns_direct（$RESULT）"
fi

# 6. ipv4_only：AAAA 直接空响应，不打上游
RESULT=$(dns_query google.com 28)
if echo "$RESULT" | grep -q '"ancount": 0' && echo "$RESULT" | grep -q '"rcode": 0'; then
    pass "ipv4_only：AAAA 返回空成功响应"
else
    fail "ipv4_only：AAAA（$RESULT）"
fi

# 7. TCP 透明代理 + fakeip 反查 + 域名解析
if ip netns exec "$CLI_NS" curl -s -m 10 "http://${FAKE_GOOGLE}:8080/" | grep -q "hello-from-origin-server"; then
    pass "fakeip TCP：连 fake IP → 反查域名 → DNS 解析 → 源站"
else
    fail "fakeip TCP"
fi

# 8. UDP 透明代理 + fakeip
RESULT=$(dns_query example.org 1)
FAKE_UDP=$(echo "$RESULT" | python3 -c 'import json,sys; print(json.load(sys.stdin)["addrs"][0])' 2>/dev/null || true)
UDP_OUT=$(ip netns exec "$CLI_NS" python3 - "$FAKE_UDP" <<'EOF'
import socket, sys
fake = sys.argv[1]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(5)
s.sendto(b"fakeip-udp", (fake, 8081))
try:
    data, addr = s.recvfrom(65535)
    print("ok" if data == b"udp-echo:fakeip-udp" and addr[0] == fake else "bad:%s:%r" % (addr, data))
except socket.timeout:
    print("timeout")
EOF
)
if [ "$UDP_OUT" = "ok" ]; then
    pass "fakeip UDP：回包源地址仍是 fake IP"
else
    fail "fakeip UDP（$UDP_OUT）"
fi

# 9. reverse_mapping：查询过真实 IP 后，连接该 IP 应记录反查域名
ip netns exec "$CLI_NS" curl -s -m 10 http://10.98.0.100:8080/ > /dev/null
if grep -q "found reserve mapped domain:" "$WORK/crashcore.log"; then
    pass "reverse_mapping：真实 IP 反查到域名"
else
    fail "reverse_mapping"
fi

# 10. 缓存：同一域名第二次不应再打上游
BEFORE=$(grep -c "query baidu.com" /tmp/cc-dns-upstream.log)
dns_query baidu.com 1 > /dev/null
AFTER=$(grep -c "query baidu.com" /tmp/cc-dns-upstream.log)
if [ "$BEFORE" = "$AFTER" ] && grep -q "dns: cached baidu.com" "$WORK/crashcore.log"; then
    pass "DNS 缓存命中（上游查询次数未增加）"
else
    fail "DNS 缓存（before=$BEFORE after=$AFTER）"
fi

# 11. fakeip 反查日志
if grep -q "found fakeip domain: google.com" "$WORK/crashcore.log"; then
    pass "fakeip 反查日志确认（google.com）"
else
    fail "fakeip 反查日志"
fi

# 12. 配置 check 能通过
if (cd "$ROOT" && "$BIN" check -C "$WORK/jsons" > /dev/null 2>&1); then
    pass "配置 check 通过"
else
    fail "配置 check"
fi

log ""
log "== 结果：PASS=$PASS FAIL=$FAIL =="
[ "$FAIL" -eq 0 ]
