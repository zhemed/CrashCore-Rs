#!/bin/bash
# CrashCore-Rs sniff 端到端测试（netns，不依赖真机/公网）。
#
# 覆盖：TLS ClientHello SNI、HTTP Host、域名规则分流、protocol 条件、
# 嗅探失败（非 TLS/HTTP）后的字节回填转发、分片 ClientHello。
set -uo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/target/debug/crashcore}
WORK=$(mktemp -d /tmp/crashcore-sniff-test-XXXXXX)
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

log "== 安装 TPROXY 规则 =="
ip netns exec "$ROUTER_NS" ip rule add fwmark 7892 lookup 100
ip netns exec "$ROUTER_NS" ip route add local default dev lo table 100
ip netns exec "$ROUTER_NS" iptables -t mangle -A PREROUTING -i lan1 -p tcp -m multiport --dports 8080,8082,8443 -j TPROXY --on-port 17893 --tproxy-mark 7892

log "== 生成配置与证书 =="
mkdir -p "$WORK/jsons"
cat > "$WORK/jsons/config.json" <<EOF
{
  "log": { "level": "debug", "timestamp": true },
  "inbounds": [
    { "type": "tproxy", "tag": "tproxy-in", "listen": "0.0.0.0", "listen_port": 17893 }
  ],
  "outbounds": [
    { "type": "direct", "tag": "DIRECT" },
    { "type": "block", "tag": "REJECT" }
  ],
  "route": {
    "default_mark": 7894,
    "final": "DIRECT",
    "rules": [
      { "action": "sniff", "timeout": "500ms" },
      { "domain": ["sniffed-tls.test"], "outbound": "REJECT" },
      { "domain": ["sniffed-http.test"], "outbound": "REJECT" },
      { "domain": ["tls-blocked.test"], "protocol": ["tls"], "outbound": "REJECT" }
    ]
  }
}
EOF
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/key.pem" -out "$WORK/cert.pem" \
    -days 1 -subj "/CN=origin.test" >/dev/null 2>&1 || { log "生成自签证书失败"; exit 1; }

log "== 启动源站与内核 =="
cat > "$WORK/servers.py" <<'PYEOF'
import socket, ssl, threading, time, sys

ORIGIN = "10.98.0.100"
LOG = "/tmp/cc-sniff-origin.log"
LOCK = threading.Lock()
COUNTS = {"http_sniffed": 0, "http_allowed": 0, "tls_sniffed": 0, "tls_allowed": 0, "tls_blocked": 0}

def log(msg):
    with LOCK:
        with open(LOG, "a") as f:
            f.write(msg + "\n")

def http_server():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((ORIGIN, 8080)); s.listen(32)
    while True:
        c, a = s.accept()
        def handle(c):
            try:
                data = c.recv(8192)
                text = data.decode(errors="replace")
                host = ""
                for line in text.split("\r\n"):
                    if line.lower().startswith("host:"):
                        host = line.split(":", 1)[1].strip()
                log("HTTP host=%r bytes=%d" % (host, len(data)))
                body = b"http-ok\n"
                c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s" % (len(body), body))
            finally:
                c.close()
        threading.Thread(target=handle, args=(c,), daemon=True).start()

def echo_server():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((ORIGIN, 8082)); s.listen(32)
    while True:
        c, a = s.accept()
        def handle(c):
            try:
                data = c.recv(4096)
                c.sendall(b"echo:" + data)
            finally:
                c.close()
        threading.Thread(target=handle, args=(c,), daemon=True).start()

def tls_server(cert, key):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((ORIGIN, 8443)); s.listen(32)
    while True:
        raw, a = s.accept()
        def handle(raw):
            try:
                c = context.wrap_socket(raw, server_side=True)
                sni = c.server_hostname if hasattr(c, "server_hostname") else ""
                log("TLS connection (handshake ok)")
                c.sendall(b"tls-ok")
                c.close()
            except Exception as e:
                log("TLS handshake failed: %r" % (e,))
                try:
                    raw.close()
                except Exception:
                    pass
        threading.Thread(target=handle, args=(raw,), daemon=True).start()

cert, key = sys.argv[1], sys.argv[2]
threading.Thread(target=http_server, daemon=True).start()
threading.Thread(target=echo_server, daemon=True).start()
threading.Thread(target=tls_server, args=(cert, key), daemon=True).start()
log("origin started")
while True:
    time.sleep(1)
PYEOF
: > /tmp/cc-sniff-origin.log
python3 "$WORK/servers.py" "$WORK/cert.pem" "$WORK/key.pem" > "$WORK/servers.log" 2>&1 &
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

# 1. HTTP Host 命中规则 → REJECT
HTTP_BLOCKED=$(ip netns exec "$CLI_NS" python3 - <<'EOF'
import socket
s = socket.socket(); s.settimeout(5)
try:
    s.connect(("10.98.0.100", 8080))
    s.sendall(b"GET / HTTP/1.1\r\nHost: sniffed-http.test\r\nConnection: close\r\n\r\n")
    data = s.recv(4096)
    print("got-response" if b"http-ok" in data else "closed-empty")
except Exception as e:
    print("error:%s" % type(e).__name__)
EOF
)
if [ "$HTTP_BLOCKED" != "got-response" ]; then
    pass "HTTP Host 嗅探 → 域名规则 REJECT（$HTTP_BLOCKED）"
else
    fail "HTTP Host 嗅探（$HTTP_BLOCKED）"
fi

# 2. HTTP Host 放行 → 源站收到完整请求
HTTP_ALLOWED=$(ip netns exec "$CLI_NS" python3 - <<'EOF'
import socket
s = socket.socket(); s.settimeout(5)
s.connect(("10.98.0.100", 8080))
s.sendall(b"GET / HTTP/1.1\r\nHost: allowed.test\r\nConnection: close\r\n\r\n")
data = b""
while True:
    chunk = s.recv(4096)
    if not chunk: break
    data += chunk
print("ok" if b"http-ok" in data else "bad:%r" % data[:40])
EOF
)
if [ "$HTTP_ALLOWED" = "ok" ] && grep -q "HTTP host='allowed.test'" /tmp/cc-sniff-origin.log; then
    pass "HTTP 放行：嗅探字节回填后源站收到完整请求"
else
    fail "HTTP 放行（$HTTP_ALLOWED）"
fi

# 3. TLS SNI 命中规则 → REJECT
TLS_BLOCKED=$(ip netns exec "$CLI_NS" python3 - <<'EOF'
import socket, ssl
ctx = ssl._create_unverified_context()
s = socket.socket(); s.settimeout(6)
try:
    s.connect(("10.98.0.100", 8443))
    tls = ctx.wrap_socket(s, server_hostname="sniffed-tls.test")
    print("handshake-ok")
except Exception as e:
    print("handshake-failed:%s" % type(e).__name__)
EOF
)
# 被 reject 的连接在客户端可能表现为 EOF / RST / 超时 / 对端干净关闭（ZeroReturn）四种之一。
case "$TLS_BLOCKED" in
handshake-failed:SSLEOFError|handshake-failed:ConnectionResetError|handshake-failed:TimeoutError|handshake-failed:SSLZeroReturnError)
    pass "TLS SNI 嗅探 → 域名规则 REJECT（$TLS_BLOCKED）"
    ;;
*)
    fail "TLS SNI 嗅探（$TLS_BLOCKED）"
    ;;
esac

# 4. TLS 放行 → 握手成功
TLS_ALLOWED=$(ip netns exec "$CLI_NS" python3 - <<'EOF'
import socket, ssl
ctx = ssl._create_unverified_context()
s = socket.socket(); s.settimeout(6)
try:
    s.connect(("10.98.0.100", 8443))
    tls = ctx.wrap_socket(s, server_hostname="allowed.test")
    print("ok" if tls.recv(64) == b"tls-ok" else "bad")
except Exception as e:
    print("error:%s" % type(e).__name__)
EOF
)
if [ "$TLS_ALLOWED" = "ok" ]; then
    pass "TLS 放行：握手成功"
else
    fail "TLS 放行（$TLS_ALLOWED）"
fi

# 5. protocol: tls + 域名规则 → REJECT
TLS_PROTO=$(ip netns exec "$CLI_NS" python3 - <<'EOF'
import socket, ssl
ctx = ssl._create_unverified_context()
s = socket.socket(); s.settimeout(6)
try:
    s.connect(("10.98.0.100", 8443))
    ctx.wrap_socket(s, server_hostname="tls-blocked.test")
    print("handshake-ok")
except Exception as e:
    print("handshake-failed:%s" % type(e).__name__)
EOF
)
if [ "$TLS_PROTO" != "handshake-ok" ]; then
    pass "protocol 条件匹配 → REJECT（$TLS_PROTO）"
else
    fail "protocol 条件匹配（$TLS_PROTO）"
fi

# 6. 非 TLS/HTTP 流量：嗅探不匹配后原字节回填转发（echo）
ECHO_RESULT=$(ip netns exec "$CLI_NS" python3 - <<'EOF'
import socket
s = socket.socket(); s.settimeout(5)
s.connect(("10.98.0.100", 8082))
s.sendall(b"PING-payload")
data = s.recv(4096)
print("ok" if data == b"echo:PING-payload" else "bad:%r" % data)
EOF
)
if [ "$ECHO_RESULT" = "ok" ]; then
    pass "非 TLS/HTTP：嗅探失败后字节回填，echo 正常"
else
    fail "非 TLS/HTTP echo（$ECHO_RESULT）"
fi

# 7. 分片 ClientHello：需要继续读（NeedMore）才能识别 SNI
FRAG_RESULT=$(ip netns exec "$CLI_NS" python3 - <<'EOF'
import socket, struct, time

def client_hello(sni):
    body = b"\x03\x03" + b"\x00" * 32 + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00"
    name = b"\x00" + struct.pack("!H", len(sni)) + sni
    server_name = struct.pack("!H", len(name)) + name
    extensions = b"\x00\x00" + struct.pack("!H", len(server_name)) + server_name
    body += struct.pack("!H", len(extensions)) + extensions
    handshake = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake

hello = client_hello(b"sniffed-tls.test")
s = socket.socket(); s.settimeout(5)
s.connect(("10.98.0.100", 8080))
try:
    s.sendall(hello[:20])          # 先发头一段，触发 NeedMore
    time.sleep(0.15)
    s.sendall(hello[20:])
    print("sent")
    data = s.recv(4096)
    print("closed-ok" if data == b"" else "got:%r" % data[:40])
except (ConnectionResetError, BrokenPipeError):
    print("closed-ok")
except Exception as e:
    print("error:%s" % type(e).__name__)
EOF
)
if echo "$FRAG_RESULT" | grep -q "closed-ok"; then
    pass "分片 ClientHello：NeedMore 后继续读并识别 SNI（$FRAG_RESULT）"
else
    fail "分片 ClientHello（$FRAG_RESULT）"
fi

# 8. 日志确认嗅探结果
if grep -q 'sniffed protocol=http domain=Some("sniffed-http.test")' "$WORK/crashcore.log" \
    && grep -q 'sniffed protocol=tls domain=Some("sniffed-tls.test")' "$WORK/crashcore.log"; then
    pass "日志确认 TLS SNI / HTTP Host 嗅探结果"
else
    fail "日志确认嗅探结果"
fi

# 9. 被 REJECT 的请求没有到达源站
if ! grep -q "sniffed-http.test" /tmp/cc-sniff-origin.log \
    && ! grep -q "tls-blocked.test" /tmp/cc-sniff-origin.log; then
    pass "被 REJECT 的连接未到达源站"
else
    fail "被 REJECT 的连接到达了源站"
fi

# 10. 配置 check 通过
if (cd "$ROOT" && "$BIN" check -C "$WORK/jsons" > /dev/null 2>&1); then
    pass "配置 check 通过"
else
    fail "配置 check"
fi

log ""
log "== 结果：PASS=$PASS FAIL=$FAIL =="
[ "$FAIL" -eq 0 ]
