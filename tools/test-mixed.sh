#!/bin/bash
# mixed 入站端到端测试：同一端口 HTTP + SOCKS5，含 HTTP CONNECT / 普通 HTTP 转发 /
# SOCKS5 CONNECT / SOCKS5 UDP ASSOCIATE / users 认证（两种协议都覆盖）。
#
# 不需要 netns/iptables：mixed 在本机回环上监听，出站用 direct 直连本地源站。
set -uo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN=${BIN:-$ROOT/target/debug/crashcore}
WORK=$(mktemp -d /tmp/crashcore-mixed-test-XXXXXX)
PASS=0
FAIL=0
HTTP_PORT=17890
AUTH_PORT=17891
ORIGIN_HTTP=18080
ORIGIN_TCP=18081
ORIGIN_UDP=18082

log() { printf '%s\n' "$*"; }
pass() { PASS=$((PASS + 1)); log "  PASS  $*"; }
fail() { FAIL=$((FAIL + 1)); log "  FAIL  $*"; }

cleanup() {
    set +e
    [ -n "${CORE_PID:-}" ] && kill "$CORE_PID" 2>/dev/null
    [ -n "${AUTH_PID:-}" ] && kill "$AUTH_PID" 2>/dev/null
    [ -n "${ORIGIN_PID:-}" ] && kill "$ORIGIN_PID" 2>/dev/null
    if [ -n "${KEEP:-}" ]; then
        echo "保留测试现场：$WORK"
    else
        rm -rf "$WORK"
    fi
}
trap cleanup EXIT INT TERM

[ -x "$BIN" ] || { log "crashcore 不存在，先构建：$BIN"; (cd "$ROOT" && cargo build) || exit 1; }

log "== 启动本地源站（HTTP $ORIGIN_HTTP / TCP echo $ORIGIN_TCP / UDP echo $ORIGIN_UDP） =="
cat > "$WORK/origin.py" <<'PYEOF'
import socket, threading, sys

def http_server():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 18080)); s.listen(64)
    while True:
        c, _ = s.accept()
        threading.Thread(target=http_handle, args=(c,), daemon=True).start()

def http_handle(c):
    try:
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = c.recv(4096)
            if not chunk:
                return
            data += chunk
        head, _, body = data.partition(b"\r\n\r\n")
        lines = head.split(b"\r\n")
        method, path, _ = lines[0].split()
        headers = {}
        for line in lines[1:]:
            if b":" in line:
                k, v = line.split(b":", 1)
                headers[k.strip().lower()] = v.strip()
        if b"content-length" in headers:
            need = int(headers[b"content-length"])
            while len(body) < need:
                chunk = c.recv(4096)
                if not chunk:
                    break
                body += chunk
        response = ("method=%s path=%s host=%s body=%s" % (
            method.decode(), path.decode(),
            headers.get(b"host", b"").decode(),
            body.decode(errors="replace"))).encode()
        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(response) + response)
    finally:
        c.close()

def tcp_echo():
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", 18081)); s.listen(16)
    while True:
        c, _ = s.accept()
        def loop(conn):
            try:
                while True:
                    data = conn.recv(4096)
                    if not data:
                        return
                    conn.sendall(data)
            finally:
                conn.close()
        threading.Thread(target=loop, args=(c,), daemon=True).start()

def udp_echo():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 18082))
    while True:
        data, addr = s.recvfrom(65535)
        s.sendto(data, addr)

threading.Thread(target=http_server, daemon=True).start()
threading.Thread(target=tcp_echo, daemon=True).start()
print("origin ready", flush=True)
udp_echo()
PYEOF
python3 "$WORK/origin.py" > "$WORK/origin.log" 2>&1 &
ORIGIN_PID=$!
sleep 0.6

log "== 生成内核配置（无认证 $HTTP_PORT / 带认证 $AUTH_PORT） =="
mkdir -p "$WORK/jsons" "$WORK/jsons-auth"
cat > "$WORK/jsons/config.json" <<EOF
{
  "log": { "level": "debug", "timestamp": true },
  "inbounds": [
    { "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": $HTTP_PORT }
  ],
  "outbounds": [ { "type": "direct", "tag": "DIRECT" } ],
  "route": {
    "final": "DIRECT",
    "rules": [ { "domain": ["blocked.test"], "action": "reject" } ]
  },
  "dns": { "servers": [], "rules": [], "strategy": "ipv4_only" }
}
EOF
cat > "$WORK/jsons-auth/config.json" <<EOF
{
  "log": { "level": "debug", "timestamp": true },
  "inbounds": [
    { "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": $AUTH_PORT,
      "users": [ { "username": "user", "password": "pass" } ] }
  ],
  "outbounds": [ { "type": "direct", "tag": "DIRECT" } ],
  "route": { "final": "DIRECT" },
  "dns": { "servers": [], "rules": [], "strategy": "ipv4_only" }
}
EOF

"$BIN" run -C "$WORK/jsons" > "$WORK/core.log" 2>&1 &
CORE_PID=$!
"$BIN" run -C "$WORK/jsons-auth" > "$WORK/core-auth.log" 2>&1 &
AUTH_PID=$!
sleep 1
if ! kill -0 "$CORE_PID" 2>/dev/null || ! kill -0 "$AUTH_PID" 2>/dev/null; then
    log "内核启动失败："
    cat "$WORK/core.log" "$WORK/core-auth.log"
    exit 1
fi

log "== 测试客户端 =="
cat > "$WORK/client.py" <<'PYEOF'
import base64, socket, struct, sys

PROXY_HOST = "127.0.0.1"

def recv_headers(sock):
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            break
        data += chunk
    head, _, rest = data.partition(b"\r\n\r\n")
    return head.decode(errors="replace"), rest

def http_status(port, request_line, auth=None):
    sock = socket.create_connection((PROXY_HOST, port), timeout=8)
    headers = ["Host: proxy"]
    if auth:
        headers.append("Proxy-Authorization: Basic " + auth)
    request = request_line + "\r\n" + "\r\n".join(headers) + "\r\nConnection: close\r\n\r\n"
    sock.sendall(request.encode())
    head, _ = recv_headers(sock)
    sock.close()
    return head.split("\r\n")[0]

def http_connect(port, target, payload, auth=None):
    sock = socket.create_connection((PROXY_HOST, port), timeout=8)
    headers = ["Host: %s" % target]
    if auth:
        headers.append("Proxy-Authorization: Basic " + auth)
    sock.sendall(("CONNECT %s HTTP/1.1\r\n" % target + "\r\n".join(headers) + "\r\n\r\n").encode())
    head, rest = recv_headers(sock)
    status = head.split("\r\n")[0]
    if " 200 " not in status:
        sock.close()
        return status, ""
    sock.sendall(payload.encode())
    received = rest
    while len(received) < len(payload):
        chunk = sock.recv(4096)
        if not chunk:
            break
        received += chunk
    sock.close()
    return status, received.decode(errors="replace")

def socks5_udp(port, dest_host, dest_port, payload, username=None, password=None):
    sock = socket.create_connection((PROXY_HOST, port), timeout=8)
    if username is not None:
        sock.sendall(b"\x05\x02\x00\x02")
    else:
        sock.sendall(b"\x05\x01\x00")
    reply = sock.recv(2)
    if reply[1] == 0x02:
        user = username.encode(); pwd = password.encode()
        sock.sendall(bytes([1, len(user)]) + user + bytes([len(pwd)]) + pwd)
        if sock.recv(2)[1] != 0:
            sock.close()
            return "auth-failed"
    # UDP ASSOCIATE，地址填 0.0.0.0:0
    sock.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    reply = sock.recv(10)
    if reply[1] != 0:
        sock.close()
        return "associate-failed:%d" % reply[1]
    atyp, bind_ip, bind_port = reply[3], socket.inet_ntoa(reply[4:8]), struct.unpack("!H", reply[8:10])[0]
    if bind_ip == "0.0.0.0":
        bind_ip = PROXY_HOST
    relay = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); relay.settimeout(8)
    dest = socket.inet_aton(dest_host) + struct.pack("!H", dest_port)
    relay.sendto(b"\x00\x00\x00\x01" + dest + payload.encode(), (bind_ip, bind_port))
    data, _ = relay.recvfrom(65535)
    # 7~ 为 SOCKS5 UDP 应答头：RSV RSV FRAG ATYP ADDR PORT
    atyp = data[3]
    offset = 4
    if atyp == 1:
        offset += 4 + 2
    elif atyp == 4:
        offset += 16 + 2
    elif atyp == 3:
        offset += 1 + data[4] + 2
    relay.close(); sock.close()
    return data[offset:].decode(errors="replace")

if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "http_status":
        print(http_status(int(sys.argv[2]), sys.argv[3], sys.argv[4] if len(sys.argv) > 4 else None))
    elif cmd == "http_connect":
        status, echo = http_connect(int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5] if len(sys.argv) > 5 else None)
        print(status + "|" + echo)
    elif cmd == "socks5_udp":
        username = sys.argv[6] if len(sys.argv) > 7 else None
        password = sys.argv[7] if len(sys.argv) > 7 else None
        print(socks5_udp(int(sys.argv[2]), sys.argv[3], int(sys.argv[4]), sys.argv[5], username, password))
PYEOF
AUTH_B64=$(printf 'user:pass' | base64)

log "== 无认证实例 $HTTP_PORT =="

# 1. 普通 HTTP（绝对 URI）转发
BODY=$(curl -s -m 10 -x "http://127.0.0.1:$HTTP_PORT" "http://127.0.0.1:$ORIGIN_HTTP/hello?x=1" 2>/dev/null)
if [[ "$BODY" == *"method=GET"* && "$BODY" == *"path=/hello?x=1"* ]]; then
    pass "HTTP 普通转发（GET 绝对 URI，路径/查询串正确）"
else
    fail "HTTP 普通转发（$BODY）"
fi

# 2. 普通 HTTP POST body 转发
BODY=$(curl -s -m 10 -x "http://127.0.0.1:$HTTP_PORT" -d "payload=abc" "http://127.0.0.1:$ORIGIN_HTTP/post" 2>/dev/null)
if [[ "$BODY" == *"method=POST"* && "$BODY" == *"body=payload=abc"* ]]; then
    pass "HTTP 普通转发（POST body 完整）"
else
    fail "HTTP POST 转发（$BODY）"
fi

# 3. HTTP CONNECT 隧道
RESULT=$(python3 "$WORK/client.py" http_connect "$HTTP_PORT" "127.0.0.1:$ORIGIN_TCP" "http-connect-ping")
if [[ "$RESULT" == *" 200 "* && "$RESULT" == *"http-connect-ping"* ]]; then
    pass "HTTP CONNECT 隧道（200 + 双向透传）"
else
    fail "HTTP CONNECT（$RESULT）"
fi

# 4. CONNECT 上游不可达 → 502
RESULT=$(python3 "$WORK/client.py" http_connect "$HTTP_PORT" "127.0.0.1:1" "x")
if [[ "$RESULT" == *" 502 "* ]]; then
    pass "HTTP CONNECT 上游失败返回 502"
else
    fail "HTTP CONNECT 502（$RESULT）"
fi

# 5. 路由拒绝 → 403
STATUS=$(python3 "$WORK/client.py" http_status "$HTTP_PORT" "CONNECT blocked.test:80 HTTP/1.1")
if [[ "$STATUS" == *" 403 "* ]]; then
    pass "HTTP CONNECT 路由拒绝返回 403"
else
    fail "HTTP CONNECT 403（$STATUS）"
fi
STATUS=$(python3 "$WORK/client.py" http_status "$HTTP_PORT" "GET http://blocked.test/ HTTP/1.1")
if [[ "$STATUS" == *" 403 "* ]]; then
    pass "普通 HTTP 路由拒绝返回 403"
else
    fail "普通 HTTP 403（$STATUS）"
fi

# 6. 畸形请求 → 400
STATUS=$(python3 "$WORK/client.py" http_status "$HTTP_PORT" "GARBAGE")
if [[ "$STATUS" == *" 400 "* || -z "$STATUS" ]]; then
    pass "畸形 HTTP 请求返回 400（或直接断开）"
else
    fail "畸形 HTTP（$STATUS）"
fi

# 7. SOCKS5 CONNECT
BODY=$(curl -s -m 10 --socks5 "127.0.0.1:$HTTP_PORT" "http://127.0.0.1:$ORIGIN_HTTP/socks5" 2>/dev/null)
if [[ "$BODY" == *"path=/socks5"* ]]; then
    pass "SOCKS5 CONNECT 转发"
else
    fail "SOCKS5 CONNECT（$BODY）"
fi

# 8. SOCKS5 UDP ASSOCIATE
RESULT=$(python3 "$WORK/client.py" socks5_udp "$HTTP_PORT" 127.0.0.1 "$ORIGIN_UDP" "udp-associate-ping")
if [[ "$RESULT" == *"udp-associate-ping"* ]]; then
    pass "SOCKS5 UDP ASSOCIATE 回显"
else
    fail "SOCKS5 UDP ASSOCIATE（$RESULT）"
fi

log "== 认证实例 $AUTH_PORT（user/pass） =="

# 9. 无认证 → 407
CODE=$(curl -s -m 10 -o /dev/null -w '%{http_code}' -x "http://127.0.0.1:$AUTH_PORT" "http://127.0.0.1:$ORIGIN_HTTP/no-auth" 2>/dev/null)
if [ "$CODE" = "407" ]; then
    pass "HTTP 无认证返回 407"
else
    fail "HTTP 无认证（$CODE）"
fi

# 10. 正确 Basic 认证 → 200
BODY=$(curl -s -m 10 -x "http://user:pass@127.0.0.1:$AUTH_PORT" "http://127.0.0.1:$ORIGIN_HTTP/http-auth" 2>/dev/null)
if [[ "$BODY" == *"path=/http-auth"* ]]; then
    pass "HTTP Basic 认证通过"
else
    fail "HTTP Basic 认证（$BODY）"
fi

# 11. CONNECT 错误认证 → 407
RESULT=$(python3 "$WORK/client.py" http_connect "$AUTH_PORT" "127.0.0.1:$ORIGIN_TCP" "x" "d3Jvbmc6d3Jvbmc=")
if [[ "$RESULT" == *" 407 "* ]]; then
    pass "HTTP CONNECT 错误认证返回 407"
else
    fail "HTTP CONNECT 407（$RESULT）"
fi

# 12. CONNECT 正确认证 → 200 + 隧道
RESULT=$(python3 "$WORK/client.py" http_connect "$AUTH_PORT" "127.0.0.1:$ORIGIN_TCP" "auth-connect-ping" "$AUTH_B64")
if [[ "$RESULT" == *" 200 "* && "$RESULT" == *"auth-connect-ping"* ]]; then
    pass "HTTP CONNECT 认证通过"
else
    fail "HTTP CONNECT 认证（$RESULT）"
fi

# 13. SOCKS5 正确认证
BODY=$(curl -s -m 10 --socks5 "user:pass@127.0.0.1:$AUTH_PORT" "http://127.0.0.1:$ORIGIN_HTTP/socks-auth" 2>/dev/null)
if [[ "$BODY" == *"path=/socks-auth"* ]]; then
    pass "SOCKS5 用户名密码认证通过"
else
    fail "SOCKS5 认证（$BODY）"
fi

# 14. SOCKS5 错误认证 → 失败
if curl -s -m 10 --socks5 "user:wrong@127.0.0.1:$AUTH_PORT" "http://127.0.0.1:$ORIGIN_HTTP/socks-bad" >/dev/null 2>&1; then
    fail "SOCKS5 错误密码未被拒绝"
else
    pass "SOCKS5 错误密码被拒绝"
fi

# 15. SOCKS5 UDP ASSOCIATE（带认证）
RESULT=$(python3 "$WORK/client.py" socks5_udp "$AUTH_PORT" 127.0.0.1 "$ORIGIN_UDP" "auth-udp-ping" user pass)
if [[ "$RESULT" == *"auth-udp-ping"* ]]; then
    pass "SOCKS5 UDP ASSOCIATE 认证通过"
else
    fail "SOCKS5 UDP 认证（$RESULT）"
fi

log "== 日志确认 =="
if grep -q "http + socks5 server started" "$WORK/core.log" \
    && grep -q "(http)" "$WORK/core.log" \
    && grep -q "(socks5)" "$WORK/core.log" \
    && grep -q "udp associate" "$WORK/core.log"; then
    pass "日志确认 HTTP / SOCKS5 / UDP ASSOCIATE"
else
    fail "日志确认"
    tail -5 "$WORK/core.log"
fi

log ""
log "== 结果：PASS=$PASS FAIL=$FAIL =="
[ "$FAIL" -eq 0 ]
