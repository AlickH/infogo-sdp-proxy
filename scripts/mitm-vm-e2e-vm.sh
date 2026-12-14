#!/bin/bash
# VM 内 MITM 端到端验收（在 macOS 虚拟机里跑，由 run-mitm-vm-e2e.sh 推送执行）。
#
# 验证的是**真实 NE 数据面**里的 MITM：TUN 路径解密 + 系统代理路径解密 +
# 改写（Map Local / URL / 响应头）+ 抓包落盘，客户端用 curl 显式信任 NE
# 生成的 CA（不往系统信任域写任何东西）。
#
# 参数：
#   $1  App zip（Flame.app 打包）
#   $2  rewrite 规则 JSON 文件
set -uo pipefail

ZIP="${1:?缺少 App zip}"
REWRITE_JSON="${2:?缺少 rewrite JSON}"
TEST_HOST="${3:-example.org}"
# 后面的 python 注入设置时通过环境变量读它
export TEST_HOST
WORK="$HOME/mitm-e2e"
GROUP="$HOME/Library/Group Containers/KLU8GF65GP.com.alick.flame"
DATA="$GROUP/data"
PREFS="$HOME/Library/Containers/com.alick.flame/Data/Library/Preferences/com.alick.flame.plist"
EVID="$WORK/evidence"

rm -rf "$WORK/app" "$EVID"
mkdir -p "$WORK/app" "$EVID"

log() { echo "$*" | tee -a "$EVID/run.log"; }
# 结果行：RESULT key=value（value 里可能有空格，所以只用一个参数）。
result() { echo "RESULT $1" | tee -a "$EVID/run.log"; }

log "== 1. 停止旧实例 =="
scutil --nc stop "Flame" >/dev/null 2>&1 || true
scutil --nc stop "SDP" >/dev/null 2>&1 || true
scutil --nc stop "SDP 2" >/dev/null 2>&1 || true
pkill -x Flame >/dev/null 2>&1 || true
sleep 2
scutil --nc list > "$EVID/01-vpn-before.txt" 2>&1 || true

log "== 2. 安装 App（先备份首次见到的旧版本）=="
if [ ! -d "$HOME/sdp-mitm-backup/Flame.app" ] && [ -d /Applications/Flame.app ]; then
    mkdir -p "$HOME/sdp-mitm-backup"
    cp -R /Applications/Flame.app "$HOME/sdp-mitm-backup/" || true
fi
unzip -q "$ZIP" -d "$WORK/app"
rm -rf /Applications/Flame.app /Applications/SDP.app
ditto "$WORK/app/Flame.app" /Applications/Flame.app
codesign --verify --deep --strict /Applications/Flame.app && result install_signed=ok || result install_signed=fail
/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' /Applications/Flame.app/Contents/Info.plist > "$EVID/02-version.txt" 2>&1 || true

log "== 2.5 本地测试 CA / 源站 / SOCKS5 中继 =="
# 每次重建 PKI：证书 CN/SAN 必须跟本次 TEST_HOST 一致，复用旧证书会
# 变成「证书是 example.org、访问的是 mitm-xxx」的主机名不匹配。
rm -rf "$WORK/pki"
mkdir -p "$WORK/pki"
if [ ! -f "$WORK/pki/ca.pem" ]; then
    # RSA 而不是 EC：VM 自带的 Python 3.9（LibreSSL 2.8）当 TLS 服务端时，
    # ECDSA 证书会导致握手直接 alert handshake_failure（实测）。RSA 正常。
    openssl req -x509 -newkey rsa:2048 -nodes \
        -keyout "$WORK/pki/ca-key.pem" -out "$WORK/pki/ca.pem" -days 2 \
        -subj "/O=SDP E2E/CN=SDP E2E Origin CA" >/dev/null 2>&1
fi
if [ ! -f "$WORK/pki/origin.pem" ]; then
    openssl req -newkey rsa:2048 -nodes \
        -keyout "$WORK/pki/origin-key.pem" -out "$WORK/pki/origin.csr" \
        -subj "/CN=$TEST_HOST" >/dev/null 2>&1
    printf "subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n" "$TEST_HOST" > "$WORK/pki/origin.ext"
    openssl x509 -req -in "$WORK/pki/origin.csr" -CA "$WORK/pki/ca.pem" \
        -CAkey "$WORK/pki/ca-key.pem" -CAcreateserial -days 2 \
        -extfile "$WORK/pki/origin.ext" -out "$WORK/pki/origin.pem" >/dev/null 2>&1
fi
openssl verify -CAfile "$WORK/pki/ca.pem" "$WORK/pki/origin.pem" > "$EVID/02-origin-verify.txt" 2>&1 \
    && result origin_cert=ok || result origin_cert=fail

# NE 只能读 App Group 里的文件：把测试 CA 放进共享容器
mkdir -p "$DATA/mitm"
cp "$WORK/pki/ca.pem" "$DATA/mitm/upstream-ca.pem"

pkill -f mitm-vm-origin.py >/dev/null 2>&1 || true
python3 /tmp/mitm-vm-origin.py 18443 "$WORK/pki/origin.pem" "$WORK/pki/origin-key.pem" \
    "$EVID/02-origin-requests.log" > "$EVID/02-origin.log" 2>&1 &
ORIGIN_PID=$!

pkill -f mitm-vm-socks5-relay.py >/dev/null 2>&1 || true
REMAP="$TEST_HOST:443=127.0.0.1:18443" \
    python3 /tmp/mitm-vm-socks5-relay.py 18888 > "$EVID/02-socks5-relay.log" 2>&1 &
RELAY_PID=$!
sleep 1
kill -0 "$ORIGIN_PID" 2>/dev/null && result origin_server=ok || result origin_server=fail
kill -0 "$RELAY_PID" 2>/dev/null && result socks5_relay=ok || result socks5_relay=fail

log "== 3. 配置档案：规则全部走 SOCKS5 节点（这样域名才会被分配 fake-IP）=="
mkdir -p "$DATA/profiles" "$DATA/mitm" "$(dirname "$PREFS")"
cat > "$DATA/profiles/e2e.yaml" <<YAML
proxies:
  - name: LOCAL
    type: socks5
    server: 127.0.0.1
    port: 18888
proxy-groups:
  - name: PROXY
    type: select
    proxies: [LOCAL]
rules:
  - DOMAIN,$TEST_HOST,PROXY
  - URL-REGEX,^https://$TEST_HOST/blocked$,REJECT
  - MATCH,DIRECT
YAML
cp "$DATA/profiles/e2e.yaml" "$DATA/profile.yaml"
cat > "$DATA/profiles.json" <<'JSON'
{
  "entries": [
    {
      "name": "E2E",
      "id": "e2e",
      "mode": "text",
      "url": "",
      "updatedAt": 816600000.0
    }
  ],
  "activeID": "e2e"
}
JSON
# 只清抓包现场；**不能删 mitm/**：上面刚把测试 CA 放进 mitm/upstream-ca.pem，
# 删掉会让 NE 报「读取上游信任根失败」，上游 TLS 就回 502。
rm -rf "$DATA/mitm-capture"

log "== 4. 注入 MITM 设置（UserDefaults）=="
# App 是沙盒应用：偏好设置在该容器里，直接改 plist + 杀 cfprefsd。
python3 - "$PREFS" "$REWRITE_JSON" <<'PY'
import os, plistlib, sys
prefs_path, rewrite_path = sys.argv[1], sys.argv[2]
if os.path.exists(prefs_path):
    with open(prefs_path, "rb") as fh:
        prefs = plistlib.load(fh)
else:
    prefs = {}
with open(rewrite_path) as fh:
    prefs["mitm.rewrite"] = fh.read()
prefs["mitm.enabled"] = True
prefs["mitm.hostnames"] = __import__("os").environ.get("TEST_HOST", "example.org")
prefs["mitm.capture"] = True
prefs["mitm.scriptRequest"] = ("function processRequest(ctx) {"
                               " ctx.headers['X-Mitm-Script-Req'] = '1'; return ctx; }")
prefs["mitm.scriptResponse"] = ("function processResponse(ctx) {"
                                " ctx.headers['X-Mitm-Script-Resp'] = 'yes'; return ctx; }")
prefs["mitm.upstreamCAPath"] = os.path.expanduser(
    "~/Library/Group Containers/KLU8GF65GP.com.alick.flame/data/mitm/upstream-ca.pem")
# fake-IP 模式：DnsProxy 只有拿到上游列表才启动；没有它，域名在 TUN 路径
# 里退化成真实 IP，NE 只看到 IP 字面量，MITM 就无从按域名决策。
# 分流规则：只有测试域名走节点（这样它才被分配 fake-IP），其余直连。
# App 把 sdp.merged.rules 原样写进 ne-config.json 的 rules。
host = os.environ.get("TEST_HOST", "example.org")
prefs["sdp.merged.rules"] = [
    {"type": "domain", "value": host, "outbound": "PROXY", "comment": "mitm-e2e",
     "enabled": "true", "extended": "false"},
    {"type": "url-regex", "value": f"^https://{host}/blocked$", "outbound": "REJECT",
     "comment": "mitm-e2e", "enabled": "true", "extended": "false"},
    {"type": "final", "value": "", "outbound": "direct", "comment": "",
     "enabled": "true", "extended": "false"},
]
# 清掉历史测试残留的节点/选择，避免旧规则与旧节点混进来
for stale in ("sdp.merged.configs", "sdp.merged.selections"):
    prefs.pop(stale, None)
prefs["sdp.merged.dnsMode"] = "custom"
prefs["sdp.merged.dnsServers"] = ["223.5.5.5", "192.168.64.1"]
with open(prefs_path, "wb") as fh:
    plistlib.dump(prefs, fh)
print("prefs updated:", prefs.get("mitm.enabled"), prefs.get("mitm.hostnames").splitlines())
PY
killall -u "$(id -un)" cfprefsd >/dev/null 2>&1 || true
sleep 1

log "== 5. 启动 App + 等隧道 Connected =="
open -a /Applications/Flame.app --args --vpn-on
CONNECTED=0
for _ in $(seq 1 90); do
    if scutil --nc list 2>/dev/null | grep -q "(Connected).*com.alick.flame"; then
        CONNECTED=1; break
    fi
    sleep 1
done
result tunnel_connected="$CONNECTED"
scutil --nc list > "$EVID/03-vpn-connected.txt" 2>&1 || true
if [ "$CONNECTED" != "1" ]; then
    pgrep -fl Flame > "$EVID/03-process.txt" 2>&1 || true
    tail -40 "$GROUP/flame-ne.log" > "$EVID/03-ne-tail.txt" 2>&1 || true
    log "隧道未连上，终止"
    exit 1
fi
sleep 3

# 等 DNS 走隧道：新域名的首次解析应该拿到 fake-IP（198.18.0.0/16），
# 否则请求会绕过隧道直连，测不到 MITM。
FAKE_IP_OK=0
for _ in $(seq 1 30); do
    ip=$(dscacheutil -q host -a name $TEST_HOST 2>/dev/null | awk '/ip_address/{print $2; exit}')
    case "$ip" in
        198.18.*) FAKE_IP_OK=1; break ;;
    esac
    sleep 1
done
result dns_fake_ip="$FAKE_IP_OK ($TEST_HOST → ${ip:-none})"

CA="$DATA/mitm/ca-cert.pem"
if [ -f "$CA" ]; then
    result ca_generated=ok
    cp "$CA" "$EVID/ca-cert.pem"
    openssl x509 -in "$CA" -noout -subject -issuer > "$EVID/04-ca.txt" 2>&1 || true
else
    result ca_generated=fail
    log "CA 没有生成"
    tail -60 "$GROUP/flame-ne.log" > "$EVID/04-ne-tail.txt" 2>&1 || true
    exit 1
fi

# CA 路径里有空格（Group Containers），必须每次都带引号传参。
curl_mitm() { curl --cacert "$CA" --max-time 30 -sS "$@"; }
curl_mitm_plain() { curl --cacert "$CA" --max-time 15 -sS "$@"; }

log "== 6. TUN 路径：MITM 解密 =="
code=$(curl_mitm -o "$EVID/10-tun-body.html" -w '%{http_code}' https://$TEST_HOST/hello 2>"$EVID/10-tun-curl.err")
result tun_https_status="$code"
grep -q "SDP-ORIGIN path=/hello" "$EVID/10-tun-body.html" 2>/dev/null \
    && result tun_upstream_body=ok || result tun_upstream_body=mismatch
head -c 200 "$EVID/10-tun-body.html" > "$EVID/10-tun-body-head.txt" 2>/dev/null || true

grep -aE "\[mitm\]|\[timing\]|SOCKS|socks" "$GROUP/flame-ne.log" | tail -30 > "$EVID/10b-ne-after-tun.txt" 2>&1 || true
log "== 7. 客户端看到的证书 issuer =="
printf '' | openssl s_client -connect $TEST_HOST:443 -servername $TEST_HOST -CAfile "$CA" >"$EVID/11-sclient.txt" 2>&1
ISSUER=$(openssl x509 -in <(printf '' | openssl s_client -connect $TEST_HOST:443 -servername $TEST_HOST 2>/dev/null) -noout -issuer 2>/dev/null || true)
echo "issuer: $ISSUER" > "$EVID/11-issuer.txt"
case "$ISSUER" in
    *"SDP MITM"*) result mitm_issuer=ok ;;
    *) result mitm_issuer="$ISSUER" ;;
esac

log "== 8. 不信任 MITM CA 时必须失败（证明真的被解密）=="
if curl --max-time 15 -sS -o /dev/null https://$TEST_HOST/ 2>"$EVID/12-untrusted.err"; then
    result untrusted_curl=unexpected-success
else
    result untrusted_curl=failed-as-expected
fi

log "== 9. Map Local 改写 =="
local_body=$(curl_mitm_plain https://$TEST_HOST/mitm-local 2>"$EVID/13-local.err" || true)
echo "$local_body" > "$EVID/13-local-body.txt"
if [ "$local_body" = "SDP-MITM-LOCAL-OK" ]; then result map_local=ok; else result map_local="$local_body"; fi

log "== 10. URL 改写 + 响应头改写 =="
hooks=$(curl_mitm -D "$EVID/14-rewrite-headers.txt" -o "$EVID/14-rewrite-body.txt" -w '%{http_code}' https://$TEST_HOST/rewritten 2>"$EVID/14-rewrite.err")
result url_rewrite_status="$hooks"
grep -q "SDP-ORIGIN path=/index.html" "$EVID/14-rewrite-body.txt" 2>/dev/null \
    && result url_rewrite_seen_by_origin=ok || result url_rewrite_seen_by_origin=mismatch
if grep -qi "X-Mitm-E2E: yes" "$EVID/14-rewrite-headers.txt"; then
    result response_header_rewrite=ok
else
    result response_header_rewrite=missing
fi
grep -i "x-mitm-e2e" "$EVID/14-rewrite-headers.txt" > "$EVID/14-x-mitm.txt" 2>/dev/null || true

log "== 10.5 QuickJS 脚本（请求/响应头）=="
curl_mitm -D "$EVID/14b-script-headers.txt" -o "$EVID/14b-script-body.txt" \
    "https://$TEST_HOST/script" 2>"$EVID/14b-script.err" || true
if grep -qi "x-mitm-script-resp: yes" "$EVID/14b-script-headers.txt" 2>/dev/null; then
    result script_response_header=ok
else
    result script_response_header=missing
fi
if grep -q "script=1" "$EVID/14b-script-body.txt" 2>/dev/null; then
    result script_request_header=ok
else
    result script_request_header=missing
fi

log "== 11. 系统代理入口（LocalProxyServer CONNECT → MITM）=="
proxy_code=$(curl -x http://127.0.0.1:11096 --cacert "$CA" --max-time 30 -sS \
    -o "$EVID/15-sysproxy-body.html" -w '%{http_code}' https://$TEST_HOST/sysproxy 2>"$EVID/15-sysproxy.err")
result sysproxy_status="$proxy_code"

grep -aE "\[mitm\]|\[timing\]|SOCKS|socks" "$GROUP/flame-ne.log" | tail -40 > "$EVID/15b-ne-after-proxy.txt" 2>&1 || true

log "== 11.5 长尾场景（大 body / POST / gzip / 并发）=="
# 1) 大 body：完整性用源站给的 X-Sha256 校验
curl_mitm -D "$EVID/20-large-head.txt" -o "$EVID/20-large.bin" \
    "https://$TEST_HOST/large?size=200000" 2>"$EVID/20-large.err"
expected=$(grep -i "x-sha256:" "$EVID/20-large-head.txt" | awk '{print $2}' | tr -d '\r')
actual=$(shasum -a 256 "$EVID/20-large.bin" | awk '{print $1}')
if [ "$expected" = "$actual" ] && [ -n "$expected" ]; then
    result large_body_integrity=ok
else
    result large_body_integrity="mismatch expected=$expected actual=$actual"
fi

# 2) POST 300KB：源站回显长度与 sha，证明请求 body 被完整转发
head -c 300000 /dev/urandom > "$WORK/upload.bin"
upload_sha=$(shasum -a 256 "$WORK/upload.bin" | awk '{print $1}')
upload_body=$(curl_mitm -X POST --data-binary "@$WORK/upload.bin" \
    "https://$TEST_HOST/echo" 2>"$EVID/21-upload.err")
echo "$upload_body" > "$EVID/21-upload.txt"
if [ "$upload_body" = "SDP-ECHO len=300000 sha=$upload_sha" ]; then
    result post_body_forward=ok
else
    result post_body_forward="mismatch $upload_body"
fi

# 3) gzip：客户端解压后内容正确（引擎不解除压缩，原样转发）
gzip_body=$(curl_mitm --compressed "https://$TEST_HOST/gzip" 2>"$EVID/22-gzip.err" || true)
if printf '%s' "$gzip_body" | head -c 8 | grep -q "GZIP-OK"; then
    result gzip_passthrough=ok
else
    result gzip_passthrough="mismatch ${#gzip_body} bytes"
fi

# 4) 并发 8 条：验证 MITM 服务端/事务存储/抓包写入的并发安全
: > "$EVID/23-concurrent-codes.txt"
# 只等 curl：脚本里 origin/relay 也是后台进程，裸 wait 会一直等到它们退出。
CURL_PIDS=()
for i in $(seq 1 8); do
    curl --cacert "$CA" --max-time 30 -sS -o /dev/null \
        -w "%{http_code}\n" "https://$TEST_HOST/hello?i=$i" \
        >> "$EVID/23-concurrent-codes.txt" 2>/dev/null &
    CURL_PIDS+=($!)
done
for pid in "${CURL_PIDS[@]}"; do wait "$pid"; done
ok_count=$(grep -c "^200$" "$EVID/23-concurrent-codes.txt" || true)
if [ "$ok_count" = "8" ]; then result concurrent_8_ok=ok; else result concurrent_8_ok="$ok_count/8"; fi

# 4.5) 请求头改写：源站日志应看到 X-Mitm-E2E-Request: 1
if grep -q "hdr=1" "$EVID/02-origin-requests.log" 2>/dev/null; then
    result request_header_rewrite=ok
else
    result request_header_rewrite="missing"
fi

# 4.6) HTTP 规则 REJECT：应回 403 且不建上游连接
blocked_before=$(grep -c " /blocked " "$EVID/02-origin-requests.log" 2>/dev/null || echo 0)
blocked_code=$(curl_mitm -o /dev/null -w '%{http_code}' "https://$TEST_HOST/blocked" 2>"$EVID/26-blocked.err" || true)
blocked_after=$(grep -c " /blocked " "$EVID/02-origin-requests.log" 2>/dev/null || echo 0)
if [ "$blocked_code" = "403" ] && [ "$blocked_before" = "$blocked_after" ]; then
    result http_rule_reject=ok
else
    result http_rule_reject="code=$blocked_code upstream=$blocked_before->$blocked_after"
fi

# 5) 流式响应（chunked / SSE 同形）
stream_body=$(curl_mitm "https://$TEST_HOST/stream" 2>"$EVID/24-stream.err" || true)
printf '%s' "$stream_body" > "$EVID/24-stream.txt"
if printf '%s' "$stream_body" | grep -q "EVENT-2"; then
    result chunked_stream=ok
else
    result chunked_stream="mismatch ${#stream_body} bytes"
fi

# 6) WebSocket 升级（101 + 文本帧回显）：验证 Upgrade 头没被引擎的
#    Connection: close 改坏，以及 101 之后按原始字节双向透传。
ws_out=$(python3 - "$TEST_HOST" "$CA" <<'PYWS' 2>&1
import base64, os, socket, ssl, sys
host, ca = sys.argv[1], sys.argv[2]
ctx = ssl.create_default_context(cafile=ca)
raw = socket.create_connection((host, 443), timeout=10)
stream = ctx.wrap_socket(raw, server_hostname=host)
key = base64.b64encode(os.urandom(16)).decode()
request = ("GET /ws HTTP/1.1\r\n"
           f"Host: {host}\r\n"
           "Upgrade: websocket\r\n"
           "Connection: Upgrade\r\n"
           f"Sec-WebSocket-Key: {key}\r\n"
           "Sec-WebSocket-Version: 13\r\n\r\n")
stream.sendall(request.encode())
response = b""
while b"\r\n\r\n" not in response:
    chunk = stream.recv(4096)
    if not chunk:
        break
    response += chunk
head, _, rest = response.partition(b"\r\n\r\n")
status_line = head.split(b"\r\n")[0]
payload = b"WS-OK"
mask = os.urandom(4)
masked = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
stream.sendall(bytes([0x81, 0x80 | len(payload)]) + mask + masked)
frame = rest
while len(frame) < 2 + len(payload):
    frame += stream.recv(4096)
length = frame[1] & 0x7F
echo = frame[2:2 + length]
print("WS_STATUS", status_line.decode(errors="replace"))
print("WS_ECHO", echo.decode(errors="replace"))
PYWS
)
echo "$ws_out" > "$EVID/25-websocket.txt"
if printf '%s' "$ws_out" | grep -q "101" && printf '%s' "$ws_out" | grep -q "WS_ECHO WS-OK"; then
    result websocket_echo=ok
else
    result websocket_echo="fail $ws_out"
fi

log "== 11.7 HTTP/2（下游 h2 → 上游 h1 翻译）=="
curl --http2 --cacert "$CA" --max-time 30 -sS -D "$EVID/27-h2-headers.txt" \
    -o "$EVID/27-h2-body.txt" "https://$TEST_HOST/hello" 2>"$EVID/27-h2.err"
if grep -q "HTTP/2 200" "$EVID/27-h2-headers.txt" 2>/dev/null \
   && grep -q "SDP-ORIGIN path=/hello" "$EVID/27-h2-body.txt" 2>/dev/null; then
    result h2_get=ok
else
    result h2_get="fail $(head -1 "$EVID/27-h2-headers.txt" 2>/dev/null)"
fi

h2_local=$(curl --http2 --cacert "$CA" --max-time 30 -sS "https://$TEST_HOST/mitm-local" 2>"$EVID/27b-h2-local.err" || true)
if [ "$h2_local" = "SDP-MITM-LOCAL-OK" ]; then result h2_map_local=ok; else result h2_map_local="mismatch $h2_local"; fi

head -c 100000 /dev/urandom > "$WORK/upload-h2.bin"
h2_upload_sha=$(shasum -a 256 "$WORK/upload-h2.bin" | awk '{print $1}')
h2_upload=$(curl --http2 --cacert "$CA" --max-time 30 -sS -X POST \
    --data-binary "@$WORK/upload-h2.bin" "https://$TEST_HOST/echo" 2>"$EVID/27c-h2-post.err" || true)
if [ "$h2_upload" = "SDP-ECHO len=100000 sha=$h2_upload_sha" ]; then
    result h2_post=ok
else
    result h2_post="mismatch $h2_upload"
fi

# h2 多路复用：同一连接上并发 4 条（curl 8 的 --parallel 走同一 h2 连接）
: > "$EVID/27d-h2-parallel-codes.txt"
for i in 1 2 3 4; do
    curl --http2 --cacert "$CA" --max-time 30 -sS -o /dev/null \
        -w "%{http_code}\n" "https://$TEST_HOST/hello?h2=$i" \
        >> "$EVID/27d-h2-parallel-codes.txt" 2>/dev/null &
done
sleep 3
h2_ok=$(grep -c "^200$" "$EVID/27d-h2-parallel-codes.txt" 2>/dev/null || true)
if [ "$h2_ok" = "4" ]; then result h2_parallel=ok; else result h2_parallel="$h2_ok/4"; fi

log "== 12. 抓包落盘 =="
python3 - "$DATA/mitm-capture" > "$EVID/16-capture.txt" 2>&1 <<'PY'
import glob, json, os, sys
root = sys.argv[1]
sessions = sorted(glob.glob(os.path.join(root, "*")))
print("sessions:", len(sessions))
for session in sessions:
    records = [p for p in glob.glob(os.path.join(session, "*.json"))
               if os.path.basename(p) != "meta.json"]
    print("session", os.path.basename(session), "records:", len(records))
    for path in sorted(records):
        with open(path) as fh:
            record = json.load(fh)
        print(" ", record.get("sequence"), record.get("host"), record.get("path"),
              "status=", record.get("status"),
              "headers=", bool(record.get("headersKey")),
              "respBody=", bool(record.get("responseBody")),
              "notes=", record.get("notes"))
PY
cat "$EVID/16-capture.txt"
recs=$(grep -c "status=" "$EVID/16-capture.txt" 2>/dev/null || echo 0)
result capture_records="$recs"

log "== 13. NE 日志里的 MITM 行 =="
grep -a "mitm\|MITM" "$GROUP/flame-ne.log" 2>/dev/null | tail -40 > "$EVID/17-ne-mitm.log" || true

tail -600 "$GROUP/flame-ne.log" > "$EVID/19-ne-tail.txt" 2>&1 || true
pkill -f mitm-vm-socks5-relay.py >/dev/null 2>&1 || true
sleep 1

log "== 14. 收尾：停隧道，保留 App/证书现场供复查 =="
scutil --nc stop "SDP" >/dev/null 2>&1 || true
sleep 1
scutil --nc list > "$EVID/18-vpn-after.txt" 2>&1 || true
kill "$RELAY_PID" "$ORIGIN_PID" >/dev/null 2>&1 || true
pkill -f mitm-vm-socks5-relay.py >/dev/null 2>&1 || true
pkill -f mitm-vm-origin.py >/dev/null 2>&1 || true

log "== 完成 =="
echo "EVIDENCE_DIR=$EVID"
