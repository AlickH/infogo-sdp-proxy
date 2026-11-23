#!/bin/bash
# AnyTLS `client-fingerprint: chrome` 自检。
#
# 客户端全部是生产代码：AnyTLSDialer（普通 TLS 链路）→ RealityTLS.mm 里 opt-in
# 的通用 Chrome 指纹路径（自建 Chrome 120 形态 ClientHello，含 ECH GREASE /
# BoringSSL padding，握手后仍是普通 TLS 记录层）→ AnyTLS 会话/流/UOT。
#
# 三类断言：
#   1. ClientHello 原始字节对比（抓包 vs uTLS 参考）：
#      - 用 Python 服务端抓 AnyTLS + chrome 线上发出的 ClientHello；
#      - 与 Tools/ClientFingerprintReference（mihomo v1.19.34 实际依赖的
#        metacubex/utls 渲染器）的 HelloChrome_120 参考做逐字段 / 扩展顺序 /
#        JA3 / 随机字段归一化后逐字节对比（Tools/client_fingerprint_compare.py）；
#      - 默认路径（无 client-fingerprint）抓包：断言 ClientHello **不含**
#        ECH GREASE（0xfe0d）/ padding（0x0015）/ ALPS（0x4469），且与 Chrome
#        120 参考不一致——证明默认路径没有偷偷套 chrome 指纹。
#   2. 真实 mihomo anytls inbound（TLS 1.3，自签证书）E2E：
#      - tcp 64/1200/8192/65536B 逐字节回显；
#      - 显式 alpn 透传（--config alpn=http/1.1）1200B；
#      - UOT（UDP-over-TCP）32/1200B；
#      - 默认路径（无指纹）1200B 回归；
#      - 负向：skip-cert-verify=false 时自签证书必须明确失败（有界 ≤25s）。
#   3. 注册期拒绝矩阵（生产 supports()/supportsChaining）：
#      - firefox/safari/ios/android/edge/random/未知 → 拒绝；
#      - 与 ShadowTLS/Restls/JLS（各自占外层 TLS）、ECH/mTLS/pinning/
#        name-cert-verify（BoringTLS 的 ClientHello 修饰器）、REALITY、mux、
#        client-metadata 组合 → 拒绝；chrome 节点不支持链式拨号；
#      - 组合错误在 connect 时立即（≤2s）给出可读原因。
#
# 与 scripts/run-anytls-ech-selftest.sh 的分工：那个脚本覆盖 ECH（BoringTLS
# 的 SSL_set1_ech_config_list），本脚本覆盖 chrome 指纹（自建 ClientHello 的
# 另一条 TLS 引擎），两者互斥（本脚本用拒绝矩阵守住）。
#
# 依赖：swiftc、clang++、python3、openssl、go（module cache 里已有
# metacubex/utls；GOPROXY=off 也可构建）、build/servers/mihomo/mihomo。
# 端口/证书每次动态生成，可重复跑；缺依赖明确非 0 退出，不假 PASS。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh

ROOT="$PWD"
D="$ROOT/build/anytls-fingerprint"
FW="$SELFTEST_TRANSPORT_FW"
PY="${PYTHON:-python3}"
OPENSSL="${OPENSSL:-openssl}"
MIHOMO="${MIHOMO:-$ROOT/build/servers/mihomo/mihomo}"
GO="${GO:-go}"
BIN="$D/anytls-fp-probe"

mkdir -p "$D/obj" "$D/work"

PIDS=()
cleanup() {
    for pid in "${PIDS[@]:-}"; do
        kill "$pid" 2>/dev/null || true
    done
    wait 2>/dev/null || true
}
trap cleanup EXIT

fail() { echo ""; echo "FAIL $*"; exit 1; }
info() { echo ""; echo "==> $*"; }

free_port() {
    "$PY" - <<'PYPORT'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PYPORT
}

# 并发开发时别的 agent 可能在编译窗口内改源码（swiftc/clang 会报
# "input file ... was modified during the build"），重试即可。
retry_build() {
    local attempt=1
    while true; do
        if "$@"; then return 0; fi
        if [ "$attempt" -ge 3 ]; then return 1; fi
        echo "  编译失败（可能有并发修改），重试 $attempt/3"
        attempt=$((attempt + 1))
        sleep 1
    done
}

wait_for_log() { # file pattern label
    local file="$1" pattern="$2" label="$3" i
    for i in $(seq 1 400); do
        if grep -q "$pattern" "$file" 2>/dev/null; then return 0; fi
        sleep 0.05
    done
    echo "服务端启动失败：$label"
    cat "$file" 2>/dev/null || true
    exit 1
}

# ── 依赖检查 ─────────────────────────────────────────────────────────
info "依赖检查"
command -v "$PY" >/dev/null 2>&1 || fail "缺少 python3"
command -v swiftc >/dev/null 2>&1 || fail "缺少 swiftc"
command -v clang++ >/dev/null 2>&1 || fail "缺少 clang++"
command -v "$OPENSSL" >/dev/null 2>&1 || fail "缺少 openssl"
command -v "$GO" >/dev/null 2>&1 || fail "缺少 go"
[ -x "$MIHOMO" ] || fail "缺少 mihomo 二进制：${MIHOMO}（可用 MIHOMO=... 覆盖）"
[ -f "$FW/SDPTransport.framework/SDPTransport" ] \
    || fail "缺少 SDPTransport：$FW/SDPTransport.framework/SDPTransport"

# ── 1) uTLS Chrome 参考 ClientHello ─────────────────────────────────
info "编译 uTLS Chrome 参考（metacubex/utls，mihomo v1.19.34 实际依赖；GOPROXY=off）"
(
    cd Tools/ClientFingerprintReference
    env GOPROXY=off GOSUMDB=off GOFLAGS=-mod=mod "$GO" build -o "$D/cf-reference" .
) || fail "uTLS 参考编译失败（module cache 需要 metacubex/utls v1.9.0-alpha.1）"
"$D/cf-reference" example.com > "$D/reference.json" \
    || fail "uTLS 参考生成失败"
"$PY" - "$D/reference.json" <<'PYREF' || fail "uTLS 参考 JSON 不完整"
import json, sys
data = json.load(open(sys.argv[1]))
assert data["sni"] == "example.com"
assert len(data["canonical"]) == 4, data["canonical"]
assert len(data["stock"]["hello"]) > 0
print("  uTLS 参考：canonical %d 份（ECH payload %s），stock %d 字节"
      % (len(data["canonical"]),
         [x["wire_payload"] for x in data["canonical"]],
         len(data["stock"]["hello"]) // 2))
PYREF

# ── 2) 编译生产代码探针 ──────────────────────────────────────────────
info "编译 AnyTLS 指纹探针（生产 AnyTLSDialer + RealityTLS.mm Chrome 引擎）"
CXXFLAGS=(-O2 -fobjc-arc -fblocks -std=gnu++17
          "${SELFTEST_INCLUDES[@]}"
          -I "$FW/SDPTransport.framework/Headers")
retry_build clang++ "${CXXFLAGS[@]}" -c ne/Proxy/Core/BoringTLS.mm \
    -o "$D/obj/BoringTLS.o" || fail "BoringTLS.mm 编译失败"
# AnyTLSDialer 的 shadow-tls/restls/jls 选项类型与 chrome 握手都来自 RealityTLS。
retry_build clang++ "${CXXFLAGS[@]}" -c ne/Proxy/Reality/RealityTLS.mm \
    -o "$D/obj/RealityTLS.o" || fail "RealityTLS.mm 编译失败"
retry_build clang++ "${CXXFLAGS[@]}" -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm \
    -o "$D/obj/QUICTLSBridge.o" || fail "QUICTLSBridge.mm 编译失败"
retry_build swiftc -O -swift-version 6 -suppress-warnings \
    -Xfrontend -strict-concurrency=minimal -D BORING_TLS \
    -I ne -I "$FW/SDPTransport.framework/Headers" "${SELFTEST_INCLUDES[@]}" \
    -import-objc-header Tools/TLSCoreSelfTest/bridge.h \
    Tools/AnyTLSSelfTest/main.swift \
    ne/Proxy/Core/ProxyStream.swift \
    ne/Proxy/Core/ProxyTransport.swift \
    ne/Proxy/Core/BoringTLSStream.swift \
    ne/Proxy/Core/ShadowTLS.swift \
    ne/Proxy/Core/Blake3.swift \
    ne/Proxy/Core/Restls.swift \
    ne/Proxy/Core/JLS.swift \
    ne/Proxy/Core/SOCKS5Address.swift \
    ne/Proxy/AnyTLS/AnyTLSDialer.swift \
    ne/Proxy/AnyTLS/AnyTLSPadding.swift \
    ne/Merged/Core/Diag.swift \
    "$D/obj/BoringTLS.o" "$D/obj/RealityTLS.o" "$D/obj/QUICTLSBridge.o" \
    -F "$FW" -framework SDPTransport \
    -framework Network -framework Security -framework Foundation -lc++ \
    -Xlinker -rpath -Xlinker "$FW" \
    -o "$BIN" || fail "AnyTLS 指纹探针编译失败"

# ── 3) 抓 ClientHello：AnyTLS + chrome vs 默认路径 ──────────────────
info "抓取线上 ClientHello 原始字节（Python 服务端只收不回）"
cat > "$D/capture_server.py" <<'PYCAP'
import socket, sys
port, outpath = int(sys.argv[1]), sys.argv[2]
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(1)
print("READY", flush=True)
conn, _ = srv.accept()
conn.settimeout(5)
try:
    header = b""
    while len(header) < 5:
        chunk = conn.recv(5 - len(header))
        if not chunk:
            break
        header += chunk
    if len(header) == 5:
        length = int.from_bytes(header[3:5], "big")
        body = b""
        while len(body) < length:
            chunk = conn.recv(length - len(body))
            if not chunk:
                break
            body += chunk
        with open(outpath, "w") as fh:
            fh.write((header + body).hex() + "\n")
finally:
    # 回一条 fatal handshake_failure alert，客户端的握手流程立刻明确失败。
    try:
        conn.sendall(bytes([0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]))
    except OSError:
        pass
    conn.close()
    srv.close()
PYCAP

capture_hello() { # label outhex [probe options...]
    local label="$1" out="$2"; shift 2
    local port
    port="$(free_port)"
    rm -f "$out" "$D/capture.log"
    "$PY" "$D/capture_server.py" "$port" "$out" > "$D/capture.log" 2>&1 &
    local pid=$!
    PIDS+=("$pid")
    wait_for_log "$D/capture.log" READY "ClientHello 抓包服务端（${label}）"
    "$BIN" hello --server 127.0.0.1 --port "$port" --password anytls-pass \
        --sni example.com --skip-cert-verify true \
        --target-host 127.0.0.1 --target-port 80 --timeout 20 "$@" \
        > "$D/hello-$label.log" 2>&1 \
        || { echo "抓包用例失败（${label}）"; cat "$D/hello-$label.log"; exit 1; }
    for _ in $(seq 1 200); do [ -s "$out" ] && break; sleep 0.05; done
    [ -s "$out" ] || fail "没有抓到 ClientHello 原始字节（${label}）"
    kill "$pid" 2>/dev/null || true
    echo "  抓到 $(($(wc -c < "$out") / 2)) 字节 TLS 记录（${label}）"
}

capture_hello chrome "$D/ours-chrome.hex" --client-fingerprint chrome
capture_hello firefox "$D/ours-firefox.hex" --client-fingerprint firefox-120
capture_hello safari "$D/ours-safari.hex" --client-fingerprint safari-16
capture_hello chrome133 "$D/ours-chrome133.hex" --client-fingerprint chrome-133
capture_hello firefox148 "$D/ours-firefox148.hex" --client-fingerprint firefox-148
capture_hello safari26 "$D/ours-safari26.hex" --client-fingerprint safari-26
capture_hello default "$D/ours-default.hex"

info "AnyTLS + chrome ClientHello vs uTLS HelloChrome_120（逐字段/JA3/归一化逐字节）"
"$PY" Tools/client_fingerprint_compare.py \
    --ours "$D/ours-chrome.hex" --reference "$D/reference.json" \
    --sni example.com --report "$D/clienthello-compare.log" \
    || fail "AnyTLS + chrome 的 ClientHello 与 uTLS 参考对比失败"

info "AnyTLS + firefox-120 ClientHello vs uTLS HelloFirefox_120"
FF_TAG=$("$PY" Tools/firefox_fingerprint_compare.py --ours "$D/ours-firefox.hex" \
    --print-payload-before-tag)
(cd Tools/ClientFingerprintReference \
    && GOPROXY=off "$GO" run . --firefox example.com "$FF_TAG") \
    > "$D/firefox-reference.json" || fail "Firefox uTLS 参考生成失败"
"$PY" Tools/firefox_fingerprint_compare.py --ours "$D/ours-firefox.hex" \
    --reference "$D/firefox-reference.json" \
    || fail "AnyTLS + firefox-120 的 ClientHello 与 uTLS 参考对比失败"

info "AnyTLS + safari-16 ClientHello vs uTLS HelloSafari_16_0"
(cd Tools/ClientFingerprintReference \
    && GOPROXY=off "$GO" run . --safari example.com) \
    > "$D/safari-reference.json" || fail "Safari uTLS 参考生成失败"
"$PY" Tools/safari_fingerprint_compare.py "$D/ours-safari.hex" \
    "$D/safari-reference.json" \
    || fail "AnyTLS + safari-16 的 ClientHello 与 uTLS 参考对比失败"

info "AnyTLS + chrome-133 ClientHello vs uTLS HelloChrome_133"
C133_TAG=$("$PY" Tools/firefox_fingerprint_compare.py --ours "$D/ours-chrome133.hex" \
    --print-payload-before-tag)
(cd Tools/ClientFingerprintReference \
    && GOPROXY=off "$GO" run . --chrome133 example.com "$C133_TAG") \
    > "$D/chrome133-reference.json" || fail "Chrome 133 uTLS 参考生成失败"
"$PY" Tools/chrome133_fingerprint_compare.py "$D/ours-chrome133.hex" \
    "$D/chrome133-reference.json" \
    || fail "AnyTLS + chrome-133 的 ClientHello 与 uTLS 参考对比失败"

info "AnyTLS + firefox-148 ClientHello vs uTLS HelloFirefox_148"
FF148_TAG=$("$PY" Tools/firefox_fingerprint_compare.py --ours "$D/ours-firefox148.hex" \
    --print-payload-before-tag)
(cd Tools/ClientFingerprintReference \
    && GOPROXY=off "$GO" run . --firefox148 example.com "$FF148_TAG") \
    > "$D/firefox148-reference.json" || fail "Firefox 148 uTLS 参考生成失败"
"$PY" Tools/firefox148_fingerprint_compare.py "$D/ours-firefox148.hex" \
    "$D/firefox148-reference.json" \
    || fail "AnyTLS + firefox-148 的 ClientHello 与 uTLS 参考对比失败"

info "AnyTLS + safari-26 ClientHello vs uTLS HelloSafari_26_3"
(cd Tools/ClientFingerprintReference \
    && GOPROXY=off "$GO" run . --safari26 example.com) \
    > "$D/safari26-reference.json" || fail "Safari 26 uTLS 参考生成失败"
"$PY" Tools/safari_fingerprint_compare.py "$D/ours-safari26.hex" \
    "$D/safari26-reference.json" \
    || fail "AnyTLS + safari-26 的 ClientHello 与 uTLS 参考对比失败"

info "默认路径（无 client-fingerprint）ClientHello 回归：不得带 chrome 特征"
"$PY" - "$D/ours-default.hex" <<'PYDEFAULT' \
    || fail "默认路径 ClientHello 带有 chrome 指纹特征"
import sys
raw = bytes.fromhex("".join(open(sys.argv[1]).read().split()))
assert len(raw) >= 5 and raw[0] == 0x16, "不是 TLS 握手记录"
record_len = int.from_bytes(raw[3:5], "big")
payload = raw[5:]
assert payload[0] == 0x01, "记录内容不是 ClientHello"
hs_len = int.from_bytes(payload[1:4], "big")
assert len(payload) == 4 + hs_len, "ClientHello 长度不符"
body = payload[4:]
pos = 2 + 32                                  # legacy_version + random
session_len = body[pos]; pos += 1 + session_len
cipher_len = int.from_bytes(body[pos:pos + 2], "big"); pos += 2 + cipher_len
comp_len = body[pos]; pos += 1 + comp_len
ext_total = int.from_bytes(body[pos:pos + 2], "big"); pos += 2
ext_end = pos + ext_total
assert ext_total > 0 and ext_end == len(body), "扩展表长度异常"
exts = []
while pos < ext_end:
    ext_type = int.from_bytes(body[pos:pos + 2], "big")
    ext_len = int.from_bytes(body[pos + 2:pos + 4], "big")
    exts.append(ext_type)
    pos += 4 + ext_len
forbidden = {0xFE0D: "ECH GREASE（encrypted_client_hello）",
             0x0015: "padding（BoringSSL BoringPaddingStyle）",
             0x4469: "ALPS"}
for ext_type, name in forbidden.items():
    assert ext_type not in exts, "默认路径 ClientHello 出现 chrome 特征扩展 %s" % name
print("  默认路径 ClientHello：%d 字节、%d 个扩展，无 ECH GREASE / padding / ALPS"
      % (len(raw), len(exts)))
print("PASS 默认路径 ClientHello 不含 chrome 特征扩展")
PYDEFAULT

# 默认路径也不应与 Chrome 120 参考「整体一致」：对比工具必须报 FAIL。
if "$PY" Tools/client_fingerprint_compare.py \
    --ours "$D/ours-default.hex" --reference "$D/reference.json" \
    --sni example.com > "$D/default-vs-chrome.log" 2>&1; then
    fail "默认路径 ClientHello 与 Chrome 120 参考完全一致（无指纹时不应有 chrome 指纹）"
fi
grep -q "^FAIL" "$D/default-vs-chrome.log" \
    || { echo "默认路径对比输出："; cat "$D/default-vs-chrome.log"; \
         fail "默认路径 ClientHello 对比既没 PASS 也没 FAIL（工具异常）"; }
echo "PASS 默认路径 ClientHello 与 Chrome 120 参考不一致（无 chrome 指纹）"

# ── 4) 真实 mihomo anytls inbound（TLS）─────────────────────────────
info "生成自签证书与启动 TCP/UDP 回显服务"
WORK="$D/work"
rm -rf "$WORK"
mkdir -p "$WORK/home" "$WORK/certs"
C="$WORK/certs"
"$OPENSSL" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$C/key.pem" -out "$C/cert.pem" -days 2 \
    -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
    >/dev/null 2>&1 || fail "自签证书生成失败"
cp "$C/cert.pem" "$C/key.pem" "$WORK/home/"

ECHO_PORT=$(free_port)
ANYTLS_PORT=$(free_port)
[ "$ECHO_PORT" != "$ANYTLS_PORT" ] || fail "端口冲突，重跑"

cat > "$WORK/echo.py" <<'PY'
import socket, sys, threading
port = int(sys.argv[1])
log_path = sys.argv[2]
lock = threading.Lock()

def logline(text):
    with lock:
        with open(log_path, "a") as log:
            log.write(text + "\n")

def tcp():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port))
    s.listen(64)
    while True:
        c, _ = s.accept()
        threading.Thread(target=pump, args=(c,), daemon=True).start()

def pump(c):
    try:
        while True:
            d = c.recv(65536)
            if not d:
                break
            c.sendall(d)
            logline("TCP_ECHO %d" % len(d))
    finally:
        c.close()

def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", port))
    while True:
        d, a = s.recvfrom(65535)
        s.sendto(d, a)
        logline("UDP_ECHO %d" % len(d))

threading.Thread(target=tcp, daemon=True).start()
threading.Thread(target=udp, daemon=True).start()
print("READY", flush=True)
threading.Event().wait()
PY
ECHO_LOG="$WORK/echo.log"
rm -f "$ECHO_LOG"
"$PY" "$WORK/echo.py" "$ECHO_PORT" "$ECHO_LOG" > "$WORK/echo-stdout.log" 2>&1 &
PIDS+=($!)
wait_for_log "$WORK/echo-stdout.log" READY "TCP/UDP echo"

info "启动 mihomo anytls inbound（TLS 1.3 自签证书）"
ANYTLS_PASSWORD="anytls-fp-pass"
cat > "$WORK/mihomo.yaml" <<EOF
mode: direct
log-level: info
ipv6: false

listeners:
  - name: anytls-fp
    type: anytls
    listen: 127.0.0.1
    port: $ANYTLS_PORT
    users:
      anytls-user: $ANYTLS_PASSWORD
    certificate: cert.pem
    private-key: key.pem
EOF
MIHOMO_LOG="$WORK/mihomo.log"
rm -f "$MIHOMO_LOG"
"$MIHOMO" -d "$WORK/home" -f "$WORK/mihomo.yaml" > "$MIHOMO_LOG" 2>&1 &
MIHOMO_PID=$!
PIDS+=($!)
wait_for_log "$MIHOMO_LOG" "AnyTLS\[anytls-fp\] proxy listening at: 127.0.0.1:$ANYTLS_PORT" \
    "mihomo anytls-fp"
echo "  mihomo anytls listener 就绪"

# ── 断言工具 ────────────────────────────────────────────────────────
probe_cmd() { # port subcommand [extra...]
    local port="$1"; shift
    local sub="$1"; shift
    "$BIN" "$sub" --server 127.0.0.1 --port "$port" \
        --password "$ANYTLS_PASSWORD" --sni localhost \
        --target-host 127.0.0.1 --target-port "$ECHO_PORT" "$@"
}

run_case() { # label port -- subcommand [extra...]
    local label="$1" port="$2"; shift 2
    [ "$1" = "--" ] && shift
    local out="$D/positive.log"
    rm -f "$out"
    echo ""
    echo "--- $label ---"
    local rc=0
    run_bounded 120 probe_cmd "$port" "$@" > "$out" 2>&1 || rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "FAIL ${label}（rc=${rc}）"
        cat "$out"
        exit 1
    fi
    cat "$out"
    grep -Fq "PASS" "$out" || { echo "FAIL ${label}：探针没有 PASS"; exit 1; }
    echo "PASS $label"
}

elapsed_le() { # actual max
    "$PY" - "$1" "$2" <<'PYCHECK'
import sys
actual, limit = float(sys.argv[1]), float(sys.argv[2])
raise SystemExit(0 if actual <= limit else 1)
PYCHECK
}

# 有界执行：探针自己也有超时，这里兜底防止任何路径挂死（函数不是可执行文件，
# 不能用 timeout 命令）。
run_bounded() { # seconds command...
    local seconds="$1"; shift
    "$@" &
    local pid=$!
    local waited=0
    local limit=$((seconds * 20))
    while kill -0 "$pid" 2>/dev/null; do
        if [ "$waited" -ge "$limit" ]; then
            kill -9 "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
            return 124
        fi
        sleep 0.05
        waited=$((waited + 1))
    done
    local rc=0
    wait "$pid" || rc=$?
    return "$rc"
}

# 负向（连到真实服务端）：必须明确失败、原因命中 needle、耗时 ≤ max_seconds。
expect_fail() { # label needle max_seconds port -- subcommand [extra...]
    local label="$1" needle="$2" max_seconds="$3" port="$4"; shift 4
    [ "$1" = "--" ] && shift
    local out="$D/negative.log" rc=0
    rm -f "$out"
    echo ""
    echo "--- $label ---"
    run_bounded 40 probe_cmd "$port" "$@" > "$out" 2>&1 || rc=$?
    if [ "$rc" -eq 124 ]; then
        echo "FAIL ${label}：探针超过 40s 仍无结果（负向失败必须有界）"
        cat "$out"
        exit 1
    fi
    if [ "$rc" -ne 0 ]; then
        echo "FAIL ${label}：预期明确失败，但探针判定未失败（rc=${rc}）"
        cat "$out"
        exit 1
    fi
    grep -Fq "PASS 负向用例按预期失败" "$out" \
        || { echo "FAIL ${label}：探针没有打印预期失败"; cat "$out"; exit 1; }
    if ! grep -Fq "$needle" "$out"; then
        echo "FAIL ${label}：失败原因不是「${needle}」"
        cat "$out"
        exit 1
    fi
    local measured
    measured=$(grep -m1 '^ELAPSED_SECONDS=' "$out" | sed 's/^ELAPSED_SECONDS=//')
    [ -n "$measured" ] || { echo "FAIL ${label}：没有耗时证据"; cat "$out"; exit 1; }
    elapsed_le "$measured" "$max_seconds" \
        || { echo "FAIL ${label}：失败耗时 ${measured}s 超过 ${max_seconds}s（有界性不满足）"; cat "$out"; exit 1; }
    grep -m1 "EXPECTED_FAILURE=" "$out"
    echo "PASS ${label}（有界失败 ${measured}s ≤ ${max_seconds}s）"
}

# 注册期拒绝：supports=false + 立即失败（≤2s）+ 原因命中 needle。
expect_config_reject() { # label needle port -- subcommand [extra...]
    local label="$1" needle="$2" port="$3"; shift 3
    [ "$1" = "--" ] && shift
    local out="$D/reject.log" rc=0
    rm -f "$out"
    echo ""
    echo "--- $label ---"
    run_bounded 40 probe_cmd "$port" "$@" --config-only > "$out" 2>&1 || rc=$?
    if [ "$rc" -eq 124 ]; then
        echo "FAIL ${label}：探针超过 40s 仍无结果"
        cat "$out"
        exit 1
    fi
    if [ "$rc" -ne 0 ]; then
        echo "FAIL ${label}：探针判定未失败（rc=${rc}）"
        cat "$out"
        exit 1
    fi
    grep -Fq "SUPPORTS=false" "$out" \
        || { echo "FAIL ${label}：注册期 supports() 没有拒绝该配置"; cat "$out"; exit 1; }
    if ! grep -Fq "$needle" "$out"; then
        echo "FAIL ${label}：拒绝原因不是「${needle}」"
        cat "$out"
        exit 1
    fi
    local measured
    measured=$(grep -m1 '^ELAPSED_SECONDS=' "$out" | sed 's/^ELAPSED_SECONDS=//')
    elapsed_le "$measured" 2 \
        || { echo "FAIL ${label}：配置错误应立即失败，实际 ${measured}s"; cat "$out"; exit 1; }
    grep -m1 "EXPECTED_FAILURE=" "$out"
    echo "PASS ${label}（注册期拒绝，${measured}s）"
}

# ── 5) 正向：真实 mihomo anytls inbound + chrome ───────────────────
info "1. AnyTLS client-fingerprint=chrome 正向（mihomo anytls inbound TLS）"
rm -f "$ECHO_LOG"
run_case "AnyTLS + chrome TCP 64/1200/8192/65536B" "$ANYTLS_PORT" -- \
    tcp --client-fingerprint chrome \
        --sizes 64,1200,8192,65536 --timeout 20
for size in 64 1200 8192; do
    grep -q "TCP_ECHO $size" "$ECHO_LOG" 2>/dev/null \
        || { echo "FAIL echo 服务端没有收到 ${size}B（数据面没有真正到目标）"; \
             cat "$ECHO_LOG" 2>/dev/null; exit 1; }
done
# 65536B 会按 AnyTLS 的 32KB 数据帧拆成多次写，按累计字节断言。
awk '/TCP_ECHO/{sum += $2} END{exit !(sum >= 65536)}' "$ECHO_LOG" \
    || { echo "FAIL echo 服务端累计收到的 TCP 字节不足 65536B"; \
         cat "$ECHO_LOG" 2>/dev/null; exit 1; }
echo "PASS 目标端证据（echo 服务端收到 64/1200/8192B 且累计 ≥65536B 并回显）"

info "2. AnyTLS + chrome 显式 alpn 透传（--config alpn=http/1.1）"
run_case "AnyTLS + chrome + alpn=http/1.1 TCP 1200B" "$ANYTLS_PORT" -- \
    tcp --client-fingerprint chrome --config alpn=http/1.1 \
        --sizes 1200 --timeout 20

info "3. AnyTLS + chrome UOT（UDP-over-TCP）32/1200B"
run_case "AnyTLS + chrome UOT 32/1200B" "$ANYTLS_PORT" -- \
    udp --client-fingerprint chrome --sizes 32,1200 --timeout 20
for size in 32 1200; do
    grep -q "UDP_ECHO $size" "$ECHO_LOG" 2>/dev/null \
        || { echo "FAIL UDP echo 服务端没有收到 ${size}B"; \
             cat "$ECHO_LOG" 2>/dev/null; exit 1; }
done
echo "PASS 目标端证据（UDP echo 服务端收到 32/1200B 并回显）"

info "4. AnyTLS + firefox-120 正向（TCP / UOT）"
run_case "AnyTLS + firefox-120 TCP 64/1200/8192/65536B" "$ANYTLS_PORT" -- \
    tcp --client-fingerprint firefox-120 --sizes 64,1200,8192,65536 --timeout 20
run_case "AnyTLS + firefox-120 UOT 32/1200B" "$ANYTLS_PORT" -- \
    udp --client-fingerprint firefox-120 --sizes 32,1200 --timeout 20

info "5. AnyTLS + safari-16 正向（TCP / UOT）"
run_case "AnyTLS + safari-16 TCP 64/1200/8192/65536B" "$ANYTLS_PORT" -- \
    tcp --client-fingerprint safari-16 --sizes 64,1200,8192,65536 --timeout 20
run_case "AnyTLS + safari-16 UOT 32/1200B" "$ANYTLS_PORT" -- \
    udp --client-fingerprint safari-16 --sizes 32,1200 --timeout 20

info "6. AnyTLS + PQ 指纹正向（chrome-133 / firefox-148 / safari-26）"
for fp in chrome-133 firefox-148 safari-26; do
    run_case "AnyTLS + ${fp} TCP 1200B" "$ANYTLS_PORT" -- \
        tcp --client-fingerprint "$fp" --sizes 1200 --timeout 20
    run_case "AnyTLS + ${fp} UOT 32B" "$ANYTLS_PORT" -- \
        udp --client-fingerprint "$fp" --sizes 32 --timeout 20
done

info "7. 默认路径回归（无 client-fingerprint）TCP 1200B"
run_case "AnyTLS 默认路径 TCP 1200B" "$ANYTLS_PORT" -- \
    tcp --sizes 1200 --timeout 20

# ── 6) 负向：证书校验 / 指纹拒绝 / 组合互斥 ────────────────────────
info "8. 负向：skip-cert-verify=false 时自签证书必须明确失败"
expect_fail "chrome + 自签证书 + skip-cert-verify=false" "证书" 25 \
    "$ANYTLS_PORT" -- \
    expect-fail --client-fingerprint chrome --skip-cert-verify false \
        --timeout 20

info "6. 注册期拒绝：不支持的指纹（firefox/未知）"
expect_config_reject "chrome 换成 firefox 拒绝" "未实现" "$ANYTLS_PORT" -- \
    expect-fail --client-fingerprint firefox
expect_config_reject "未知指纹拒绝" "未实现" "$ANYTLS_PORT" -- \
    expect-fail --client-fingerprint netscape

info "7. 注册期拒绝：与其它 TLS 层 / BoringTLS 修饰器组合"
expect_config_reject "chrome + ShadowTLS 互斥" "与 ShadowTLS 互斥" "$ANYTLS_PORT" -- \
    expect-fail --client-fingerprint chrome \
        --map shadow-tls-opts.host=mask.example.com \
        --map shadow-tls-opts.password=st-pass \
        --map shadow-tls-opts.version=3
expect_config_reject "chrome + Restls 互斥" "与 Restls 互斥" "$ANYTLS_PORT" -- \
    expect-fail --client-fingerprint chrome \
        --map restls-opts.password=restls-pass \
        --map restls-opts.version-hint=tls13
expect_config_reject "chrome + JLS 互斥" "与 JLS 互斥" "$ANYTLS_PORT" -- \
    expect-fail --client-fingerprint chrome \
        --map jls-opts.username=jls-user \
        --map jls-opts.password=jls-pass
expect_config_reject "chrome + ECH 互斥" "不能与 mTLS/ECH/pinning/name-cert-verify 叠加" \
    "$ANYTLS_PORT" -- \
    expect-fail --client-fingerprint chrome \
        --ech-variant config --ech-config AAECAwQFBgcICQ==
expect_config_reject "chrome + mTLS 互斥" "不能与 mTLS/ECH/pinning/name-cert-verify 叠加" \
    "$ANYTLS_PORT" -- \
    expect-fail --client-fingerprint chrome \
        --config "certificate=$C/cert.pem" \
        --config "private-key=$C/key.pem"
expect_config_reject "chrome + pinning 互斥" "不能与 mTLS/ECH/pinning/name-cert-verify 叠加" \
    "$ANYTLS_PORT" -- \
    expect-fail --client-fingerprint chrome \
        --config "fingerprint=$(printf 'ab%.0s' $(seq 1 32))"
expect_config_reject "chrome + name-cert-verify 互斥" \
    "不能与 mTLS/ECH/pinning/name-cert-verify 叠加" "$ANYTLS_PORT" -- \
    expect-fail --client-fingerprint chrome \
        --config name-cert-verify=verify.example

info "8. supports() / supportsChaining 矩阵（含链式拒绝）"
"$BIN" supports > "$D/supports.log" 2>&1 \
    || { echo "FAIL supports 矩阵"; cat "$D/supports.log"; exit 1; }
grep -Fq "PASS supports 矩阵" "$D/supports.log" \
    || { echo "FAIL supports 矩阵（没有 PASS）"; cat "$D/supports.log"; exit 1; }
grep -Fq "PASS supports anytls client-fingerprint=chrome 不支持链式拨号" "$D/supports.log" \
    || { echo "FAIL 缺少链式拒绝断言"; cat "$D/supports.log"; exit 1; }
cat "$D/supports.log"
echo "PASS supports 矩阵（chrome 支持 + alpn/skip-cert；firefox/safari/ios/android/"
echo "     edge/random/未知拒绝；ShadowTLS/Restls/JLS/ECH/mTLS/pinning/"
echo "     name-cert-verify/REALITY/mux/client-metadata 互斥；chrome 不支持链式）"

# ── 7) 服务端状态 ───────────────────────────────────────────────────
info "服务端状态"
kill -0 "$MIHOMO_PID" 2>/dev/null || fail "mihomo 进程中途退出"
if grep -E "listen err|failed to" "$MIHOMO_LOG" >/dev/null 2>&1; then
    echo "  mihomo 日志里的错误："
    grep -E "listen err|failed to" "$MIHOMO_LOG" | tail -20
    fail "mihomo 日志有 listener 错误"
fi
echo "  mihomo 进程存活，anytls listener 无监听错误"

echo ""
echo "======================================================="
echo "PASS AnyTLS client-fingerprint=chrome 自检（ClientHello 与 uTLS"
echo "      HelloChrome_120 逐字段/JA3/归一化逐字节一致，默认路径无 chrome"
echo "      特征；真实 mihomo anytls inbound TCP 64/1200/8192/65536B + alpn"
echo "      + UOT 32/1200B + 默认路径回归；自签证书/firefox/未知指纹/组合"
echo "      互斥拒绝；supports/链式矩阵）"
echo "======================================================="
