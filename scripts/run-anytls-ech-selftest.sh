#!/bin/bash
# AnyTLS ECH 自检：mihomo anytls inbound + `ech-key`（真实 ECH 服务端）
# ↔ 本仓库原生客户端（AnyTLSDialer → BoringTLS 的 SSL_set1_ech_config_list）。
#
# 拓扑（全部 127.0.0.1，动态端口）：
#   python TCP+UDP echo               ← 目标端回显（UOT 也打到这里）
#   mihomo anytls inbound + ech-key   ← AnyTLS ECH 服务端（自签证书）
#   mihomo anytls inbound（无 ech-key）← 负向：服务端不支持 ECH
#
# 覆盖：
#   1. 正向：客户端 ech-opts.config ↔ 服务端 ech-key，64/1200/8192B 逐字节回显，
#      生产路径诊断日志断言 ECH_ACCEPTED=1（BoringTLS 的 SSL_ech_accepted）；
#   2. 正向：UOT（UDP-over-TCP）跑在同一条 ECH TLS 会话路径上，32/1200B；
#   3. 对照：同一 ECH 服务端不开 ECH / ech-opts.enable=false 都能正常连，
#      且生产路径不出现 ECH_ACCEPTED=1 假阳性（证明失败/证据只来自 ECH）；
#   4. 负向：错误 ech-opts.config（与服务端密钥不匹配）、服务端未配 ech-key
#      → ECH_REJECTED 明确失败且 ≤25s（不静默降级、不挂到握手超时）；
#   5. 注册期拒绝：enable=true 缺 config / 非法 base64 / 未知字段 /
#      query-server-name / 与 ShadowTLS、Restls、JLS 叠加 → supports=false，
#      建连立即失败并给出原因；
#   6. supports() 接受/拒绝矩阵（ECH + mTLS 可叠加、ECH 不支持链式等）。
#
# ECH keypair 用 mihomo 自己生成（与 run-quic-ech-selftest.sh 同一套语义）：
#   mihomo generate ech-keypair <public_name>
#   输出 Config = base64(ECHConfigList)（客户端 ech-opts.config）；
#        Key    = PEM ECH KEYS（服务端 inbound 的 ech-key）。
#   public_name 不被自签证书覆盖是允许的：客户端 skip-cert-verify=true；
#   ECH 的内层 SNI 仍是 sni=localhost，外层 SNI 由 ECHConfig.public_name 决定。
#
# 依赖：build/servers/mihomo/mihomo、swiftc、clang++、python3、openssl。
# 缺依赖明确非 0 退出，不假 PASS。端口/证书/密钥每次动态生成，可重复跑。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh

ROOT="$PWD"
D="$ROOT/build/anytls-ech"
FW="$SELFTEST_TRANSPORT_FW"
MIHOMO="${MIHOMO:-$ROOT/build/servers/mihomo/mihomo}"
PY="${PYTHON:-python3}"
OPENSSL="${OPENSSL:-openssl}"
BIN="$D/anytls-ech-probe"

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

# 并发开发时别的 agent 可能在编译窗口内改源码；重试即可。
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
"$PY" -c "import ssl" >/dev/null 2>&1 || fail "python3 没有 ssl 模块"
command -v swiftc >/dev/null 2>&1 || fail "缺少 swiftc"
command -v clang++ >/dev/null 2>&1 || fail "缺少 clang++"
command -v "$OPENSSL" >/dev/null 2>&1 || fail "缺少 openssl"
[ -x "$MIHOMO" ] || fail "缺少 mihomo 二进制：${MIHOMO}（可用 MIHOMO=... 覆盖）"
[ -f "$FW/SDPTransport.framework/SDPTransport" ] \
    || fail "缺少 SDPTransport：$FW/SDPTransport.framework/SDPTransport"

# ── 编译：生产代码 AnyTLSDialer + BoringTLS（ECH 在 BoringTLS.mm 里）──
info "编译 AnyTLS ECH 探针（生产 AnyTLSDialer + BoringTLSStream + BoringTLS.mm）"
CXXFLAGS=(-O2 -fobjc-arc -fblocks -std=gnu++17
          "${SELFTEST_INCLUDES[@]}"
          -I "$FW/SDPTransport.framework/Headers")
retry_build clang++ "${CXXFLAGS[@]}" -c ne/Proxy/Core/BoringTLS.mm \
    -o "$D/obj/BoringTLS.o" || fail "BoringTLS.mm 编译失败"
# AnyTLSDialer 的 shadow-tls/restls/jls 选项类型依赖 RealityTLS 的 plain 模式。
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
    -o "$BIN" || fail "AnyTLS ECH 探针编译失败"

# ── 端口 / 证书 / ECH keypair ────────────────────────────────────────
info "生成自签证书与 ECH keypair（mihomo generate ech-keypair）"
WORK="$D/work"
rm -rf "$WORK"
mkdir -p "$WORK/certs" "$WORK/home"
C="$WORK/certs"
ANYTLS_ECH_PORT=$(free_port)
ANYTLS_NOECH_PORT=$(free_port)
ECHO_PORT=$(free_port)
[ "$ANYTLS_ECH_PORT" != "$ANYTLS_NOECH_PORT" ] || fail "端口冲突，重跑"
[ "$ANYTLS_ECH_PORT" != "$ECHO_PORT" ] || fail "端口冲突，重跑"

"$OPENSSL" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout "$C/key.pem" -out "$C/cert.pem" -days 2 \
    -subj "/CN=localhost" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
    >/dev/null 2>&1 || fail "自签证书生成失败"

make_keypair() {
    # make_keypair <dir> <public_name>：输出 <dir>/config.b64 与 <dir>/ech.pem
    local dir="$1" public_name="$2"
    mkdir -p "$dir"
    "$MIHOMO" generate ech-keypair "$public_name" > "$dir/keypair.txt" 2>&1 \
        || fail "mihomo generate ech-keypair 失败：$public_name"
    (
        cd "$dir"
        "$PY" - <<'PYKEY'
import pathlib, re
text = pathlib.Path("keypair.txt").read_text()
cfg = re.search(r'^Config: (.*)$', text, re.M)
if cfg is None:
    raise SystemExit("ech-keypair 输出里没有 Config")
key = text.split("Key: ", 1)[1].rstrip() + "\n"
pathlib.Path("config.b64").write_text(cfg.group(1).strip())
pathlib.Path("ech.pem").write_text(key)
PYKEY
    )
    [ -s "$dir/config.b64" ] || fail "ECHConfigList 为空：$dir"
    [ -s "$dir/ech.pem" ] || fail "ECH key PEM 为空：$dir"
}

make_keypair "$WORK/ech" "anytls-public.example"
# 错误 config：合法 base64/结构，但 X25519 私钥不匹配服务端的 ech-key。
make_keypair "$WORK/wrong" "anytls-wrong.example"
ECH_CONFIG=$(cat "$WORK/ech/config.b64")
WRONG_CONFIG=$(cat "$WORK/wrong/config.b64")
[ "$ECH_CONFIG" != "$WRONG_CONFIG" ] || fail "两次 keypair 生成了相同 config"
# mihomo 的 SAFE_PATHS 只允许 home 目录下的证书路径。
cp "$C/cert.pem" "$C/key.pem" "$WORK/home/"

# ── TCP + UDP 回显服务（同端口，UOT 目标）────────────────────────────
info "启动 TCP/UDP 回显服务（127.0.0.1:${ECHO_PORT}）"
cat > "$WORK/echo.py" <<'PY'
import socket, sys, threading
port = int(sys.argv[1])
log_path = sys.argv[2]
lock = threading.Lock()

def logline(text):
    # 每次 append 都重新打开：脚本可能会 truncate/删除日志，长期持有的
    # 文件句柄会写到已删除的 inode 上。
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
wait_for_log "$WORK/echo-stdout.log" "READY" "TCP/UDP echo"

# ── mihomo：anytls inbound（带/不带 ech-key）─────────────────────────
info "启动 mihomo anytls inbound（含 ech-key）"
ANYTLS_PASSWORD="anytls-ech-pass"
indent_pem() { sed 's/^/      /' "$1"; }
CONFIG="$WORK/mihomo.yaml"
{
    cat <<EOF
mode: direct
log-level: info
ipv6: false

listeners:
  - name: anytls-ech
    type: anytls
    listen: 127.0.0.1
    port: $ANYTLS_ECH_PORT
    users:
      anytls-user: $ANYTLS_PASSWORD
    certificate: cert.pem
    private-key: key.pem
    ech-key: |
$(indent_pem "$WORK/ech/ech.pem")

  - name: anytls-noech
    type: anytls
    listen: 127.0.0.1
    port: $ANYTLS_NOECH_PORT
    users:
      anytls-user: $ANYTLS_PASSWORD
    certificate: cert.pem
    private-key: key.pem
EOF
} > "$CONFIG"

MIHOMO_LOG="$WORK/mihomo.log"
rm -f "$MIHOMO_LOG"
"$MIHOMO" -d "$WORK/home" -f "$CONFIG" > "$MIHOMO_LOG" 2>&1 &
MIHOMO_PID=$!
PIDS+=($!)
wait_for_log "$MIHOMO_LOG" "AnyTLS\[anytls-ech\] proxy listening at: 127.0.0.1:$ANYTLS_ECH_PORT" \
    "mihomo anytls-ech"
wait_for_log "$MIHOMO_LOG" "AnyTLS\[anytls-noech\] proxy listening at: 127.0.0.1:$ANYTLS_NOECH_PORT" \
    "mihomo anytls-noech"
echo "  mihomo 两个 anytls listener 就绪"

# ── 断言工具 ────────────────────────────────────────────────────────
# 探针公共参数：目标 echo 与 AnyTLS 认证信息固定，端口/子命令由调用方给。
probe_cmd() { # port subcommand [extra...]
    local port="$1"; shift
    local sub="$1"; shift
    "$BIN" "$sub" --server 127.0.0.1 --port "$port" \
        --password "$ANYTLS_PASSWORD" --sni localhost \
        --target-host 127.0.0.1 --target-port "$ECHO_PORT" "$@"
}

run_case() { # label 期望输出片段 port -- subcommand [extra...]
    local label="$1" needle="$2" port="$3"; shift 3
    [ "$1" = "--" ] && shift
    local out="$D/positive.log"
    rm -f "$out"
    echo ""
    echo "--- $label ---"
    local rc=0
    run_bounded 60 probe_cmd "$port" "$@" > "$out" 2>&1 || rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "FAIL $label（rc=${rc}）"
        cat "$out"
        exit 1
    fi
    cat "$out"
    if [ -n "$needle" ] && ! grep -Fq "$needle" "$out"; then
        echo "FAIL ${label}：输出里没有「${needle}」"
        exit 1
    fi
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

# 负向：必须明确失败、原因命中 needle、耗时 ≤ max_seconds（探针自量）。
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

# ── 1. 正向：ECH TCP 64/1200/8192B ──────────────────────────────────
info "1. AnyTLS ECH 正向（mihomo anytls inbound + ech-key）"
rm -f "$ECHO_LOG"
run_case "AnyTLS ECH 正向 TCP 64/1200/8192B" "ECH_ACCEPTED=1" "$ANYTLS_ECH_PORT" -- \
    tcp --ech-variant config \
        --ech-config "$ECH_CONFIG" --sizes 64,1200,8192 --expect-ech 1 \
        --timeout 12
grep -q "ECHO_BYTES=8192" "$D/positive.log" \
    || { echo "FAIL 正向用例没有 8192B 回显证据"; cat "$D/positive.log"; exit 1; }
grep -q "TCP_ECHO 8192" "$ECHO_LOG" 2>/dev/null \
    || { echo "FAIL echo 服务端没有收到 8192B（数据面没有真正到目标）"; cat "$ECHO_LOG" 2>/dev/null; exit 1; }
echo "PASS 目标端证据（echo 服务端收到 8192B 并回显）"

# ── 2. 正向：ECH UOT 32/1200B ───────────────────────────────────────
info "2. AnyTLS UOT（UDP-over-TCP）over ECH"
run_case "AnyTLS UOT over ECH 32/1200B" "ECH_ACCEPTED=1" "$ANYTLS_ECH_PORT" -- \
    udp --ech-variant config \
        --ech-config "$ECH_CONFIG" --sizes 32,1200 --expect-ech 1 \
        --timeout 12
grep -q "UOT_ECHO_BYTES=1200" "$D/positive.log" \
    || { echo "FAIL UOT 用例没有 1200B 回显证据"; cat "$D/positive.log"; exit 1; }
grep -q "UDP_ECHO 1200" "$ECHO_LOG" 2>/dev/null \
    || { echo "FAIL UDP echo 服务端没有收到 1200B"; cat "$ECHO_LOG" 2>/dev/null; exit 1; }
echo "PASS 目标端证据（UDP echo 服务端收到 1200B 并回显）"

# ── 3. 对照：同一 ECH 服务端但客户端不开 ECH ─────────────────────────
info "3. 对照：不启用 ECH 时同一服务端能连（排除失败来自 ECH 之外）"
run_case "对照：ECH 服务端 + 客户端不开 ECH 1200B" "没有 ECH_ACCEPTED=1 假阳性" "$ANYTLS_ECH_PORT" -- \
    tcp --ech-variant none --sizes 64,1200 \
        --expect-ech 0 --timeout 12
run_case "对照：ech-opts.enable=false 时即使有 config 也不开 ECH" \
    "没有 ECH_ACCEPTED=1 假阳性" "$ANYTLS_ECH_PORT" -- \
    tcp --ech-variant enable-false \
        --ech-config "$ECH_CONFIG" --sizes 1200 --expect-ech 0 --timeout 12

# ── 4. 负向：错误 config / 服务端未配 ech-key ───────────────────────
info "4. 负向：ECH 失败必须明确、有界（≤25s）"
expect_fail "错误 ech-opts.config（与服务端 X25519 不匹配）" "ECH_REJECTED" 25 "$ANYTLS_ECH_PORT" -- \
    expect-fail --ech-variant config \
        --ech-config "$WRONG_CONFIG" --needle ECH_REJECTED --timeout 20
expect_fail "服务端未配 ech-key，客户端开 ECH" "ECH_REJECTED" 25 "$ANYTLS_NOECH_PORT" -- \
    expect-fail --ech-variant config \
        --ech-config "$ECH_CONFIG" --needle ECH_REJECTED --timeout 20
# 对照：同一无 ech-key 服务端，客户端不开 ECH 能连（证明失败来自 ECH）。
run_case "对照：无 ech-key 服务端 + 客户端不开 ECH 1200B" \
    "没有 ECH_ACCEPTED=1 假阳性" "$ANYTLS_NOECH_PORT" -- \
    tcp --ech-variant none --sizes 1200 \
        --expect-ech 0 --timeout 12

# ── 5. 注册期拒绝（配置错误立即失败）────────────────────────────────
info "5. 注册期拒绝：非法 ech-opts / 与其它 TLS 外层互斥"
expect_config_reject "ech-opts.enable=true 缺 config" "需要 ech-opts.config" "$ANYTLS_ECH_PORT" -- \
    expect-fail --ech-variant no-config
expect_config_reject "ech-opts.config 非法 base64" "不是合法 base64" "$ANYTLS_ECH_PORT" -- \
    expect-fail --ech-variant bad-base64
expect_config_reject "ech-opts 未知字段" "不支持字段" "$ANYTLS_ECH_PORT" -- \
    expect-fail --ech-variant unknown-field \
        --ech-config "$ECH_CONFIG"
expect_config_reject "ech-opts.query-server-name（不做 DNS HTTPS 查询）" \
    "query-server-name" "$ANYTLS_ECH_PORT" -- \
    expect-fail --ech-variant query-server-name \
        --ech-config "$ECH_CONFIG"
expect_config_reject "ECH 与 ShadowTLS 互斥" "不能与" "$ANYTLS_ECH_PORT" -- \
    expect-fail --ech-variant config \
        --ech-config "$ECH_CONFIG" \
        --map shadow-tls-opts.host=mask.example.com \
        --map shadow-tls-opts.password=st-pass \
        --map shadow-tls-opts.version=3
expect_config_reject "ECH 与 Restls 互斥" "不能与" "$ANYTLS_ECH_PORT" -- \
    expect-fail --ech-variant config \
        --ech-config "$ECH_CONFIG" \
        --map restls-opts.password=restls-pass \
        --map restls-opts.version-hint=tls13
expect_config_reject "ECH 与 JLS 互斥" "不能与" "$ANYTLS_ECH_PORT" -- \
    expect-fail --ech-variant config \
        --ech-config "$ECH_CONFIG" \
        --map jls-opts.username=jls-user \
        --map jls-opts.password=jls-pass

# ── 6. supports() 矩阵 ──────────────────────────────────────────────
info "6. supports() 接受/拒绝矩阵"
"$BIN" supports > "$D/supports.log" 2>&1 \
    || { echo "FAIL supports 矩阵"; cat "$D/supports.log"; exit 1; }
grep -Fq "PASS supports 矩阵" "$D/supports.log" \
    || { echo "FAIL supports 矩阵（没有 PASS）"; cat "$D/supports.log"; exit 1; }
cat "$D/supports.log"
echo "PASS supports 矩阵（ECH 合法/缺字段/非法 base64/未知字段/query-server-name、"
echo "     与 ShadowTLS/Restls/JLS 互斥、与 mTLS 可叠加、ECH 不支持链式）"

# ── 服务端状态 ─────────────────────────────────────────────────────
info "服务端状态"
kill -0 "$MIHOMO_PID" 2>/dev/null || fail "mihomo 进程中途退出"
if grep -E "listen err|failed to" "$MIHOMO_LOG" >/dev/null 2>&1; then
    echo "  mihomo 日志里的错误："
    grep -E "listen err|failed to" "$MIHOMO_LOG" | tail -20
    fail "mihomo 日志有 listener 错误"
fi
echo "  mihomo 进程存活，两个 anytls listener 均无监听错误"

echo ""
echo "======================================================="
echo "PASS AnyTLS ECH 自检（mihomo anytls inbound + ech-key："
echo "      ECH_ACCEPTED=1、TCP 64/1200/8192B、UOT 32/1200B、"
echo "      对照、错误 config / 无 ech-key 有界失败、注册期拒绝矩阵）"
echo "======================================================="
