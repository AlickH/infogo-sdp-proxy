#!/bin/bash
# OpenVPN 「剩余选项」自检：真实官方 OpenVPN 服务端 + userspace tun。
#
# 与 run-openvpn-selftest.sh 的分工：那个脚本覆盖基础数据面（LZO / IPv6 /
# 控制通道 TLS / tls-auth 等），这里只覆盖 mihomo `OpenVPNOption` 里
# 之前没有端到端证据的选项：
#
#   正向（真实握手 + 真实数据通道）：
#   - cipher / data-ciphers 协商：服务端按自己的顺序选 AES-128-GCM，
#     客户端必须真的用协商结果建数据通道（服务端日志 + 探针 cipher + ICMP）
#   - AES-256-CBC + HMAC-SHA1：CBC 数据通道（此前只有 AEAD 有 E2E）
#   - data-ciphers 无交集：服务端必须明确拒绝（真实 AUTH_FAILED 证据）
#   - peer-info：自定义 IV_HWADDR / IV_VER / UV_* 真的到达服务端
#   - handshake-timeout：正向不误杀；负向对「TLS 版本对不上」3s 内失败
#   - tran-window：重协商后出向旧密钥 1s 窗口内切换 / 60s 窗口内保持
#   - mtu（tun-mtu）：引擎 MTU + 生产路径生成的 OCC options 都跟随 tun-mtu
#   - dev/ip-stack/remote-dns-resolve=false/udp 等 mihomo 字段的合法取值
#
#   负向（配置必须明确拒绝，不能静默忽略）：
#   - dev tap / ip-stack gvisor / remote-dns-resolve=true / 负的
#     tran-window 与 handshake-timeout / 非法 peer-info / 未知选项 / 非法 udp
#
# 服务端：`--dev-node unix:<脚本>` 把 tun 交给 userspace 回显程序，因此
# 不需要 root / utun。缺 openvpn 或编译失败会明确非 0 退出。
#
# 环境变量：
#   OPENVPN=/path/to/openvpn   默认取 PATH 里的 openvpn（本机为官方 2.7.9）
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
D="$ROOT/build/openvpn-options-selftest"
rm -rf "$D"
mkdir -p "$D"

OPENVPN="${OPENVPN:-$(command -v openvpn || true)}"
if [ -z "$OPENVPN" ] || [ ! -x "$OPENVPN" ]; then
    echo "找不到 openvpn（用 OPENVPN=/path/to/openvpn 指定）" >&2
    exit 1
fi
echo "==> 服务端：$("$OPENVPN" --version | head -1)"

# ── 编译探针（生产 OpenVPNEngine 路径）────────────────────────────────
echo "==> 编译 BoringSSL 控制通道 TLS"
xcrun clang++ -std=gnu++17 -fobjc-arc -O2 -DOVPN_TLS_SELFTEST \
    -I ne/Merged \
    -I Vendor/SDPTransport.xcframework/macos-arm64/SDPTransport.framework/Headers \
    -c ne/Merged/OpenVPNTLS.mm -o "$D/OpenVPNTLS.o"

echo "==> 编译 OpenVPN 选项探针"
xcrun swiftc -O -swift-version 5 -strict-concurrency=minimal -D OVPN_TLS_SELFTEST \
    -Xcc -DOVPN_TLS_SELFTEST \
    -import-objc-header Tools/OpenVPNProbe-Bridging.h \
    -Xcc -Ine/Merged \
    -Xcc -IVendor/SDPTransport.xcframework/macos-arm64/SDPTransport.framework/Headers \
    ne/Merged/Core/Diag.swift ne/Merged/Core/EngineProtocol.swift ne/Merged/Core/LatencyStore.swift \
    ne/Proxy/OpenVPN/OVPNLZO.swift ne/Proxy/OpenVPN/OpenVPNProtocol.swift ne/Proxy/OpenVPN/OpenVPNEngine.swift \
    Tools/OpenVPNNativeSelfTest.swift "$D/OpenVPNTLS.o" \
    -framework NetworkExtension -framework Security -framework CryptoKit -framework Network \
    -F Vendor/SDPTransport.xcframework/macos-arm64 -framework SDPTransport -lc++ -lresolv \
    -o "$D/probe"

# ── 证书 ────────────────────────────────────────────────────────────────
echo "==> 生成测试 CA / 证书"
openssl genrsa -out "$D/ca.key" 2048 2>/dev/null
openssl req -x509 -new -key "$D/ca.key" -sha256 -days 3650 \
    -subj "/CN=SDP OpenVPN Options Test CA" -out "$D/ca.crt" 2>/dev/null
cat > "$D/server.ext" <<'EOF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:server
EOF
cat > "$D/client.ext" <<'EOF'
basicConstraints=CA:FALSE
keyUsage=digitalSignature
extendedKeyUsage=clientAuth
subjectAltName=DNS:client
EOF
for name in server client; do
    openssl genrsa -out "$D/$name.key" 2048 2>/dev/null
    openssl req -new -key "$D/$name.key" -subj "/CN=$name" -out "$D/$name.csr" 2>/dev/null
    openssl x509 -req -in "$D/$name.csr" -CA "$D/ca.crt" -CAkey "$D/ca.key" \
        -CAcreateserial -days 3650 -sha256 -extfile "$D/$name.ext" -out "$D/$name.crt" 2>/dev/null
done

free_port() {
    python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}

SERVER_PID=""
cleanup() {
    if [ -n "$SERVER_PID" ]; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
        SERVER_PID=""
    fi
}
trap cleanup EXIT

write_tun() {
    local name="$1"
    cat > "$D/tun-$name.sh" <<EOF
#!/bin/bash
export TUN_ECHO_LOG="$D/tun-$name.log"
exec /usr/bin/python3 "$ROOT/scripts/ovpn-tun-echo.py"
EOF
    chmod +x "$D/tun-$name.sh"
}

start_server() {
    local name="$1"
    "$OPENVPN" --config "$D/server-$name.conf" > "$D/server-$name.log" 2>&1 &
    SERVER_PID=$!
    local waited=0
    while ! grep -q "Initialization Sequence Completed" "$D/server-$name.log" 2>/dev/null; do
        sleep 0.1
        waited=$((waited + 1))
        if [ "$waited" -gt 100 ]; then
            echo "服务端 $name 启动超时：" >&2
            tail -20 "$D/server-$name.log" >&2
            cleanup
            return 1
        fi
        if ! kill -0 "$SERVER_PID" 2>/dev/null; then
            echo "服务端 $name 启动失败：" >&2
            tail -20 "$D/server-$name.log" >&2
            SERVER_PID=""
            return 1
        fi
    done
}

# ── 用例变量（reset_case 之后按需覆盖）─────────────────────────────────
# 服务端
S_CIPHER="AES-256-GCM"
S_DATA="AES-256-GCM:AES-128-GCM"
S_AUTH="SHA256"
S_KEEPALIVE="10 60"
S_VERB=6
S_EXTRA=""
# 客户端
C_CIPHER="AES-256-GCM"
C_AUTH="SHA256"
C_EXTRA="{}"
# 探针（握手后的断言）
P_EXTRA="{}"
# 校验
EXPECT="pass"
EXPECT_ERROR=""
FAIL_MAX_ELAPSED=0
EXPECT_ECHO=3
CHECK_INCONSISTENT=1
REKEY_MIN_SESSIONS=0
SERVER_GREPS=()
PROBE_GREPS=()

reset_case() {
    S_CIPHER="AES-256-GCM"
    S_DATA="AES-256-GCM:AES-128-GCM"
    S_AUTH="SHA256"
    S_KEEPALIVE="10 60"
    S_VERB=6
    S_EXTRA=""
    C_CIPHER="AES-256-GCM"
    C_AUTH="SHA256"
    C_EXTRA="{}"
    P_EXTRA="{}"
    EXPECT="pass"
    EXPECT_ERROR=""
    FAIL_MAX_ELAPSED=0
    EXPECT_ECHO=3
    CHECK_INCONSISTENT=1
    REKEY_MIN_SESSIONS=0
    SERVER_GREPS=()
    PROBE_GREPS=()
}

write_client_json() {
    local path="$1" port="$2"
    PORT="$port" \
    CLIENT_EXTRA="$C_EXTRA" PROBE_EXTRA="$P_EXTRA" \
    CLIENT_CIPHER="$C_CIPHER" CLIENT_AUTH="$C_AUTH" \
    python3 - "$path" "$D" <<'PY'
import json
import os
import sys

path, d = sys.argv[1], sys.argv[2]
cfg = {
    "server": "127.0.0.1",
    "port": int(os.environ["PORT"]),
    "proto": "udp",
    "cipher": os.environ["CLIENT_CIPHER"],
    "auth": os.environ["CLIENT_AUTH"],
    "ca": f"{d}/ca.crt",
    "cert": f"{d}/client.crt",
    "key": f"{d}/client.key",
    "mode": "ipv4",
    "sizes": "64,512,1200",
    "expect-local4": "10.79.0.2",
    "peer4": "10.79.0.1",
}
cfg.update(json.loads(os.environ.get("CLIENT_EXTRA", "{}")))
cfg.update(json.loads(os.environ.get("PROBE_EXTRA", "{}")))
open(path, "w").write(json.dumps(cfg, indent=2))
PY
}

# run_case <name>：起一个真实服务端，跑探针并校验正向 / 负向断言。
run_case() {
    local name="$1"
    local port
    port=$(free_port)

    write_tun "$name"
    cat > "$D/server-$name.conf" <<EOF
mode server
tls-server
dev tun
dev-node unix:$D/tun-$name.sh
proto udp
local 127.0.0.1
port $port
topology subnet
server 10.79.0.0 255.255.255.0
ca $D/ca.crt
cert $D/server.crt
key $D/server.key
dh none
tls-version-min 1.2
cipher $S_CIPHER
data-ciphers $S_DATA
auth $S_AUTH
keepalive $S_KEEPALIVE
verb $S_VERB
script-security 2
EOF
    if [ -n "$S_EXTRA" ]; then
        printf '%s\n' "$S_EXTRA" >> "$D/server-$name.conf"
    fi

    local probe_json="$D/probe-$name.json"
    write_client_json "$probe_json" "$port"

    rm -f "$D/tun-$name.log" "$D/server-$name.log" "$D/probe-$name.log"
    echo "==> 用例 ${name}（服务端 cipher=$S_CIPHER data=$S_DATA auth=${S_AUTH}）"
    start_server "$name"

    local rc=0
    local started
    started=$(python3 -c 'import time; print(time.monotonic())')
    "$D/probe" "$probe_json" > "$D/probe-$name.log" 2>&1 || rc=$?
    local elapsed
    elapsed=$(python3 -c "import time; print(round(time.monotonic()-$started, 2))")

    if [ "$EXPECT" = "pass" ]; then
        if [ "$rc" -ne 0 ]; then
            echo "FAIL ${name}：probe 退出码 ${rc}（${elapsed}s）" >&2
            cat "$D/probe-$name.log" >&2
            tail -30 "$D/server-$name.log" >&2
            cleanup
            return 1
        fi
        grep -q "RESULT PASS" "$D/probe-$name.log" || {
            echo "FAIL ${name}：probe 没有 RESULT PASS" >&2
            cat "$D/probe-$name.log" >&2
            cleanup
            return 1
        }
        local replies
        replies=$(grep -c '^echo reply' "$D/tun-$name.log" || true)
        if [ "$replies" -ne "$EXPECT_ECHO" ]; then
            echo "FAIL ${name}：tun 回显了 $replies 次，期望 $EXPECT_ECHO 次" >&2
            cat "$D/tun-$name.log" >&2
            cleanup
            return 1
        fi
        if [ "$CHECK_INCONSISTENT" -eq 1 ] && \
           grep -q "is used inconsistently" "$D/server-$name.log"; then
            echo "FAIL ${name}：OCC 选项不一致：" >&2
            grep "is used inconsistently" "$D/server-$name.log" >&2
            cleanup
            return 1
        fi
        if [ "$REKEY_MIN_SESSIONS" -gt 0 ]; then
            local sessions
            sessions=$(grep -c "Control Channel: TLSv1" "$D/server-$name.log" || true)
            if [ "$sessions" -lt "$REKEY_MIN_SESSIONS" ]; then
                echo "FAIL ${name}：服务端只看到 $sessions 个 TLS 会话，期望至少 $REKEY_MIN_SESSIONS" >&2
                cleanup
                return 1
            fi
            echo "   服务端 TLS 会话数=${sessions}（含服务端发起的重协商）"
        fi
        local pattern
        for pattern in "${SERVER_GREPS[@]:-}"; do
            [ -n "$pattern" ] || continue
            if ! grep -qF -- "$pattern" "$D/server-$name.log"; then
                echo "FAIL ${name}：服务端日志缺少「${pattern}」" >&2
                tail -40 "$D/server-$name.log" >&2
                cleanup
                return 1
            fi
        done
        for pattern in "${PROBE_GREPS[@]:-}"; do
            [ -n "$pattern" ] || continue
            if ! grep -qF -- "$pattern" "$D/probe-$name.log"; then
                echo "FAIL ${name}：探针输出缺少「${pattern}」" >&2
                cat "$D/probe-$name.log" >&2
                cleanup
                return 1
            fi
        done
        echo "    PASS ${name}（${elapsed}s）"
    else
        if [ "$rc" -eq 0 ]; then
            echo "FAIL ${name}：本应失败但 probe 通过了" >&2
            cat "$D/probe-$name.log" >&2
            cleanup
            return 1
        fi
        if ! grep -qF -- "$EXPECT_ERROR" "$D/probe-$name.log"; then
            echo "FAIL ${name}：错误信息里没有「${EXPECT_ERROR}」" >&2
            cat "$D/probe-$name.log" >&2
            cleanup
            return 1
        fi
        if [ "$FAIL_MAX_ELAPSED" -gt 0 ]; then
            if ! python3 -c "import sys; sys.exit(0 if $elapsed <= $FAIL_MAX_ELAPSED else 1)"; then
                echo "FAIL ${name}：失败用了 ${elapsed}s，超过期望的 ${FAIL_MAX_ELAPSED}s" >&2
                cat "$D/probe-$name.log" >&2
                cleanup
                return 1
            fi
        fi
        echo "    PASS ${name}（按预期失败，${elapsed}s：$(tail -1 "$D/probe-$name.log")）"
    fi

    cleanup
}

# run_reject <name> <client-extra-json> <expected-error>：配置必须在 init 被拒。
# 不需要服务端（解析失败发生在建连之前，探针立刻退出非 0）。
run_reject() {
    local name="$1" extra="$2" expect_error="$3"
    local json="$D/reject-$name.json"
    EXTRA="$extra" python3 - "$json" "$D" <<'PY'
import json
import os
import sys

path, d = sys.argv[1], sys.argv[2]
cfg = {
    "server": "127.0.0.1",
    "port": 1,
    "proto": "udp",
    "cipher": "AES-256-GCM",
    "auth": "SHA256",
    "ca": f"{d}/ca.crt",
    "cert": f"{d}/client.crt",
    "key": f"{d}/client.key",
    "mode": "ipv4",
}
cfg.update(json.loads(os.environ.get("EXTRA", "{}")))
open(path, "w").write(json.dumps(cfg, indent=2))
PY
    local rc=0
    "$D/probe" "$json" > "$D/probe-$name.log" 2>&1 || rc=$?
    echo "==> 拒绝用例 $name"
    if [ "$rc" -eq 0 ]; then
        echo "FAIL ${name}：配置本应被拒绝，但 probe 通过了" >&2
        cat "$D/probe-$name.log" >&2
        return 1
    fi
    if ! grep -qF -- "$expect_error" "$D/probe-$name.log"; then
        echo "FAIL ${name}：错误信息里没有「${expect_error}」" >&2
        cat "$D/probe-$name.log" >&2
        return 1
    fi
    echo "    PASS ${name}（$(tail -1 "$D/probe-$name.log")）"
}

# ── 数据通道 cipher 协商 / CBC / fallback ──────────────────────────────
# 服务端按自己的 data-ciphers 顺序（AES-128-GCM 在前）与客户端 IV_CIPHERS
# 求交集，必须选 AES-128-GCM；客户端数据面真的用协商结果。
reset_case
S_DATA="AES-128-GCM:AES-256-GCM"
C_EXTRA='{"data-ciphers":"AES-128-GCM:AES-256-GCM"}'
P_EXTRA='{"expect-cipher":"AES-128-GCM"}'
SERVER_GREPS=("Outgoing Data Channel: Cipher 'AES-128-GCM'" \
              "Incoming Data Channel: Cipher 'AES-128-GCM'")
run_case cipher-negotiation

# CBC 数据通道：AES-256-CBC + HMAC-SHA1（此前实现里只有 AEAD 有 E2E）。
reset_case
S_CIPHER="AES-256-CBC"
S_DATA="AES-256-CBC"
S_AUTH="SHA1"
C_CIPHER="AES-256-CBC"
C_AUTH="SHA1"
SERVER_GREPS=("Outgoing Data Channel: Cipher 'AES-256-CBC' initialized with 256 bit key" \
              "Incoming Data Channel: Cipher 'AES-256-CBC' initialized with 256 bit key")
run_case cipher-cbc-sha1

# data-ciphers 无交集且没配 fallback：服务端必须明确拒绝（真实握手证据），
# 不能悄悄按其它 cipher 建通道。
reset_case
S_DATA="AES-256-GCM"
C_EXTRA='{"data-ciphers":"AES-128-GCM"}'
EXPECT="fail"
EXPECT_ERROR="no shared cipher"
FAIL_MAX_ELAPSED=10
run_case data-ciphers-no-overlap

# ── peer-info ──────────────────────────────────────────────────────────
# 自定义 IV_HWADDR / IV_VER / UV_* 必须真的到服务端（服务端逐条打印
# "peer info: ..."），并且不影响数据面。
reset_case
C_EXTRA='{"peer-info":{"IV_HWADDR":"aa:bb:cc:dd:ee:ff","IV_VER":"sdp-options-selftest","UV_TEST":"hello"}}'
P_EXTRA='{"expect-tls":"TLSv1.3"}'
SERVER_GREPS=("peer info: IV_HWADDR=aa:bb:cc:dd:ee:ff" \
              "peer info: IV_VER=sdp-options-selftest" \
              "peer info: UV_TEST=hello")
run_case peer-info

# ── handshake-timeout ──────────────────────────────────────────────────
# 正向：显式 30s 上限不影响正常握手。
reset_case
S_EXTRA="tls-version-min 1.3"
C_EXTRA='{"tls-version-min":"1.3","handshake-timeout":30}'
P_EXTRA='{"expect-tls":"TLSv1.3"}'
run_case handshake-timeout-positive

# 负向：服务端只支持 TLS 1.2、客户端最低 1.3 → 握手会卡住；默认内建超时是
# 30s，配了 handshake-timeout 3 必须在 3s 左右就失败（用耗时证明真的生效）。
reset_case
S_EXTRA="tls-version-max 1.2"
C_EXTRA='{"tls-version-min":"1.3","handshake-timeout":3}'
EXPECT="fail"
EXPECT_ERROR="handshake-timeout 3s"
FAIL_MAX_ELAPSED=10
run_case handshake-timeout-negative

# ── tran-window（服务端重协商后的旧密钥过渡窗口）─────────────────────
# 短窗口：重协商后 1s 内出向密钥切到新 epoch。
reset_case
S_KEEPALIVE="60 120"
S_EXTRA="reneg-sec 2"
C_EXTRA='{"tran-window":1}'
P_EXTRA='{"rekey-promote-within":3}'
REKEY_MIN_SESSIONS=2
PROBE_GREPS=("PASS rekey promote")
run_case tran-window-short

# 长窗口：重协商后 2s 内出向密钥继续留在旧 epoch（不被立即切换）。
reset_case
S_KEEPALIVE="60 120"
S_EXTRA="reneg-sec 6"
C_EXTRA='{"tran-window":60}'
P_EXTRA='{"rekey-hold-seconds":2}'
REKEY_MIN_SESSIONS=2
PROBE_GREPS=("PASS rekey hold")
run_case tran-window-hold

# ── mtu（tun-mtu）─────────────────────────────────────────────────────
# 客户端 mtu 必须同时进引擎（PUSH_REPLY tun-mtu 落到 utun MTU）和生产路径
# 的 OCC options（link-mtu = tun-mtu + 协议开销；1400 + 49 = 1449）。
reset_case
S_EXTRA="tun-mtu 1400"
C_EXTRA='{"mtu":1400}'
P_EXTRA='{"expect-mtu":1400,"expect-occ":"link-mtu 1449,tun-mtu 1400"}'
SERVER_GREPS=("tun_mtu:1400")
run_case tun-mtu

# ── mihomo 字段的合法取值 ─────────────────────────────────────────────
# dev=tun / ip-stack=system / remote-dns-resolve=false / udp=true 都是
# 无操作或与实现等价的取值，必须被接受且不影响握手。
reset_case
C_EXTRA='{"dev":"tun","ip-stack":"system","remote-dns-resolve":false,"udp":true}'
run_case parity-noop-options

# ── 配置拒绝（不能静默忽略）──────────────────────────────────────────
run_reject dev-tap '{"dev":"tap0"}' "不支持的 dev"
run_reject ip-stack-gvisor '{"ip-stack":"gvisor"}' "不支持的 ip-stack"
run_reject remote-dns-resolve '{"remote-dns-resolve":true}' "remote-dns-resolve"
run_reject tran-window-negative '{"tran-window":-1}' "tran-window 不能为负"
run_reject reject-handshake-timeout-negative '{"handshake-timeout":-1}' "handshake-timeout 不能为负"
run_reject peer-info-bad-key '{"peer-info":{"bad key":"x"}}' "peer-info 的键"
run_reject peer-info-bad-value '{"peer-info":{"IV_HWADDR":123}}' "peer-info 的「IV_HWADDR」值必须是字符串"
run_reject udp-bad-value '{"udp":"maybe"}' "udp 必须是布尔值"
run_reject unknown-option '{"frobnicate":true}' "不支持的 openvpn 选项「frobnicate」"

echo
echo "RESULT PASS：cipher 协商 + CBC + 无交集拒绝 + peer-info + handshake-timeout" \
     "+ tran-window + tun-mtu + 拒绝清单 全部通过"
