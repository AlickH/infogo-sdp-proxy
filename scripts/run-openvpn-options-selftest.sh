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
#   本轮新增（真实服务端 E2E）：
#   - ping / ping-restart：服务端 --ping 保活客户端、客户端 --ping 保活服务端、
#     两边静默时按 ping-restart 明确断开
#   - auth-user-pass：--auth-user-pass-verify 脚本正/负向、无客户端证书、
#     auth-gen-token 重协商后 token 生效（脚本只调用一次）
#   - compress：compress lzo / compress stub（2.6+ 的 COMP_F_SWAP 交换帧）
#     双向回显、PUSH_REPLY 压缩设置覆盖本地配置、不匹配明确失败
#   - data-ciphers-fallback：NCP 正常协商时 fallback 不生效、无交集时服务端
#     在 PUSH 阶段直接 AUTH_FAILED（pre-2.5 fallback 分支不可构造，见报告）
#   - mihomo BasicOption：interface-name（主网卡真实绑定 / lo0 不在 path 明确失败
#     / 回环目标按 mihomo 语义跳过绑定）、ip-version（dual/ipv4/ipv4-prefer
#     /ipv6 无 v4 端点明确失败 + ::1 服务端 v6 成功）、tfo/mptcp/routing-mark
#     平台拒绝、tun-mtu 别名
#   - client.ovpn 已知未实现指令（fragment/route-nopull/redirect-gateway/route/
#     auth-user-pass/ncp-disable）逐个明确拒绝并给出原因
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
    ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift \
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

# auth-user-pass-verify 用的校验脚本：via-file 第 1 行用户名、第 2 行密码。
# 每次调用都把实际收到的用户名/密码追加到 auth-verify.log，用例据此断言
# 「密码只在初始认证被调用一次」（重协商走 auth-token 时不应再调脚本）。
cat > "$D/auth-verify.sh" <<EOF
#!/bin/bash
echo "auth-call user=\$(sed -n 1p "\$1") pass=\$(sed -n 2p "\$1")" >> "$D/auth-verify.log"
[ "\$(sed -n 1p "\$1")" = "alice" ] && [ "\$(sed -n 2p "\$1")" = "s3cret" ]
EOF
chmod +x "$D/auth-verify.sh"

free_port() {
    python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}

free_port6() {
    python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.bind(("::1", 0))
print(s.getsockname()[1])
s.close()
PY
}

# 主网卡 / 主网卡 IPv4 地址：interface-name 的真实绑定用例需要它。
LAN_IF=$(route -n get default 2>/dev/null | awk '/interface:/{print $2}')
LAN_IP=""
if [ -n "$LAN_IF" ]; then
    LAN_IP=$(ipconfig getifaddr "$LAN_IF" 2>/dev/null || true)
fi
echo "==> 主网卡：${LAN_IF:-<无>} ${LAN_IP:-<无 IPv4 地址>}"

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
# 服务端监听地址 / 传输协议 / 客户端要连的地址（interface-name、ip-version
# 与 IPv6 loopback 用例会覆盖这些）。
S_LOCAL="127.0.0.1"
S_PROTO="udp"
C_SERVER="127.0.0.1"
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
SERVER_NOT_GREPS=()
PROBE_GREPS=()
# 服务端完成的 TLS 会话数必须正好等于该值（0 = 不检查）。用于证明
# 「ping 保活期间没有断开重连」这类不能被自动重连掩盖的结论。
SERVER_SESSIONS=0
# auth-user-pass-verify 脚本被调用的次数（0 = 不检查）。
AUTH_EXPECT_CALLS=0

reset_case() {
    S_CIPHER="AES-256-GCM"
    S_DATA="AES-256-GCM:AES-128-GCM"
    S_AUTH="SHA256"
    S_KEEPALIVE="10 60"
    S_VERB=6
    S_EXTRA=""
    S_LOCAL="127.0.0.1"
    S_PROTO="udp"
    C_SERVER="127.0.0.1"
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
    SERVER_NOT_GREPS=()
    PROBE_GREPS=()
    SERVER_SESSIONS=0
    AUTH_EXPECT_CALLS=0
}

write_client_json() {
    local path="$1" port="$2"
    PORT="$port" SERVER_ADDR="$C_SERVER" \
    CLIENT_EXTRA="$C_EXTRA" PROBE_EXTRA="$P_EXTRA" \
    CLIENT_CIPHER="$C_CIPHER" CLIENT_AUTH="$C_AUTH" \
    python3 - "$path" "$D" <<'PY'
import json
import os
import sys

path, d = sys.argv[1], sys.argv[2]
cfg = {
    "server": os.environ["SERVER_ADDR"],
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

# 服务端日志必须包含 SERVER_GREPS、不得包含 SERVER_NOT_GREPS；TLS 会话数
# 必须正好等于 SERVER_SESSIONS（用于证明没有靠自动重连蒙混过关）。
check_server_greps() {
    local name="$1"
    local pattern
    for pattern in "${SERVER_GREPS[@]:-}"; do
        [ -n "$pattern" ] || continue
        # 服务端有几条状态行（例如 Data Channel 的 compression）是在实例
        # 建立后约 1s 的定时器里才打印的，探针跑得快时会先结束；这里最多
        # 等 2.5s，避免用例随机失败。
        local tries=0
        while ! grep -qF -- "$pattern" "$D/server-$name.log"; do
            tries=$((tries + 1))
            if [ "$tries" -gt 25 ]; then
                echo "FAIL ${name}：服务端日志缺少「${pattern}」" >&2
                tail -40 "$D/server-$name.log" >&2
                return 1
            fi
            sleep 0.1
        done
    done
    for pattern in "${SERVER_NOT_GREPS[@]:-}"; do
        [ -n "$pattern" ] || continue
        if grep -qF -- "$pattern" "$D/server-$name.log"; then
            echo "FAIL ${name}：服务端日志不该出现「${pattern}」" >&2
            grep -F -- "$pattern" "$D/server-$name.log" >&2
            return 1
        fi
    done
    if [ "$SERVER_SESSIONS" -gt 0 ]; then
        local sessions
        sessions=$(grep -c "Control Channel: TLSv1" "$D/server-$name.log" || true)
        if [ "$sessions" -ne "$SERVER_SESSIONS" ]; then
            echo "FAIL ${name}：服务端 TLS 会话数 $sessions != 期望 $SERVER_SESSIONS（发生了断开重连？）" >&2
            return 1
        fi
        echo "   服务端 TLS 会话数=${sessions}（期望正好 ${SERVER_SESSIONS}）"
    fi
    return 0
}

# auth-user-pass-verify 脚本的调用次数（初始认证一次；重协商用 token 时不应再调）。
check_auth_calls() {
    local name="$1"
    [ "$AUTH_EXPECT_CALLS" -gt 0 ] || return 0
    local calls
    calls=$(grep -c "auth-call" "$D/auth-verify.log" 2>/dev/null || true)
    calls=${calls:-0}
    if [ "$calls" -ne "$AUTH_EXPECT_CALLS" ]; then
        echo "FAIL ${name}：auth-user-pass-verify 被调用 $calls 次，期望 $AUTH_EXPECT_CALLS 次" >&2
        cat "$D/auth-verify.log" 2>/dev/null >&2
        return 1
    fi
    echo "   auth-user-pass-verify 调用次数=${calls}"
    return 0
}

# run_case <name>：起一个真实服务端，跑探针并校验正向 / 负向断言。
run_case() {
    local name="$1"
    local port
    case "$S_PROTO" in
        udp6|tcp6) port=$(free_port6) ;;
        *) port=$(free_port) ;;
    esac

    write_tun "$name"
    cat > "$D/server-$name.conf" <<EOF
mode server
tls-server
dev tun
dev-node unix:$D/tun-$name.sh
proto $S_PROTO
local $S_LOCAL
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
verb $S_VERB
script-security 2
EOF
    if [ -n "$S_KEEPALIVE" ]; then
        echo "keepalive $S_KEEPALIVE" >> "$D/server-$name.conf"
    fi
    if [ -n "$S_EXTRA" ]; then
        printf '%s\n' "$S_EXTRA" >> "$D/server-$name.conf"
    fi

    local probe_json="$D/probe-$name.json"
    write_client_json "$probe_json" "$port"

    rm -f "$D/tun-$name.log" "$D/server-$name.log" "$D/probe-$name.log"
    echo "==> 用例 ${name}（服务端 cipher=$S_CIPHER data=$S_DATA auth=${S_AUTH}"
    echo "    server=${C_SERVER}:$port proto=${S_PROTO} local=${S_LOCAL}）"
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
        check_server_greps "$name" || { cleanup; return 1; }
        check_auth_calls "$name" || { cleanup; return 1; }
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
        check_server_greps "$name" || { cleanup; return 1; }
        check_auth_calls "$name" || { cleanup; return 1; }
        local reason
        reason=$(grep -m1 '^FAIL' "$D/probe-$name.log" || true)
        [ -n "$reason" ] || reason=$(tail -1 "$D/probe-$name.log")
        echo "    PASS ${name}（按预期失败，${elapsed}s：${reason}）"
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

# ── ping / ping-restart（真实服务端 keepalive）────────────────────────
# 服务端只配 `ping 2`（不 push keepalive，因此不会覆盖客户端的本地配置）：
# 服务端每 2s 向客户端发一条 16B 的数据通道 ping。客户端本地只配
# `ping-restart 5`（自己不发包），只有真的收到并处理了服务端 ping，
# 5s 的 restart 计时才不会触发。hold 8s 后再发 ICMP：
#   - 数据通道收包数 >= 3 证明 ping 真的到达（ping 就是普通数据通道包）；
#   - 服务端 TLS 会话数正好 1 排除「断开后自动重连」造成的假通过。
reset_case
S_KEEPALIVE=""
S_EXTRA="ping 2"
C_EXTRA='{"ping-restart":5,"hold-seconds":8,"expect-rx-min":3,"sizes":"64"}'
EXPECT_ECHO=1
SERVER_SESSIONS=1
run_case ping-server-keeps-client

# 负向：服务端不发任何 ping，客户端 ping-restart 3 必须在 ~3s 主动断开，
# 错误信息里明确是 ping-restart（不是空等握手超时）。
reset_case
S_KEEPALIVE=""
C_EXTRA='{"ping-restart":3,"expect-drop-error":"ping-restart","drop-deadline-seconds":10,"sizes":"64"}'
EXPECT="fail"
EXPECT_ERROR="3s 内没有收到任何数据包（ping-restart）"
FAIL_MAX_ELAPSED=6
run_case ping-restart-timeout

# 反方向：客户端 `ping 1` 每 1s 发数据通道 ping（OpenVPN 的 ping 不回显，
# 所以客户端不依赖回包）；服务端 `ping-restart 4` 只有在真的收到客户端
# ping 时才不杀实例。hold 10s 后数据面仍通、服务端无 Inactivity timeout、
# TLS 会话数正好 1。
reset_case
S_KEEPALIVE=""
S_EXTRA="ping-restart 4"
C_EXTRA='{"ping":1,"hold-seconds":10,"sizes":"64"}'
EXPECT_ECHO=1
SERVER_SESSIONS=1
SERVER_NOT_GREPS=("Inactivity timeout")
run_case ping-client-keeps-server

# 负向：客户端全程静默 → 服务端 4s 内 Inactivity timeout 杀掉实例；客户端
# 本地 ping-restart 8 在 8s 报到（比服务端晚，证明是服务端先判死）。
reset_case
S_KEEPALIVE=""
S_EXTRA="ping-restart 4"
C_EXTRA='{"ping-restart":8,"expect-drop-error":"ping-restart","drop-deadline-seconds":15,"sizes":"64"}'
EXPECT="fail"
EXPECT_ERROR="8s 内没有收到任何数据包（ping-restart）"
FAIL_MAX_ELAPSED=12
SERVER_GREPS=("Inactivity timeout (--ping-restart), restarting")
run_case ping-client-silent-server-timeout

# ── auth-user-pass（服务端 --auth-user-pass-verify 脚本）─────────────
# 正向：客户端带 cert+key+username/password；服务端脚本按 via-file 校验
# alice/s3cret。脚本只被调用 1 次，服务端日志明确认证成功，数据面通。
rm -f "$D/auth-verify.log"
reset_case
S_EXTRA="auth-user-pass-verify $D/auth-verify.sh via-file"
C_EXTRA='{"username":"alice","password":"s3cret"}'
AUTH_EXPECT_CALLS=1
SERVER_GREPS=("TLS: Username/Password authentication succeeded for username 'alice'")
run_case auth-user-pass-positive

# 负向：错误密码 → 服务端脚本拒绝并发 AUTH_FAILED，客户端明确报认证失败。
rm -f "$D/auth-verify.log"
reset_case
S_EXTRA="auth-user-pass-verify $D/auth-verify.sh via-file"
C_EXTRA='{"username":"alice","password":"wrong"}'
EXPECT="fail"
EXPECT_ERROR="AUTH_FAILED"
FAIL_MAX_ELAPSED=6
AUTH_EXPECT_CALLS=1
SERVER_GREPS=("TLS Auth Error: Auth Username/Password verification failed for peer" \
              "SENT CONTROL [client]: 'AUTH_FAILED'")
run_case auth-user-pass-wrong-password

# 无客户端证书：服务端 verify-client-cert none，认证完全由 username/password
# 完成（服务端不得出现客户端证书 VERIFY OK，证明走的是 auth-user-pass 路径）。
rm -f "$D/auth-verify.log"
reset_case
S_EXTRA="auth-user-pass-verify $D/auth-verify.sh via-file
verify-client-cert none"
C_EXTRA='{"username":"alice","password":"s3cret","cert":"","key":""}'
AUTH_EXPECT_CALLS=1
SERVER_GREPS=("TLS: Username/Password authentication succeeded for username 'alice'")
SERVER_NOT_GREPS=("VERIFY OK: depth=0")
run_case auth-user-pass-no-client-cert

# auth-token：服务端 auth-gen-token 生成令牌，reneg-sec 3 触发重协商。
# PUSH_REPLY 里的 auth-token/auth-token-user 被客户端保存，重协商改用 token
# （服务端日志 "Username/auth-token authentication succeeded"），
# auth-user-pass-verify 脚本只应在初始认证调用一次。
rm -f "$D/auth-verify.log"
reset_case
S_KEEPALIVE=""
S_EXTRA="auth-user-pass-verify $D/auth-verify.sh via-file
auth-gen-token 300 120
reneg-sec 3"
C_EXTRA='{"username":"alice","password":"s3cret","hold-seconds":8,"sizes":"64"}'
EXPECT_ECHO=1
AUTH_EXPECT_CALLS=1
REKEY_MIN_SESSIONS=2
SERVER_GREPS=("TLS: Username/auth-token authentication succeeded for username 'alice'")
run_case auth-token-rekey

# ── compress（官方 2.6+ 的 stub 是 COMP_F_SWAP 交换帧）────────────────
# lzo 双向：客户端 512/1200B 会被真的 LZO 压缩（服务端 LZO 解压成功才能回显）；
# 服务端 2.7 发送侧不再压缩，只用 `0xFA` 帧，客户端的 LZO 解帧路径同样走到。
reset_case
S_EXTRA="compress lzo"
C_EXTRA='{"compress":"lzo"}'
SERVER_GREPS=("compression: 'lzo'")
run_case compress-lzo-both

# compress stub 双向：2.6+ 官方 stub 帧是 `0xFB` + 包体[1...] + 包体[0]
#（COMP_F_SWAP），不是旧 comp-lzo no 的 `0xFA` + 包体。双方一致时 64/512/1200B
# 都回显；服务端协商结果 compression: 'stub'。
reset_case
S_EXTRA="compress stub"
C_EXTRA='{"compress":"stub"}'
SERVER_GREPS=("compression: 'stub'")
run_case compress-stub-both

# PUSH_REPLY 的 compress stub 覆盖客户端本地的 compress lzo：服务端只认
# swap stub 帧，客户端必须按 push 切换帧格式，否则 0x66 LZO 帧会被丢弃。
reset_case
S_EXTRA='compress stub
push "compress stub"'
C_EXTRA='{"compress":"lzo"}'
SERVER_GREPS=("compression: 'stub'" "PUSH_REPLY,compress stub")
run_case compress-stub-push-override

# 不匹配：服务端 compress stub（swap 帧接收），客户端 compress lzo（发 0x66）
# → 请求帧被服务端按 stub 帧丢弃，数据面回显失败。
reset_case
S_EXTRA="compress stub"
C_EXTRA='{"compress":"lzo","sizes":"512","echo-timeout-seconds":4}'
EXPECT="fail"
EXPECT_ERROR="没收到 echo reply"
FAIL_MAX_ELAPSED=8
SERVER_GREPS=("compression: 'stub'")
run_case compress-mismatch-lzo-vs-stub

# 不匹配：服务端 compress stub（需要帧），客户端完全没开压缩（裸 IP 包）。
reset_case
S_EXTRA="compress stub"
C_EXTRA='{"sizes":"512","echo-timeout-seconds":4}'
EXPECT="fail"
EXPECT_ERROR="没收到 echo reply"
FAIL_MAX_ELAPSED=8
run_case compress-mismatch-off-vs-stub

# 服务端 compress lzo、客户端 comp-lzo no：按默认拒绝策略应被拒
#（对齐上游 2.4+ 默认禁用压缩；此组合实际会协商出真实压缩）。显式启用
# comp-lzo adaptive 的互通用例在 run-openvpn-selftest.sh。
reset_case
S_EXTRA="compress lzo"
C_EXTRA='{"comp-lzo":"no"}'
EXPECT="fail"
EXPECT_ERROR="未显式配置启用压缩"
FAIL_MAX_ELAPSED=20
run_case compress-complzo-no-vs-lzo-server

# ── data-ciphers-fallback（配置合法，但 2.5+ NCP 服务端走不到该分支）──
# NCP 正常协商时 fallback 不生效：协商结果来自客户端 IV_CIPHERS
#（服务端 Outgoing Data Channel 是 AES-128-GCM，而不是 fallback 的 CBC）。
reset_case
C_EXTRA='{"data-ciphers":"AES-128-GCM","data-ciphers-fallback":"AES-256-CBC"}'
P_EXTRA='{"expect-cipher":"AES-128-GCM"}'
SERVER_GREPS=("Outgoing Data Channel: Cipher 'AES-128-GCM'")
run_case data-ciphers-fallback-unused

# 无交集时 fallback 救不了：2.7 服务端在 PUSH 阶段直接
# AUTH_FAILED (no shared cipher)，客户端根本到不了 fallback 分支。
reset_case
S_DATA="AES-256-GCM"
C_EXTRA='{"data-ciphers":"AES-128-GCM","data-ciphers-fallback":"AES-256-CBC"}'
EXPECT="fail"
EXPECT_ERROR="no shared cipher"
FAIL_MAX_ELAPSED=10
SERVER_GREPS=("SENT CONTROL [client]: 'AUTH_FAILED")
run_case data-ciphers-fallback-no-overlap

# ── mihomo BasicOption：interface-name / ip-version / tfo / mptcp / routing-mark
# interface-name 与其它协议共用 NetOptions 语义（mihomo component/dialer/
# bind_darwin.go）：非 global unicast 目的地（回环）跳过绑定；物理网卡目标
# 真的设置 NWParameters.requiredInterface。
if [ -n "$LAN_IP" ]; then
    # 真实绑定：服务端监听主网卡 LAN 地址，客户端指定 interface-name=主网卡。
    reset_case
    S_LOCAL="$LAN_IP"
    C_SERVER="$LAN_IP"
    C_EXTRA="{\"interface-name\":\"$LAN_IF\"}"
    run_case interface-name-bound-lan

    # 同一个 LAN 目标绑 lo0：lo0 不在当前 NWPath 上 → 明确失败（不是挂死）。
    reset_case
    S_LOCAL="$LAN_IP"
    C_SERVER="$LAN_IP"
    C_EXTRA='{"interface-name":"lo0","handshake-timeout":5}'
    EXPECT="fail"
    # lo0 不在 NWPath 上时是「无法绑定」；若某次 lo0 恰好出现在 path 上，
    # 绑定到 lo0 连 LAN 地址会等到超时，错误里同样带 interface-name=lo0。
    EXPECT_ERROR="interface-name=lo0"
    FAIL_MAX_ELAPSED=10
    run_case interface-name-lo0-not-on-path
else
    echo "==> 跳过 interface-name LAN 用例：本机没有默认路由网卡的 IPv4 地址"
fi

# 回环目标 + interface-name：mihomo 语义跳过绑定，所以配 en0 / lo0 都应成功
# （而不是因为配错网卡把回环连接弄坏）。
reset_case
C_EXTRA="{\"interface-name\":\"$LAN_IF\"}"
run_case interface-name-loopback-skips-binding-primary
reset_case
C_EXTRA='{"interface-name":"lo0"}'
run_case interface-name-loopback-skips-binding-lo0

# ip-version：服务端只在 127.0.0.1 上。dual / ipv4 / ipv4-prefer 成功；
# ipv6 在解析阶段就明确失败（无 v6 端点，不改地址族）。
reset_case
C_EXTRA='{"ip-version":"dual"}'
run_case ip-version-dual
reset_case
C_EXTRA='{"ip-version":"ipv4"}'
run_case ip-version-ipv4
reset_case
C_EXTRA='{"ip-version":"ipv4-prefer"}'
run_case ip-version-ipv4-prefer
reset_case
C_EXTRA='{"ip-version":"ipv6"}'
EXPECT="fail"
EXPECT_ERROR="ip-version=ipv6 与 IPv4 目标 127.0.0.1 冲突"
FAIL_MAX_ELAPSED=6
run_case ip-version-ipv6-no-endpoint

# IPv6 loopback 服务端（::1 + proto udp6）：ipv6 / dual 成功，ipv4 明确失败。
reset_case
S_LOCAL="::1"
S_PROTO="udp6"
C_SERVER="::1"
C_EXTRA='{"ip-version":"ipv6"}'
SERVER_GREPS=("udp6:")
run_case ip-version-ipv6-loopback
reset_case
S_LOCAL="::1"
S_PROTO="udp6"
C_SERVER="::1"
C_EXTRA='{"ip-version":"dual"}'
run_case ip-version-dual-loopback
reset_case
S_LOCAL="::1"
S_PROTO="udp6"
C_SERVER="::1"
C_EXTRA='{"ip-version":"ipv4"}'
EXPECT="fail"
EXPECT_ERROR="ip-version=ipv4 与 IPv6 目标 ::1 冲突"
FAIL_MAX_ELAPSED=6
run_case ip-version-ipv4-vs-ipv6-loopback

# tun-mtu 是 client.ovpn 的标准写法，与 mtu 同义；OCC/引擎 MTU 都要跟随。
reset_case
S_EXTRA="tun-mtu 1400"
C_EXTRA='{"tun-mtu":1400}'
P_EXTRA='{"expect-mtu":1400,"expect-occ":"link-mtu 1449,tun-mtu 1400"}'
SERVER_GREPS=("tun_mtu:1400")
run_case tun-mtu-alias

# tfo=false / mptcp=false / routing-mark=0 是 mihomo 默认值：必须被接受且
# 不影响建连（只有非默认值才拒绝）。
reset_case
C_EXTRA='{"tfo":false,"mptcp":false,"routing-mark":0}'
run_case basicoption-defaults-accepted

# 平台不支持的取值：注册/启动阶段明确拒绝，错误文案带实测结论。
run_reject tfo '{"tfo":true}' "tfo=true 未实现"
run_reject mptcp '{"mptcp":true}' "mptcp=true 未实现"
run_reject routing-mark '{"routing-mark":123}' "routing-mark=123 在 macOS 上不支持"
run_reject interface-name-missing '{"interface-name":"en4242"}' "interface-name=en4242 不存在"
run_reject ip-version-invalid '{"ip-version":"ipv4only"}' "ip-version=ipv4only 非法"
run_reject tfo-bad-type '{"tfo":"maybe"}' "tfo 必须是布尔值"

# client.ovpn 已知未实现的指令：明确拒绝并给出语义原因（不能静默忽略）。
run_reject fragment '{"fragment":"1300"}' "client.ovpn 指令「fragment」不可用"
run_reject route-nopull '{"route-nopull":true}' "client.ovpn 指令「route-nopull」不可用"
run_reject redirect-gateway '{"redirect-gateway":"def1"}' "client.ovpn 指令「redirect-gateway」不可用"
run_reject route-directive '{"route":"10.0.0.0 255.0.0.0"}' "client.ovpn 指令「route」不可用"
run_reject auth-user-pass-file '{"auth-user-pass":"/tmp/creds"}' "client.ovpn 指令「auth-user-pass」不可用"
run_reject ncp-disable '{"ncp-disable":true}' "client.ovpn 指令「ncp-disable」不可用"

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
run_reject fallback-invalid '{"data-ciphers-fallback":"AES-512-GCM"}' "不支持的 data-ciphers-fallback"

echo
echo "RESULT PASS：cipher 协商 + CBC + 无交集拒绝 + peer-info + handshake-timeout" \
     "+ tran-window + tun-mtu + ping/ping-restart + auth-user-pass/auth-token" \
     "+ compress lzo/stub/push/mismatch + data-ciphers-fallback 不可构造确认" \
     "+ BasicOption（interface-name/ip-version/tfo/mptcp/routing-mark）" \
     "+ client.ovpn 指令拒绝矩阵 + 拒绝清单 全部通过"
