#!/bin/bash
# Hysteria2 realm 客户端自检（真实 mihomo realm server + hysteria2 server，本机回显）。
#
# 拓扑（全部在 127.0.0.1）：
#   STUN server（python，UDP）← realm 客户端 / hysteria2 服务端发现自己的映射地址
#   mihomo `hysteria2-realm` listener（HTTP + HTTPS 两个）← realm 控制面
#   mihomo `hysteria2` listener（各注册到一个 realm）← 打洞后才可达的 QUIC 服务端
#   （其中一个带 salamander obfs，验证 obfs 叠加在 realm 打洞 conn 之上）
#   probe：realm-opts 打洞 → hysteria2 QUIC 认证 → TCP 64/1200/8192B + UDP 回显
#
# 负向：错 token / 错 realm-id / realm server 不可达 / 未实现的 realm 选项 /
# realm+端口跳跃，都必须明确失败；脚本先跑一遍 direct 对照，证明 hysteria2
# 服务端本身可达，所以负向的失败不是「服务端连不上」。
#
# 依赖：build/servers/mihomo/mihomo（v1.19.34）、Vendor 里的 SDPTransport、
# openssl、python3。缺依赖直接非 0 退出。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
ROOT="$PWD"
D="$ROOT/build/hy2-realm"
mkdir -p "$D"

MIHOMO="${MIHOMO:-$ROOT/build/servers/mihomo/mihomo}"
FW="$ROOT/Vendor/SDPTransport.xcframework/macos-arm64/SDPTransport.framework"
FWDIR="$(dirname "$FW")"
STUN_SCRIPT="$ROOT/scripts/easytier-stun-server.py"

fail() { echo "FAIL $*" >&2; exit 1; }

[ -x "$MIHOMO" ] || fail "缺少 mihomo 服务端：${MIHOMO}（可设 MIHOMO=...）"
[ -f "$FW/SDPTransport" ] || fail "缺少 SDPTransport：$FW"
[ -f "$STUN_SCRIPT" ] || fail "缺少 STUN server 脚本：$STUN_SCRIPT"
command -v openssl >/dev/null 2>&1 || fail "缺少 openssl"
command -v python3 >/dev/null 2>&1 || fail "缺少 python3"

PIDS=()
cleanup() {
    for pid in "${PIDS[@]:-}"; do
        [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
    done
}
trap cleanup EXIT

free_port() {
    python3 - "$1" <<'PY'
import socket, sys
proto = sys.argv[1]
kind = socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM
s = socket.socket(socket.AF_INET, kind)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}

wait_for_log() {
    local file="$1" needle="$2"
    for _ in $(seq 1 400); do
        grep -Fq "$needle" "$file" 2>/dev/null && return 0
        sleep 0.05
    done
    echo "等待日志超时：$needle" >&2
    tail -40 "$file" >&2
    return 1
}

REALM_TLS_PORT=$(free_port tcp)
REALM_HTTP_PORT=$(free_port tcp)
HY2_TLS_PORT=$(free_port udp)
HY2_HTTP_PORT=$(free_port udp)
HY2_OBFS_PORT=$(free_port udp)
STUN_PORT=$(free_port udp)
CLOSED_PORT=$(free_port tcp)
TOKEN="realm-selftest-token"
HY2_AUTH="realm-selftest-auth"
REALM_TLS_ID="realm-tls-$$"
REALM_HTTP_ID="realm-http-$$"
REALM_OBFS_ID="realm-obfs-$$"

if [ ! -f "$D/cert.pem" ]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -keyout "$D/key.pem" -out "$D/cert.pem" -days 2 \
        -subj "/CN=localhost" \
        -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" >/dev/null 2>&1
fi

# ── STUN server ──────────────────────────────────────────────────────────
echo "==> 启动 STUN server 127.0.0.1:$STUN_PORT"
python3 "$STUN_SCRIPT" "127.0.0.1:$STUN_PORT" > "$D/stun.log" 2>&1 &
PIDS+=("$!")
wait_for_log "$D/stun.log" "listening on 127.0.0.1:$STUN_PORT"

# ── mihomo：realm 控制面 + 注册到 realm 的 hysteria2 listener ────────────
CONFIG="$D/mihomo.yaml"
cat > "$CONFIG" <<EOF
mode: direct
log-level: debug

listeners:
  - name: realm-in-tls
    type: hysteria2-realm
    listen: 127.0.0.1
    port: $REALM_TLS_PORT
    token: $TOKEN
    certificate: $D/cert.pem
    private-key: $D/key.pem

  - name: realm-in-http
    type: hysteria2-realm
    listen: 127.0.0.1
    port: $REALM_HTTP_PORT
    token: $TOKEN

  - name: hy2-in-tls
    type: hysteria2
    listen: 127.0.0.1
    port: $HY2_TLS_PORT
    users:
      selftest: $HY2_AUTH
    certificate: $D/cert.pem
    private-key: $D/key.pem
    realm-opts:
      enable: true
      server-url: https://127.0.0.1:$REALM_TLS_PORT
      token: $TOKEN
      realm-id: $REALM_TLS_ID
      stun-servers:
        - 127.0.0.1:$STUN_PORT
      sni: localhost
      skip-cert-verify: true

  - name: hy2-in-http
    type: hysteria2
    listen: 127.0.0.1
    port: $HY2_HTTP_PORT
    users:
      selftest: $HY2_AUTH
    certificate: $D/cert.pem
    private-key: $D/key.pem
    realm-opts:
      enable: true
      server-url: http://127.0.0.1:$REALM_HTTP_PORT
      token: $TOKEN
      realm-id: $REALM_HTTP_ID
      stun-servers:
        - 127.0.0.1:$STUN_PORT

  - name: hy2-in-obfs
    type: hysteria2
    listen: 127.0.0.1
    port: $HY2_OBFS_PORT
    users:
      selftest: $HY2_AUTH
    certificate: $D/cert.pem
    private-key: $D/key.pem
    obfs: salamander
    obfs-password: realm-obfs-pw
    realm-opts:
      enable: true
      server-url: https://127.0.0.1:$REALM_TLS_PORT
      token: $TOKEN
      realm-id: $REALM_OBFS_ID
      stun-servers:
        - 127.0.0.1:$STUN_PORT
      sni: localhost
      skip-cert-verify: true
EOF

LOG="$D/mihomo.log"
: > "$LOG"
echo "==> 启动 mihomo（realm HTTP:$REALM_HTTP_PORT / HTTPS:${REALM_TLS_PORT}）"
"$MIHOMO" -f "$CONFIG" -d "$D" > "$LOG" 2>&1 &
PIDS+=("$!")

wait_for_log "$LOG" "Hysteria2_Realm[realm-in-tls] proxy listening"
wait_for_log "$LOG" "Hysteria2_Realm[realm-in-http] proxy listening"
wait_for_log "$LOG" "Hysteria2[hy2-in-tls] proxy listening"
wait_for_log "$LOG" "Hysteria2[hy2-in-http] proxy listening"
wait_for_log "$LOG" "Hysteria2[hy2-in-obfs] proxy listening"
# realm server 端要先用 STUN 发现地址再注册；等注册完成再跑客户端。
wait_for_log "$LOG" "registered realm=$REALM_TLS_ID"
wait_for_log "$LOG" "registered realm=$REALM_HTTP_ID"
wait_for_log "$LOG" "registered realm=$REALM_OBFS_ID"
echo "==> realm 注册完成：$REALM_TLS_ID / $REALM_HTTP_ID"

# ── 编译探针 ─────────────────────────────────────────────────────────────
echo "==> 编译 Hysteria2 realm 探针"
FW_HEADERS="$FW/Headers"
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 \
    "${SELFTEST_INCLUDES[@]}" -I"$FW_HEADERS" \
    -c ne/Proxy/Hysteria/HysteriaQUICC.mm -o "$D/HysteriaQUICC.o"
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 \
    "${SELFTEST_INCLUDES[@]}" -I"$FW_HEADERS" \
    -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm -o "$D/QUICTLSBridge.o"
clang++ -O2 -fobjc-arc -fblocks -std=gnu++17 \
    "${SELFTEST_INCLUDES[@]}" -I"$FW_HEADERS" \
    -c ne/Proxy/Core/BoringTLS.mm -o "$D/BoringTLS.o"

cat > "$D/bridge.h" <<'EOF'
#import "HysteriaQUICC.h"
#import "QUICTLSBridge.h"
#import "BoringTLS.h"
EOF

cat > "$D/ProbeStub.swift" <<'EOF'
import Foundation
protocol ProxyDialer: AnyObject {
    static var types: [String] { get }
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool
    init(name: String, config: [String: String], maps: [String: [String: String]])
    func connect(host: String, port: UInt16, queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void)
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport?
}
extension ProxyDialer {
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool { true }
    static func unsupportedTLSModifier(_ config: [String: String],
                                       type: String) -> String? {
        for key in ["client-fingerprint", "fingerprint"] {
            let value = (config[key] ?? "").trimmingCharacters(in: .whitespaces)
            guard !value.isEmpty else { continue }
            return "\(type) 尚未实现 \(key)（不能静默忽略）"
        }
        return nil
    }
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? { nil }
}
EOF

xcrun swiftc -O -swift-version 5 -strict-concurrency=minimal \
    -import-objc-header "$D/bridge.h" \
    "${SELFTEST_INCLUDES[@]}" -I "$FW_HEADERS" \
    ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift \
    ne/Proxy/Core/BoringTLSStream.swift \
    ne/Merged/Core/Diag.swift ne/Merged/Net/UDPFlow.swift \
    "$D/ProbeStub.swift" \
    ne/Proxy/Hysteria/Hysteria2Dialer.swift ne/Proxy/Hysteria/Hysteria2H3.swift \
    ne/Proxy/Hysteria/Hysteria2SwiftClient.swift ne/Proxy/Hysteria/Hysteria2Realm.swift \
    ne/Proxy/SwiftQUIC/QUICVarint.swift ne/Proxy/SwiftQUIC/QUICCrypto.swift \
    ne/Proxy/SwiftQUIC/QUICCongestionControl.swift ne/Proxy/SwiftQUIC/QUICDatagram.swift \
    ne/Proxy/SwiftQUIC/QUICSessionCache.swift ne/Proxy/SwiftQUIC/QUICPacket.swift \
    ne/Proxy/SwiftQUIC/QUICFrames.swift ne/Proxy/SwiftQUIC/QUICTransportParameters.swift \
    ne/Proxy/SwiftQUIC/QUICHandshake.swift \
    ne/Proxy/SwiftQUIC/QUICPlaintextHandshake.swift \
    ne/Proxy/SwiftQUIC/QUICPlaintextServer.swift \
    ne/Proxy/SwiftQUIC/QUICConnection.swift ne/Proxy/SwiftQUIC/QUICStream.swift \
    Tools/NativeSelfTestSupport.swift Tools/HysteriaRealmSelfTest.swift \
    "$D/HysteriaQUICC.o" "$D/QUICTLSBridge.o" "$D/BoringTLS.o" \
    -F "$FWDIR" -framework SDPTransport -framework Foundation \
    -framework Network -framework CryptoKit -framework Security -lc++ \
    -Xlinker -rpath -Xlinker "$FWDIR" -o "$D/probe"

PROBE="$D/probe"

run_probe() {
    local label="$1"; shift
    echo "==> $label"
    rm -f "$D/probe-$label.log"
    FLAME_HY2_REALM_TRACE=1 FLAME_HY2_TRACE=1 "$@" 2>&1 | tee "$D/probe-$label.log"
}

realm_common_env() {
    local url="$1" realm_id="$2"
    echo "HY_MODE=realm HY_SERVER=127.0.0.1 HY_PORT=$HY2_TLS_PORT"
    echo "HY_AUTH=$HY2_AUTH HY_SNI=localhost HY_INSECURE=1"
    echo "HY_REALM_SERVER_URL=$url HY_REALM_TOKEN=$TOKEN HY_REALM_ID=$realm_id"
    echo "HY_REALM_STUN=127.0.0.1:$STUN_PORT HY_REALM_SNI=localhost HY_REALM_SKIP_VERIFY=1"
}

# ── 对照：不经 realm 直连 hysteria2 服务端，证明服务端本身可达 ────────────
run_probe direct env HY_MODE=direct HY_SERVER=127.0.0.1 HY_PORT="$HY2_TLS_PORT" \
    HY_AUTH="$HY2_AUTH" HY_SNI=localhost HY_INSECURE=1 "$PROBE"
grep -Fq "PASS Hysteria2 realm" "$D/probe-direct.log" \
    || fail "direct 对照未通过：hysteria2 服务端不可用"

# ── 正向：HTTPS realm 控制面（自签证书 + skip-cert-verify）──────────────
run_probe realm-tls env $(realm_common_env "https://127.0.0.1:$REALM_TLS_PORT" "$REALM_TLS_ID") "$PROBE"
grep -Fq "打洞成功 peer=" "$D/probe-realm-tls.log" \
    || fail "realm-tls 没有打洞成功证据"
grep -Fq "中继就绪" "$D/probe-realm-tls.log" || fail "realm-tls 没有中继就绪证据"
grep -Fq "connect notified realm=$REALM_TLS_ID" "$LOG" \
    || fail "realm server 没有收到 realm-tls 的 connect"
grep -Fq "connect-response delivered realm=$REALM_TLS_ID" "$LOG" \
    || fail "realm server 没有把 connect-response 转给 hysteria2 服务端"
grep -F "punch successful" "$LOG" | tail -1

# ── 正向：明文 HTTP realm 控制面 ─────────────────────────────────────────
run_probe realm-http env $(realm_common_env "http://127.0.0.1:$REALM_HTTP_PORT" "$REALM_HTTP_ID") "$PROBE"
grep -Fq "打洞成功 peer=" "$D/probe-realm-http.log" \
    || fail "realm-http 没有打洞成功证据"

# ── 正向：平铺字段形态（realm-id / realm-server-url / realm-token…）───────
run_probe realm-flat env HY_MODE=realm HY_FLAT=1 HY_SERVER=127.0.0.1 \
    HY_PORT="$HY2_HTTP_PORT" HY_AUTH="$HY2_AUTH" HY_SNI=localhost HY_INSECURE=1 \
    HY_REALM_SERVER_URL="http://127.0.0.1:$REALM_HTTP_PORT" HY_REALM_TOKEN="$TOKEN" \
    HY_REALM_ID="$REALM_HTTP_ID" HY_REALM_STUN="127.0.0.1:$STUN_PORT" "$PROBE"
grep -Fq "打洞成功 peer=" "$D/probe-realm-flat.log" \
    || fail "realm-flat 没有打洞成功证据"

# ── 正向：realm 打洞 + salamander obfs 叠加 ──────────────────────────────
run_probe realm-obfs env $(realm_common_env "https://127.0.0.1:$REALM_TLS_PORT" "$REALM_OBFS_ID") \
    HY_PORT="$HY2_OBFS_PORT" HY_EXTRA_OBFS=salamander \
    HY_EXTRA_OBFS_PASSWORD=realm-obfs-pw "$PROBE"
grep -Fq "打洞成功 peer=" "$D/probe-realm-obfs.log" \
    || fail "realm-obfs 没有打洞成功证据"

# ── 负向：必须明确失败，不能直连回退 ────────────────────────────────────
# 1) 错 token：realm server 401。
run_probe neg-token env $(realm_common_env "https://127.0.0.1:$REALM_TLS_PORT" "$REALM_TLS_ID") \
    HY_REALM_TOKEN="wrong-token" HY_EXPECT_ERROR="401" "$PROBE"
# 2) 错 realm-id：realm 未注册 404。
run_probe neg-realm-id env $(realm_common_env "https://127.0.0.1:$REALM_TLS_PORT" "no-such-realm") \
    HY_EXPECT_ERROR="404" "$PROBE"
# 3) realm server 不可达：控制面连接失败/超时。
run_probe neg-unreachable env $(realm_common_env "http://127.0.0.1:$CLOSED_PORT" "$REALM_HTTP_ID") \
    HY_EXPECT_ERROR="realm" "$PROBE"
# 4) 未实现的控制面证书指纹固定：配置阶段明确拒绝。
run_probe neg-fingerprint env $(realm_common_env "https://127.0.0.1:$REALM_TLS_PORT" "$REALM_TLS_ID") \
    HY_EXTRA_REALM_FINGERPRINT="00112233445566778899aabbccddeeff" \
    HY_EXPECT_ERROR="fingerprint" "$PROBE"
# 5) realm 与端口跳跃互斥。
run_probe neg-realm-ports env $(realm_common_env "https://127.0.0.1:$REALM_TLS_PORT" "$REALM_TLS_ID") \
    HY_EXTRA_PORTS="20000-20002" HY_EXPECT_ERROR="ports" "$PROBE"

# 汇总关键证据（真实日志行）。
echo
echo "===== realm 关键证据 ====="
grep -E "STUN 发现|connect 成功|打洞成功|中继就绪" "$D/probe-realm-tls.log" || true
grep -E "\[RealmServer\] (registered|connect notified|connect-response delivered)|punch successful" \
    "$LOG" | tail -8 || true

echo
echo "PASS Hysteria2 realm（HTTPS/HTTP 控制面打洞 + 平铺配置 + obfs 叠加；"
echo "     错 token/错 realm-id/realm 不可达/未实现选项/端口跳跃互斥均明确失败）"
