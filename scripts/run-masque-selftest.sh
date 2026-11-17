#!/bin/bash
# MASQUE 原生客户端自检：本机 aioquic HTTP/3 服务端 + TCP/UDP 回显。
#
# 覆盖：TLS 1.3 + h3 ALPN、客户端 EC 证书（从 private-key 现场生成）、
# 服务端公钥 pin、HTTP/3 CONNECT（TCP 回显 + FIN）、CONNECT-UDP
# （H3 datagram 与 DATAGRAM capsule 两种承载）。
#
# 依赖：python3 + aioquic（建议 venv）。可用 MASQUE_PYTHON 指定解释器：
#   python3 -m venv build/masque-venv
#   build/masque-venv/bin/pip install aioquic
#   MASQUE_PYTHON=build/masque-venv/bin/python ./scripts/run-masque-selftest.sh
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
mkdir -p build

PY="${MASQUE_PYTHON:-python3}"
if ! "$PY" -c 'import aioquic' 2>/dev/null; then
    echo "缺少 aioquic：$PY -m pip install aioquic（或设置 MASQUE_PYTHON）" >&2
    exit 1
fi

free_port() {
    "$PY" - "$1" <<'PY'
import socket, sys
kind = sys.argv[1]
if kind == "udp":
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
else:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}

# 客户端 EC 私钥（SEC1 DER）与公钥（PKIX DER），base64。
read -r CLIENT_PRIV CLIENT_PUB < <("$PY" - <<'PY'
import base64
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
key = ec.generate_private_key(ec.SECP256R1())
priv = key.private_bytes(serialization.Encoding.DER,
                         serialization.PrivateFormat.TraditionalOpenSSL,
                         serialization.NoEncryption())
pub = key.public_key().public_bytes(serialization.Encoding.DER,
                                    serialization.PublicFormat.SubjectPublicKeyInfo)
print(base64.b64encode(priv).decode(), base64.b64encode(pub).decode())
PY
)

build_client() {
    FW="$PWD/Vendor/SDPTransport.xcframework/macos-arm64/SDPTransport.framework"
    FWDIR="$(dirname "$FW")"
    D="build/masque"
    mkdir -p "$D"
    CXXFLAGS=(-O2 -fobjc-arc -fblocks -std=gnu++17
              "${SELFTEST_INCLUDES[@]}" -I"$FW/Headers")
    clang++ "${CXXFLAGS[@]}" -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm \
        -o "$D/QUICTLSBridge.o"
    clang++ "${CXXFLAGS[@]}" -c ne/Proxy/HTTP2/HTTP2TLS.mm -o "$D/HTTP2TLS.o"
    clang++ "${CXXFLAGS[@]}" -c ne/Proxy/MASQUE/MASQUEC.mm -o "$D/MASQUEC.o"
    clang++ "${CXXFLAGS[@]}" -Wno-arc-retain-cycles \
        -c Tools/MASQUESelfTest/main.mm -o "$D/masque-main.o"
    clang++ "${CXXFLAGS[@]}" -Wno-arc-retain-cycles \
        -c Tools/MASQUEIPSelfTest/main.mm -o "$D/masque-ip-main.o"

    # 协议实现全在 Swift（SwiftQUIC + H3 + h2 + MASQUE 核心）。
    STACK=(
        ne/Proxy/SwiftQUIC/QUICVarint.swift
        ne/Proxy/SwiftQUIC/QUICCrypto.swift
        ne/Proxy/SwiftQUIC/QUICCongestionControl.swift
        ne/Proxy/SwiftQUIC/QUICDatagram.swift
        ne/Proxy/SwiftQUIC/QUICSessionCache.swift
        ne/Proxy/SwiftQUIC/QUICPacket.swift
        ne/Proxy/SwiftQUIC/QUICFrames.swift
        ne/Proxy/SwiftQUIC/QUICTransportParameters.swift
        ne/Proxy/SwiftQUIC/QUICHandshake.swift
        ne/Proxy/SwiftQUIC/QUICPlaintextHandshake.swift
        ne/Proxy/SwiftQUIC/QUICPlaintextServer.swift
        ne/Proxy/SwiftQUIC/QUICConnection.swift
        ne/Proxy/SwiftQUIC/QUICStream.swift
        ne/Proxy/SwiftQUIC/QUICHuffman.swift
        ne/Proxy/SwiftQUIC/QUICH3QPACK.swift
        ne/Proxy/SwiftQUIC/QUICH3.swift
        ne/Proxy/MASQUE/MASQUELog.swift
        ne/Proxy/HTTP2/HTTP2Client.swift
        ne/Proxy/MASQUE/MASQUETransport.swift
        ne/Proxy/MASQUE/MASQUEH2Transport.swift
        ne/Proxy/MASQUE/MASQUECore.swift
    )
    link_swift() {
        local out="$1"; shift
        swiftc -swift-version 6 -O -suppress-warnings \
            -Xfrontend -strict-concurrency=minimal \
            -import-objc-header Tools/MASQUEBridge.h \
            "${SELFTEST_INCLUDES[@]}" -Ine -I"$FW/Headers" \
            -F"$FWDIR" "$@" \
            "$D/MASQUEC.o" "$D/QUICTLSBridge.o" "$D/HTTP2TLS.o" \
            -framework SDPTransport -framework Foundation -framework Network \
            -framework Security -lc++ \
            -Xlinker -rpath -Xlinker "$FWDIR" -o "$out"
    }

    echo "==> 编译 C 层 + Swift 栈（H3 / h2 都在 Swift）"
    link_swift "$D/masque-selftest" ne/Proxy/Core/ProxyStream.swift "${STACK[@]}" \
        "$D/masque-main.o"
    link_swift "$D/masque-ip-selftest" ne/Proxy/Core/ProxyStream.swift "${STACK[@]}" \
        "$D/masque-ip-main.o"
    # Swift 层：直接编译真实的 MASQUEDialer.swift（协议桩在自检文件里）。
    link_swift "$D/masque-swift-selftest" Tools/MASQUESwiftSelfTest/main.swift \
        ne/Proxy/MASQUE/MASQUEDialer.swift "${STACK[@]}"
    # CONNECT-IP 引擎：真实 MASQUEEngine.swift + EngineProtocol.swift + Diag.swift。
    link_swift "$D/masque-engine-selftest" ne/Merged/Core/EngineProtocol.swift \
        ne/Merged/Core/Diag.swift ne/Proxy/MASQUE/MASQUEEngine.swift \
        Tools/MASQUEEngineSelfTest/main.swift ne/Proxy/Core/ProxyStream.swift \
        "${STACK[@]}"
}

run_case() {
    local label="$1"; shift
    local no_datagram="$1"; shift
    local quic_port tcp_port udp_port log server_pid
    quic_port=$(free_port udp)
    tcp_port=$(free_port tcp)
    udp_port=$(free_port udp)
    log="build/masque/masque-selftest-server-$label.log"

    local extra=()
    if [ "$no_datagram" = "1" ]; then extra+=(--no-datagram); fi

    "$PY" Tools/MASQUEServer/masque_server.py \
        --host 127.0.0.1 --port "$quic_port" \
        --tcp-echo-port "$tcp_port" --udp-echo-port "$udp_port" \
        --client-public-key "$CLIENT_PUB" ${extra[@]+"${extra[@]}"} > "$log" 2>&1 &
    server_pid=$!
    trap 'kill $server_pid 2>/dev/null || true' RETURN

    for _ in $(seq 1 200); do
        grep -q READY "$log" 2>/dev/null && break
        sleep 0.05
    done
    if ! grep -q READY "$log"; then
        echo "server failed to start"; cat "$log"; return 1
    fi
    local server_pub
    server_pub=$(awk '/SERVER_PUBKEY/{print $2}' "$log")
    if [ -z "$server_pub" ]; then
        echo "server public key missing"; cat "$log"; return 1
    fi

    echo "==> $label: quic=$quic_port tcp=$tcp_port udp=$udp_port datagram=$([ "$no_datagram" = 1 ] && echo no || echo yes)"
    ./build/masque/masque-selftest 127.0.0.1 "$quic_port" localhost \
        "$server_pub" "$CLIENT_PRIV" 127.0.0.1 "$tcp_port" \
        127.0.0.1 "$udp_port" 1048576

    # 服务端必须真的看到了客户端证书里的公钥，并处理了两种 UDP 承载。
    grep -q "CLIENT_KEY OK" "$log" || { echo "client key was not accepted"; cat "$log"; return 1; }
    grep -q "TCP_CONNECTED" "$log" || { echo "tcp flow missing"; cat "$log"; return 1; }
    grep -q "UDP_CONNECTED" "$log" || { echo "udp flow missing"; cat "$log"; return 1; }
    if [ "$no_datagram" = "1" ]; then
        grep -q "mode=capsule" "$log" || { echo "capsule mode missing"; cat "$log"; return 1; }
    else
        grep -q "mode=datagram" "$log" || { echo "datagram mode missing"; cat "$log"; return 1; }
        grep -q "mode=capsule" "$log" || { echo "capsule fallback for large payload missing"; cat "$log"; return 1; }

        # 负向：pin 的公钥不对时，客户端必须在握手阶段拒绝。
        local wrong_pub
        wrong_pub=$("$PY" - <<'PY2'
import base64
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
key = ec.generate_private_key(ec.SECP256R1())
print(base64.b64encode(key.public_key().public_bytes(
    serialization.Encoding.DER,
    serialization.PublicFormat.SubjectPublicKeyInfo)).decode())
PY2
)
        if ./build/masque/masque-selftest 127.0.0.1 "$quic_port" localhost \
            "$wrong_pub" "$CLIENT_PRIV" 127.0.0.1 "$tcp_port" \
            127.0.0.1 "$udp_port" 1024 > build/masque/masque-pin-negative.log 2>&1; then
            echo "FAIL pin mismatch was accepted"; cat build/masque/masque-pin-negative.log
            return 1
        fi
        grep -q "不匹配\|握手" build/masque/masque-pin-negative.log || {
            echo "pin mismatch failed for an unexpected reason"
            cat build/masque/masque-pin-negative.log
            return 1
        }
        echo "PASS pin mismatch rejected"

        echo "==> $label: Swift MASQUEDialer + MASQUEUDPTransport"
        ./build/masque/masque-swift-selftest 127.0.0.1 "$quic_port" "$server_pub" \
            "$CLIENT_PRIV" "$tcp_port" "$udp_port" 262144

        echo "==> $label: CONNECT-IP (C) + MASQUEEngine (Swift L3)"
        ./build/masque/masque-ip-selftest 127.0.0.1 "$quic_port" "$server_pub" \
            "$CLIENT_PRIV" "https://cloudflareaccess.com"
        ./build/masque/masque-engine-selftest 127.0.0.1 "$quic_port" "$server_pub" \
            "$CLIENT_PRIV" "https://cloudflareaccess.com"
        grep -q "CLIENT_ROUTE_ADVERTISEMENT" "$log" || {
            echo "client route advertisement missing"; cat "$log"; return 1;
        }
        grep -q "IP_PACKET" "$log" || {
            echo "CONNECT-IP packet missing"; cat "$log"; return 1;
        }
    fi
    echo "==> $label server flow log:"
    grep -E "HANDSHAKE|CLIENT_KEY|TCP_CONNECTED|UDP_CONNECTED|UDP_PAYLOAD|FLOW_CLOSED|IP_CONNECTED|IP_PACKET|CLIENT_CAPSULE|CLIENT_ROUTE_ADVERTISEMENT" "$log" | head -30

    kill "$server_pid" 2>/dev/null || true
    wait "$server_pid" 2>/dev/null || true
    trap - RETURN
}

build_client
run_case datagram 0
run_case capsule 1

echo "PASS masque HTTP/3 CONNECT + CONNECT-UDP (datagram & capsule)"
