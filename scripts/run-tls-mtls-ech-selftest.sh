#!/bin/bash
# 通用 TLS 修饰器自检：mTLS / ECH / 证书 pinning / name-cert-verify，
# 以及「默认系统 TLS 路径」回归。
#
# 覆盖的真实对端：
#   - openssl 生成的本地 CA + Python ssl 服务端（可要求客户端证书）；
#   - BoringSSL ECH 服务端工具（Tools/BoringTLSECHEchoServer，真实 HPKE 握手；
#     支持裸 TLS / Trojan / VLESS 协议模式与 mTLS 客户端证书校验）；
#   - mihomo anytls inbound（明文 / mTLS 两个 listener）；
#   - Python HTTPS CONNECT 代理（TLS 到代理，可要求客户端证书）；
#   - Xray-core vmess+tls inbound（仅作对端，验证 VMess 默认 TLS 回归与
#     特殊选项确实接进 BoringTLS）。
#
# 客户端全部是生产代码：ProxyTransport.connectStream / BoringTLSStream /
# TrojanDialer / AnyTLSDialer / HTTPProxyDialer / VLESSDialer / VMessDialer
# （见 Tools/TLSCoreSelfTest）。
#
# 依赖：swiftc、clang++、python3(ssl)、openssl、go（VMess E2E 需要编译
# Xray-core；已有 build/xray 时跳过）、build/servers/mihomo/mihomo。
# 缺依赖时明确非 0 退出，不假 PASS。可重复跑。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh

ROOT="$PWD"
D="$ROOT/build/tls-mtls-ech"
C="$D/certs"
FW="$SELFTEST_TRANSPORT_FW"
PY="${PYTHON:-python3}"
OPENSSL="${OPENSSL:-openssl}"
MIHOMO="${MIHOMO:-$ROOT/build/servers/mihomo/mihomo}"
BIN="$D/tls-core-selftest"
ECH_SERVER="$D/ech-echo-server"
mkdir -p "$D" "$D/obj" "$C"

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

# 并发编译时别的 agent 可能在改源码（input file was modified during the build）。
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

wait_for() {
    local file="$1" pattern="$2" label="$3" i
    for i in $(seq 1 300); do
        if grep -q "$pattern" "$file" 2>/dev/null; then return 0; fi
        sleep 0.05
    done
    echo "服务端启动失败：$label"
    cat "$file" 2>/dev/null || true
    exit 1
}

assert_log() {
    local file="$1" pattern="$2" label="$3"
    if ! grep -q "$pattern" "$file" 2>/dev/null; then
        echo "FAIL ${label}：服务端日志里没有「${pattern}」"
        cat "$file" 2>/dev/null || true
        exit 1
    fi
    echo "  服务端断言 OK：${label}（${pattern}）"
}

run() {
    local label="$1"
    shift
    echo ""
    echo "--- $label ---"
    if "$@"; then
        echo "PASS $label"
    else
        fail "$label"
    fi
}

# ── 依赖检查 ─────────────────────────────────────────────────────────
info "依赖检查"
command -v "$PY" >/dev/null 2>&1 || fail "缺少 python3"
"$PY" -c "import ssl" >/dev/null 2>&1 || fail "python3 没有 ssl 模块"
command -v swiftc >/dev/null 2>&1 || fail "缺少 swiftc"
command -v clang++ >/dev/null 2>&1 || fail "缺少 clang++"
command -v "$OPENSSL" >/dev/null 2>&1 || fail "缺少 openssl"
"$OPENSSL" version | grep -q "OpenSSL 1\.1\.1\|OpenSSL 3\." \
    || fail "需要 OpenSSL 1.1.1+（当前：$("$OPENSSL" version)）"
[ -x "$MIHOMO" ] || fail "缺少 mihomo 二进制：${MIHOMO}（可用 MIHOMO=... 覆盖）"

# ── 编译 ─────────────────────────────────────────────────────────────
info "编译 BoringTLS（ObjC++）与 ECH 测试服务端"
CXXFLAGS=(-O2 -fobjc-arc -fblocks -std=gnu++17
          "${SELFTEST_INCLUDES[@]}"
          -I "$FW/SDPTransport.framework/Headers")
retry_build clang++ "${CXXFLAGS[@]}" -c ne/Proxy/Core/BoringTLS.mm \
    -o "$D/obj/BoringTLS.o" || fail "BoringTLS.mm 编译失败"
retry_build clang++ "${CXXFLAGS[@]}" -c ne/Proxy/Reality/RealityTLS.mm \
    -o "$D/obj/RealityTLS.o" || fail "RealityTLS.mm 编译失败（TrojanDialer 依赖）"
# JLS.swift（AnyTLSDialer 的 jls-opts 依赖）用 QUICTLSBridge 的 AES-256-GCM。
retry_build clang++ "${CXXFLAGS[@]}" -c ne/Proxy/SwiftQUIC/QUICTLSBridge.mm \
    -o "$D/obj/QUICTLSBridge.o" || fail "QUICTLSBridge.mm 编译失败"
retry_build clang++ -O1 -fobjc-arc -std=gnu++17 \
    -I "$FW/SDPTransport.framework/Headers" \
    Tools/BoringTLSECHEchoServer/main.mm \
    -F "$FW" -framework SDPTransport -framework Foundation -lc++ \
    -o "$ECH_SERVER" || fail "ECH 测试服务端编译失败"

info "编译 TLSCoreSelfTest（真实拨号器 + BoringTLSStream）"
# 说明：这里只编译 TLS 自检涉及的少数协议文件。TransportLayer 用桩（只允许
# network=tcp）——ws/grpc/h2 传输层有各自的自检，且与本轮并行任务共享文件。
retry_build swiftc -O -swift-version 6 -suppress-warnings \
    -Xfrontend -strict-concurrency=minimal -D BORING_TLS \
    -I ne -I "$FW/SDPTransport.framework/Headers" "${SELFTEST_INCLUDES[@]}" \
    -import-objc-header Tools/TLSCoreSelfTest/bridge.h \
    Tools/TLSCoreSelfTest/main.swift \
    ne/Proxy/Core/ProxyStream.swift \
    ne/Proxy/Core/ShadowTLS.swift \
    ne/Proxy/Core/ProxyTransport.swift \
    ne/Proxy/Core/BoringTLSStream.swift \
    ne/Proxy/Core/SOCKS5Address.swift \
    ne/Proxy/Reality/RealityVision.swift \
    ne/Proxy/Trojan/TrojanDialer.swift \
    ne/Proxy/Trojan/TrojanUDPTransport.swift \
    ne/Proxy/Trojan/TrojanUDPFrame.swift \
    ne/Proxy/AnyTLS/AnyTLSDialer.swift \
    ne/Proxy/AnyTLS/AnyTLSPadding.swift \
    ne/Proxy/Core/Restls.swift \
    ne/Proxy/Core/JLS.swift \
    ne/Proxy/Core/Blake3.swift \
    ne/Proxy/VLESS/VLESSProtocol.swift \
    ne/Proxy/VLESS/VLESSMux.swift \
    ne/Proxy/Core/SingMux.swift ne/Proxy/VLESS/VLESSDialer.swift \
    ne/Proxy/Core/MKCP.swift \
    ne/Proxy/Core/Mekya.swift \
    ne/Proxy/VMess/VMessCrypto.swift \
    ne/Proxy/VMess/VMessDialer.swift \
    ne/Proxy/Core/TLSMirror.swift \
    ne/Proxy/VMess/VMessUDPTransport.swift \
    ne/Proxy/Core/AESECB.swift \
    ne/Proxy/Core/TransportLayer.swift \
    ne/Proxy/Core/WebSocket.swift \
    ne/Proxy/Core/GRPCTransport.swift \
    ne/Proxy/HTTPProxyDialer.swift \
    ne/Merged/Core/Diag.swift \
    "$D/obj/BoringTLS.o" "$D/obj/RealityTLS.o" "$D/obj/QUICTLSBridge.o" \
    -F "$FW" -framework SDPTransport \
    -framework Network -framework Security -framework Foundation -lc++ \
    -Xlinker -rpath -Xlinker "$FW" \
    -o "$BIN" || fail "TLSCoreSelfTest 编译失败"

# ── 配置解析：Profile YAML → ProxyTLS ───────────────────────────────
info "验证 ech-opts 从 profile.yaml（块式/行内）解析进 ProxyTLS"
mkdir -p "$D/profile-check"
cat > "$D/profile-check/main.swift" <<'SWIFT'
import Foundation

func check(_ label: String, _ condition: Bool, _ detail: String = "") {
    if condition { print("PASS \(label)") }
    else { print("FAIL \(label) \(detail)"); exit(1) }
}

let echConfig = "AAECAwQFBgcICQ=="
let yaml = """
proxies:
  - name: block-ech
    type: trojan
    server: example.com
    port: 443
    password: x
    sni: inner.example
    ech-opts:
      enable: true
      config: \(echConfig)
  - name: inline-ech
    type: anytls
    server: example.com
    port: 443
    password: x
    ech-opts: { enable: true, config: \(echConfig) }
"""
let profile = ProfileYAML.parse(yaml)
guard let block = profile.proxies.first(where: { $0.name == "block-ech" }) else {
    print("FAIL 块式 ech-opts 节点未解析"); exit(1)
}
check("块式 ech-opts 进 maps", block.maps["ech-opts"]?["enable"] == "true",
      "maps=\(block.maps)")
let blockTLS = ProxyTLS.from(config: block.fields, server: "example.com",
                             maps: block.maps)
check("块式 ech-opts → ProxyTLS.ECH", blockTLS.echConfigList != nil
      && blockTLS.needsBoringTLS && blockTLS.configError == nil,
      "error=\(blockTLS.configError ?? "nil")")
guard let inline = profile.proxies.first(where: { $0.name == "inline-ech" }) else {
    print("FAIL 行内 ech-opts 节点未解析"); exit(1)
}
let inlineTLS = ProxyTLS.from(config: inline.fields, server: "example.com",
                              maps: inline.maps)
check("行内 ech-opts → ProxyTLS.ECH", inlineTLS.echConfigList != nil)
let round = ProfileYAML.parse(ProfileYAML.serialize(profile))
guard let rt = round.proxies.first(where: { $0.name == "block-ech" }) else {
    print("FAIL 往返后节点丢失"); exit(1)
}
let rtTLS = ProxyTLS.from(config: rt.fields, server: "example.com", maps: rt.maps)
check("serialize→parse 往返保留 ech-opts", rtTLS.echConfigList == blockTLS.echConfigList)
print("PASS profile→ProxyTLS ech-opts 解析")
SWIFT
retry_build swiftc -O -swift-version 6 -suppress-warnings \
    -Xfrontend -strict-concurrency=minimal -D BORING_TLS \
    -I ne -I "$FW/SDPTransport.framework/Headers" "${SELFTEST_INCLUDES[@]}" \
    -import-objc-header Tools/TLSCoreSelfTest/bridge.h \
    macapp/Core/Profile.swift macapp/Core/ProfileYAML.swift \
    ne/Proxy/Core/ProxyStream.swift ne/Proxy/Core/ProxyTransport.swift \
    ne/Proxy/Core/BoringTLSStream.swift \
    "$D/profile-check/main.swift" "$D/obj/BoringTLS.o" \
    -F "$FW" -framework SDPTransport \
    -framework Network -framework Security -framework Foundation -lc++ \
    -Xlinker -rpath -Xlinker "$FW" \
    -o "$D/profile-check/profile-check" || fail "Profile YAML 解析自检编译失败"
run "ech-opts 块式/行内 YAML → ProxyTLS（含 serialize 往返）" \
    "$D/profile-check/profile-check"

# ── 未启用 BORING_TLS 的构建 ─────────────────────────────────────────
# 大多数自检脚本按最小源清单编译 ProxyTransport.swift（不带 BORING_TLS）。
# 这里显式编一份不定义 BORING_TLS 的探针，验证：
#   1) 默认系统 TLS 路径行为与改动前一致；
#   2) 出现 mTLS/ECH/pinning 等特殊选项时明确报错，不静默降级。
info "编译未启用 BORING_TLS 的对照探针"
mkdir -p "$D/noflag"
retry_build swiftc -O -swift-version 6 -suppress-warnings \
    -Xfrontend -strict-concurrency=minimal \
    -I ne -I "$FW/SDPTransport.framework/Headers" "${SELFTEST_INCLUDES[@]}" \
    -import-objc-header Tools/TLSCoreSelfTest/bridge.h \
    Tools/TLSCoreSelfTest/main.swift \
    ne/Proxy/Core/ProxyStream.swift \
    ne/Proxy/Core/ShadowTLS.swift \
    ne/Proxy/Core/ProxyTransport.swift \
    ne/Proxy/Core/BoringTLSStream.swift \
    ne/Proxy/Core/SOCKS5Address.swift \
    ne/Proxy/Reality/RealityVision.swift \
    ne/Proxy/Trojan/TrojanDialer.swift \
    ne/Proxy/Trojan/TrojanUDPTransport.swift \
    ne/Proxy/Trojan/TrojanUDPFrame.swift \
    ne/Proxy/AnyTLS/AnyTLSDialer.swift \
    ne/Proxy/AnyTLS/AnyTLSPadding.swift \
    ne/Proxy/Core/Restls.swift \
    ne/Proxy/Core/JLS.swift \
    ne/Proxy/Core/Blake3.swift \
    ne/Proxy/VLESS/VLESSProtocol.swift \
    ne/Proxy/VLESS/VLESSMux.swift \
    ne/Proxy/Core/SingMux.swift ne/Proxy/VLESS/VLESSDialer.swift \
    ne/Proxy/Core/MKCP.swift \
    ne/Proxy/Core/Mekya.swift \
    ne/Proxy/VMess/VMessCrypto.swift \
    ne/Proxy/VMess/VMessDialer.swift \
    ne/Proxy/Core/TLSMirror.swift \
    ne/Proxy/VMess/VMessUDPTransport.swift \
    ne/Proxy/Core/AESECB.swift \
    ne/Proxy/Core/TransportLayer.swift \
    ne/Proxy/Core/WebSocket.swift \
    ne/Proxy/Core/GRPCTransport.swift \
    ne/Proxy/HTTPProxyDialer.swift \
    ne/Merged/Core/Diag.swift \
    "$D/obj/RealityTLS.o" "$D/obj/QUICTLSBridge.o" \
    -F "$FW" -framework SDPTransport \
    -framework Network -framework Security -framework Foundation -lc++ \
    -Xlinker -rpath -Xlinker "$FW" \
    -o "$D/noflag/tls-core-selftest" || fail "未启用 BORING_TLS 的对照探针编译失败"

# ── 测试证书 ─────────────────────────────────────────────────────────
info "生成测试证书（本地 CA / 服务端 / 客户端 / ECH public name）"
rm -f "$C/ca.crt" "$C/ca.key" "$C/.ready"
(
    cd "$C"
    "$OPENSSL" req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt \
        -days 2 -subj "/CN=SDP TLS Test CA" \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1
    "$OPENSSL" req -newkey rsa:2048 -nodes -keyout server.key -out server.csr \
        -subj "/CN=localhost" >/dev/null 2>&1
    printf "subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n" \
        > server.ext
    "$OPENSSL" x509 -req -in server.csr -CA ca.crt -CAkey ca.key \
        -CAcreateserial -out server.crt -days 2 -extfile server.ext >/dev/null 2>&1
    "$OPENSSL" req -newkey rsa:2048 -nodes -keyout client.key -out client.csr \
        -subj "/CN=sdp-client" >/dev/null 2>&1
    printf "extendedKeyUsage=clientAuth\n" > client.ext
    "$OPENSSL" x509 -req -in client.csr -CA ca.crt -CAkey ca.key \
        -CAcreateserial -out client.crt -days 2 -extfile client.ext >/dev/null 2>&1
    "$OPENSSL" req -x509 -newkey rsa:2048 -nodes -keyout pub.key -out pub.crt \
        -days 2 -subj "/CN=public.example" \
        -addext "subjectAltName=DNS:public.example" >/dev/null 2>&1
)
[ -f "$C/server.crt" ] && [ -f "$C/client.crt" ] || fail "证书生成失败"
SERVER_PIN=$("$OPENSSL" x509 -in "$C/server.crt" -outform DER | shasum -a 256 | awk '{print $1}')
SERVER_PIN_COLON=$(echo "$SERVER_PIN" | sed 's/../&:/g;s/:$//')

# ── Python 测试服务端 ────────────────────────────────────────────────
info "写入 Python 测试服务端"
cat > "$D/tls_echo.py" <<'PYTLS'
import argparse, socket, ssl, sys, threading


def log_line(log, lock, text):
    with lock:
        log.write(text + "\n")
        log.flush()


def read_exact(conn, n):
    data = b""
    while len(data) < n:
        chunk = conn.recv(n - len(data))
        if not chunk:
            return data
        data += chunk
    return data


def read_trojan_header(conn):
    head = read_exact(conn, 58)  # hex(SHA224(password)) + CRLF
    if len(head) < 58 or head[56:58] != b"\r\n":
        raise ConnectionError("trojan 密码行不完整")
    cmd = read_exact(conn, 1)
    atyp = read_exact(conn, 1)
    if len(cmd) < 1 or len(atyp) < 1:
        raise ConnectionError("trojan CMD/ATYP 缺失")
    code = atyp[0]
    if code == 0x01:
        read_exact(conn, 4)
    elif code == 0x04:
        read_exact(conn, 16)
    elif code == 0x03:
        length = read_exact(conn, 1)
        read_exact(conn, length[0])
    else:
        raise ConnectionError("未知 ATYP 0x%02x" % code)
    read_exact(conn, 2)
    tail = read_exact(conn, 2)
    if tail != b"\r\n":
        raise ConnectionError("trojan 头结尾不是 CRLF")


def handle(conn, options, state):
    log, lock = state
    try:
        peer = conn.getpeercert()
    except Exception:
        peer = None
    sni = getattr(conn, "sni", None)
    log_line(log, lock, "CONNECTION SNI=%s CLIENT_CERT=%s" % (
        sni or "(none)", "yes" if peer else "no"))
    if options.trojan_echo:
        try:
            read_trojan_header(conn)
        except Exception as exc:
            log_line(log, lock, "TROJAN_HEADER_ERROR=%s" % exc)
            return
        log_line(log, lock, "TROJAN_HEADER_OK")
    try:
        while True:
            data = conn.recv(16384)
            if not data:
                break
            conn.sendall(data)
    except Exception:
        pass
    finally:
        log_line(log, lock, "CONNECTION_CLOSED")
        conn.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--ca", default="")
    parser.add_argument("--require-client-cert", action="store_true")
    parser.add_argument("--trojan-echo", action="store_true")
    parser.add_argument("--log", required=True)
    options = parser.parse_args()
    log = open(options.log, "a", buffering=1)
    lock = threading.Lock()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(options.cert, options.key)
    if options.require_client_cert:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(options.ca)

    def sni_callback(sock, server_name, _ctx):
        sock.sni = server_name
        log_line(log, lock, "SNI_CALLBACK=%s" % (server_name or "(none)"))
        return None

    ctx.sni_callback = sni_callback
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", options.port))
    listener.listen(16)
    log_line(log, lock, "READY port=%d" % options.port)
    while True:
        raw, _ = listener.accept()
        try:
            conn = ctx.wrap_socket(raw, server_side=True)
        except Exception as exc:
            log_line(log, lock, "HANDSHAKE_FAILED %s" % exc)
            raw.close()
            continue
        threading.Thread(target=handle, args=(conn, options, (log, lock)),
                         daemon=True).start()


if __name__ == "__main__":
    sys.exit(main())
PYTLS

cat > "$D/connect_proxy.py" <<'PYPROXY'
import argparse, select, socket, ssl, sys, threading


def log_line(log, lock, text):
    with lock:
        log.write(text + "\n")
        log.flush()


def relay(a, b):
    sockets = [a, b]
    while True:
        readable, _, _ = select.select(sockets, [], [], 30)
        if not readable:
            return
        for source in readable:
            data = source.recv(16384)
            if not data:
                return
            (b if source is a else a).sendall(data)


def handle(conn, log, lock):
    try:
        buffer = b""
        while b"\r\n\r\n" not in buffer:
            chunk = conn.recv(4096)
            if not chunk:
                return
            buffer += chunk
        head, leftover = buffer.split(b"\r\n\r\n", 1)
        parts = head.decode("latin1").split("\r\n")[0].split(" ")
        if len(parts) < 2 or parts[0].upper() != "CONNECT":
            log_line(log, lock, "BAD_REQUEST %r" % parts)
            conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            return
        host, port = parts[1].rsplit(":", 1)
        log_line(log, lock, "CONNECT %s:%s" % (host, port))
        up = socket.create_connection((host, int(port)), timeout=10)
        conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        if leftover:
            up.sendall(leftover)
        relay(conn, up)
        up.close()
    except Exception as exc:
        log_line(log, lock, "HANDLE_ERROR %s" % exc)
    finally:
        conn.close()
        log_line(log, lock, "CONNECTION_CLOSED")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--cert", required=True)
    parser.add_argument("--key", required=True)
    parser.add_argument("--ca", default="")
    parser.add_argument("--require-client-cert", action="store_true")
    parser.add_argument("--log", required=True)
    options = parser.parse_args()
    log = open(options.log, "a", buffering=1)
    lock = threading.Lock()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(options.cert, options.key)
    if options.require_client_cert:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(options.ca)

    def sni_callback(sock, server_name, _ctx):
        log_line(log, lock, "SNI_CALLBACK=%s" % (server_name or "(none)"))
        return None

    ctx.sni_callback = sni_callback
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", options.port))
    listener.listen(16)
    log_line(log, lock, "READY port=%d" % options.port)
    while True:
        raw, _ = listener.accept()
        try:
            conn = ctx.wrap_socket(raw, server_side=True)
        except Exception as exc:
            log_line(log, lock, "HANDSHAKE_FAILED %s" % exc)
            raw.close()
            continue
        threading.Thread(target=handle, args=(conn, log, lock),
                         daemon=True).start()


if __name__ == "__main__":
    sys.exit(main())
PYPROXY

cat > "$D/tcp_echo.py" <<'PYECHO'
import argparse, socket, sys, threading


def handle(conn):
    try:
        while True:
            data = conn.recv(16384)
            if not data:
                break
            conn.sendall(data)
    finally:
        conn.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--log", required=True)
    options = parser.parse_args()
    log = open(options.log, "a", buffering=1)
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", options.port))
    listener.listen(16)
    log.write("READY port=%d\n" % options.port)
    log.flush()
    while True:
        conn, _ = listener.accept()
        threading.Thread(target=handle, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    sys.exit(main())
PYECHO

# ── 公共启动 ─────────────────────────────────────────────────────────
info "启动 TCP echo / Python TLS 服务端"
ECHO_PORT=$(free_port)
ECHO_LOG="$D/echo.log"
rm -f "$ECHO_LOG"
"$PY" "$D/tcp_echo.py" --port "$ECHO_PORT" --log "$ECHO_LOG" &
PIDS+=($!)
wait_for "$ECHO_LOG" "READY" "tcp echo"

TLS_PORT=$(free_port)
TLS_LOG="$D/tls-server.log"
rm -f "$TLS_LOG"
"$PY" "$D/tls_echo.py" --port "$TLS_PORT" --cert "$C/server.crt" \
    --key "$C/server.key" --log "$TLS_LOG" &
PIDS+=($!)
wait_for "$TLS_LOG" "READY" "python TLS echo"

MTLS_PORT=$(free_port)
MTLS_LOG="$D/mtls-server.log"
rm -f "$MTLS_LOG"
"$PY" "$D/tls_echo.py" --port "$MTLS_PORT" --cert "$C/server.crt" \
    --key "$C/server.key" --ca "$C/ca.crt" --require-client-cert \
    --log "$MTLS_LOG" &
PIDS+=($!)
wait_for "$MTLS_LOG" "READY" "python mTLS echo"

TROJAN_PORT=$(free_port)
TROJAN_LOG="$D/trojan-server.log"
rm -f "$TROJAN_LOG"
"$PY" "$D/tls_echo.py" --port "$TROJAN_PORT" --cert "$C/server.crt" \
    --key "$C/server.key" --ca "$C/ca.crt" --require-client-cert \
    --trojan-echo --log "$TROJAN_LOG" &
PIDS+=($!)
wait_for "$TROJAN_LOG" "READY" "python Trojan mTLS echo"

info "§0 未启用 BORING_TLS 的构建（默认路径回归 + 特殊选项明确拒绝）"
run "未启用 BORING_TLS：默认系统 TLS 路径行为不变" \
    "$D/noflag/tls-core-selftest" raw-echo --server 127.0.0.1 --port "$TLS_PORT" \
        --bytes 64 --set sni=localhost --set skip-cert-verify=true
run "未启用 BORING_TLS：mTLS 选项必须明确报错（不静默降级）" \
    "$D/noflag/tls-core-selftest" raw-echo --server 127.0.0.1 --port "$TLS_PORT" \
        --set sni=localhost \
        --set-file certificate="$C/client.crt" \
        --set-file private-key="$C/client.key" \
        --expect-fail "该构建未启用 BoringTLS"

# ── §1 mTLS ─────────────────────────────────────────────────────────
info "§1 mTLS（客户端证书）"
run "mTLS 正向：PEM 文本形态 + 系统信任 CA + 主机名校验" \
    env SSL_CERT_FILE="$C/ca.crt" "$BIN" raw-echo \
        --server 127.0.0.1 --port "$MTLS_PORT" --bytes 1200 \
        --set sni=localhost \
        --set-file certificate="$C/client.crt" \
        --set-file private-key="$C/client.key"
assert_log "$MTLS_LOG" "CLIENT_CERT=yes" "服务端收到客户端证书"

run "mTLS 正向：certificate/private-key 文件路径形态" \
    env SSL_CERT_FILE="$C/ca.crt" "$BIN" raw-echo \
        --server 127.0.0.1 --port "$MTLS_PORT" --bytes 64 \
        --set sni=localhost \
        --set-ref certificate="$C/client.crt" \
        --set-ref private-key="$C/client.key"
assert_log "$MTLS_LOG" "CLIENT_CERT=yes" "路径形态也能加载客户端证书"

run "mTLS 负向：BoringTLS 路径但不带客户端证书，服务端拒绝" \
    env SSL_CERT_FILE="$C/ca.crt" "$BIN" raw-echo \
        --server 127.0.0.1 --port "$MTLS_PORT" --bytes 64 \
        --set sni=localhost --set name-cert-verify=localhost \
        --expect-fail-any
assert_log "$MTLS_LOG" "PEER_DID_NOT_RETURN_A_CERTIFICATE" "服务端确认缺客户端证书"

run "mTLS 负向：certificate 与 private-key 不匹配（配置期明确失败）" \
    "$BIN" raw-echo --server 127.0.0.1 --port "$MTLS_PORT" \
        --set sni=localhost \
        --set-file certificate="$C/client.crt" \
        --set-file private-key="$C/server.key" \
        --expect-fail "不匹配"

run "mTLS 负向：certificate 文件不可读（NE 沙箱场景明确报错）" \
    "$BIN" raw-echo --server 127.0.0.1 --port "$MTLS_PORT" \
        --set sni=localhost \
        --set-ref certificate="$D/does-not-exist.pem" \
        --set-ref private-key="$C/client.key" \
        --expect-fail "不是可读文件"

# ── §2 主机名 / pinning / name-cert-verify ──────────────────────────
info "§2 主机名校验 / 证书 pinning / name-cert-verify"
run "主机名正向：系统信任 CA + sni=localhost 且带 mTLS 证书（BoringTLS 路径）" \
    env SSL_CERT_FILE="$C/ca.crt" "$BIN" raw-echo \
        --server 127.0.0.1 --port "$TLS_PORT" --bytes 64 \
        --set sni=localhost \
        --set-file certificate="$C/client.crt" \
        --set-file private-key="$C/client.key"

run "主机名负向：错误 SNI 必须 CERTIFICATE_VERIFY_FAILED" \
    env SSL_CERT_FILE="$C/ca.crt" "$BIN" raw-echo \
        --server 127.0.0.1 --port "$TLS_PORT" \
        --set sni=wrong.example \
        --set-file certificate="$C/client.crt" \
        --set-file private-key="$C/client.key" \
        --expect-fail "CERTIFICATE_VERIFY_FAILED"

run "pinning 正向：证书 DER 的 SHA-256（无需 CA 信任链）" \
    "$BIN" raw-echo --server 127.0.0.1 --port "$TLS_PORT" --bytes 1200 \
        --set sni=localhost --set fingerprint="$SERVER_PIN"

run "pinning 正向：带冒号分隔的十六进制" \
    "$BIN" raw-echo --server 127.0.0.1 --port "$TLS_PORT" --bytes 32 \
        --set sni=localhost --set fingerprint="$SERVER_PIN_COLON"

run "pinning 负向：指纹不匹配必须明确失败" \
    "$BIN" raw-echo --server 127.0.0.1 --port "$TLS_PORT" \
        --set sni=localhost \
        --set fingerprint="0000000000000000000000000000000000000000000000000000000000000000" \
        --expect-fail "证书指纹不匹配"

run "pinning 负向：浏览器指纹名要明确报错（不是 pinning 值）" \
    "$BIN" raw-echo --server 127.0.0.1 --port "$TLS_PORT" \
        --set sni=localhost --set fingerprint=chrome \
        --expect-fail "浏览器指纹"

run "name-cert-verify 正向：SNI 写错但用显式名字校验通过" \
    env SSL_CERT_FILE="$C/ca.crt" "$BIN" raw-echo \
        --server 127.0.0.1 --port "$TLS_PORT" --bytes 64 \
        --set sni=wrong.example --set name-cert-verify=localhost \
        --set-file certificate="$C/client.crt" \
        --set-file private-key="$C/client.key"

run "name-cert-verify 负向：显式名字不匹配必须失败" \
    env SSL_CERT_FILE="$C/ca.crt" "$BIN" raw-echo \
        --server 127.0.0.1 --port "$TLS_PORT" \
        --set sni=localhost --set name-cert-verify=wrong.example \
        --set-file certificate="$C/client.crt" \
        --set-file private-key="$C/client.key" \
        --expect-fail "CERTIFICATE_VERIFY_FAILED"

# ── §3 ECH ──────────────────────────────────────────────────────────
info "§3 ECH（BoringSSL ECH 服务端工具）"
ECH_PORT=$(free_port)
ECH_LOG="$D/ech-server.log"
rm -f "$ECH_LOG"
"$ECH_SERVER" --port "$ECH_PORT" --cert "$C/pub.crt" --key "$C/pub.key" \
    --public-name public.example > "$ECH_LOG" 2>&1 &
PIDS+=($!)
wait_for "$ECH_LOG" "READY" "BoringSSL ECH 服务端"
ECH_CONFIG=$(grep -m1 'ECH_CONFIG_BASE64=' "$ECH_LOG" | sed 's/ECH_CONFIG_BASE64=//')
[ -n "$ECH_CONFIG" ] || fail "ECH 服务端没有输出 ECHConfigList"

run "ECH 正向：握手成功 + 客户端确认 ECH accepted" \
    "$BIN" raw-echo --server 127.0.0.1 --port "$ECH_PORT" --bytes 1200 \
        --set sni=inner.example --set skip-cert-verify=true \
        --map ech-opts.enable=true --map ech-opts.config="$ECH_CONFIG" \
        --expect-ech true
assert_log "$ECH_LOG" "CONNECTION ECH_ACCEPTED=1 SNI=inner.example" \
    "服务端确认 ECH 解密后看到内层 SNI"

run "ECH 对照：服务端没有 ECH 支持，客户端必须明确拒绝（不降级明文）" \
    "$BIN" raw-echo --server 127.0.0.1 --port "$TLS_PORT" \
        --set sni=inner.example --set skip-cert-verify=true \
        --map ech-opts.enable=true --map ech-opts.config="$ECH_CONFIG" \
        --expect-fail "ECH_REJECTED"
assert_log "$TLS_LOG" "SNI_CALLBACK=public.example" \
    "对照服务端只看到外层 public name（真实 SNI 被隐藏）"

run "ECH 负向：密钥不匹配（A 的 config 连 B）必须明确失败" \
    bash -c '
        set -euo pipefail
        D="$1"; C="$2"; ECH_PORT="$3"; ECH_SERVER="$4"; BIN="$5"
        PORT_B=$(python3 - <<PY
import socket
s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()
PY
)
        LOG_B="$D/ech-server-b.log"
        rm -f "$LOG_B"
        "$ECH_SERVER" --port "$PORT_B" --cert "$C/pub.crt" --key "$C/pub.key" \
            --public-name public.example > "$LOG_B" 2>&1 &
        SRV=$!
        trap "kill $SRV 2>/dev/null || true" EXIT
        for i in $(seq 1 200); do
            grep -q READY "$LOG_B" 2>/dev/null && break
            sleep 0.05
        done
        CONFIG_B=$(grep -m1 ECH_CONFIG_BASE64= "$LOG_B" | sed "s/ECH_CONFIG_BASE64=//")
        CONFIG_A=$(grep -m1 ECH_CONFIG_BASE64= "$D/ech-server.log" | sed "s/ECH_CONFIG_BASE64=//")
        if [ -z "$CONFIG_B" ] || [ -z "$CONFIG_A" ] || [ "$CONFIG_A" = "$CONFIG_B" ]; then
            echo "FAIL ECH 对照配置异常"; exit 1
        fi
        "$BIN" raw-echo --server 127.0.0.1 --port "$PORT_B" \
            --set sni=inner.example --set skip-cert-verify=true \
            --map ech-opts.enable=true --map ech-opts.config="$CONFIG_A" \
            --expect-fail "ECH_REJECTED"
    ' _ "$D" "$C" "$ECH_PORT" "$ECH_SERVER" "$BIN"

run "ECH 负向：非法 ECHConfigList 必须在配置期明确失败" \
    "$BIN" raw-echo --server 127.0.0.1 --port "$ECH_PORT" \
        --set sni=inner.example --set skip-cert-verify=true \
        --map ech-opts.enable=true \
        --map ech-opts.config="bm90LWFuLWVjaC1jb25maWc=" \
        --expect-fail "ECHConfigList 无法解析"

run "ECH 负向：enable=true 但没有 config（未实现 HTTPS 记录查询）必须拒绝" \
    "$BIN" raw-echo --server 127.0.0.1 --port "$ECH_PORT" \
        --set sni=inner.example --set skip-cert-verify=true \
        --map ech-opts.enable=true \
        --expect-fail "ech-opts.config"

# ── §4 真实协议接线：Trojan ─────────────────────────────────────────
info "§4 Trojan TLS + mTLS 真实协议 E2E"
run "Trojan + mTLS：真实 Trojan 请求头 + 1200B 回显，证书链与主机名校验都开" \
    env SSL_CERT_FILE="$C/ca.crt" "$BIN" trojan \
        --server 127.0.0.1 --port "$TROJAN_PORT" --password "test-password" \
        --target-host localhost --target-port 80 --bytes 1200 \
        --set sni=localhost \
        --set-file certificate="$C/client.crt" \
        --set-file private-key="$C/client.key"
assert_log "$TROJAN_LOG" "CLIENT_CERT=yes" "Trojan 服务端收到客户端证书"
assert_log "$TROJAN_LOG" "TROJAN_HEADER_OK" "Trojan 请求头按协议解析成功"

run "Trojan + ECH：真实协议 + ECH（服务端确认 ECH accepted）" \
    bash -c '
        set -euo pipefail
        D="$1"; C="$2"; ECH_SERVER="$3"; BIN="$4"
        PORT=$(python3 - <<PY
import socket
s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()
PY
)
        LOG="$D/ech-trojan-server.log"
        rm -f "$LOG"
        "$ECH_SERVER" --port "$PORT" --cert "$C/pub.crt" --key "$C/pub.key" \
            --public-name public.example --trojan-echo > "$LOG" 2>&1 &
        SRV=$!
        trap "kill $SRV 2>/dev/null || true" EXIT
        for i in $(seq 1 200); do
            grep -q READY "$LOG" 2>/dev/null && break
            sleep 0.05
        done
        CONFIG=$(grep -m1 ECH_CONFIG_BASE64= "$LOG" | sed "s/ECH_CONFIG_BASE64=//")
        [ -n "$CONFIG" ] || { echo "FAIL ECH 服务端没有配置"; cat "$LOG"; exit 1; }
        "$BIN" trojan --server 127.0.0.1 --port "$PORT" \
            --password "test-password" --target-host localhost --target-port 80 \
            --bytes 1200 --set sni=inner.example --set skip-cert-verify=true \
            --map ech-opts.enable=true --map ech-opts.config="$CONFIG" \
            --expect-ech true
        grep -q "CONNECTION ECH_ACCEPTED=1 SNI=inner.example" "$LOG" || {
            echo "FAIL Trojan+ECH 服务端没有报告 ECH accepted"; cat "$LOG"; exit 1; }
        grep -q "TROJAN_HEADER_OK" "$LOG" || {
            echo "FAIL Trojan+ECH 服务端没有解析到 Trojan 头"; cat "$LOG"; exit 1; }
    ' _ "$D" "$C" "$ECH_SERVER" "$BIN"

# ── §4b 真实协议接线：VLESS（ECH / mTLS / pinning / name-cert-verify）──
info "§4b VLESS：ECH / mTLS / pinning / name-cert-verify"
VLESS_UUID="b831381d-6324-4d53-ad4f-8cda48b30811"

# 服务端 A：VLESS + ECH（自签证书 public.example，ECH 由 BoringSSL 工具生成）
VLESS_ECH_PORT=$(free_port)
VLESS_ECH_LOG="$D/vless-ech-server.log"
rm -f "$VLESS_ECH_LOG"
"$ECH_SERVER" --port "$VLESS_ECH_PORT" --cert "$C/pub.crt" --key "$C/pub.key" \
    --public-name public.example --vless-uuid "$VLESS_UUID" > "$VLESS_ECH_LOG" 2>&1 &
PIDS+=($!)
wait_for "$VLESS_ECH_LOG" "READY" "VLESS+ECH 服务端"
VLESS_ECH_CONFIG=$(grep -m1 'ECH_CONFIG_BASE64=' "$VLESS_ECH_LOG" | sed 's/ECH_CONFIG_BASE64=//')
[ -n "$VLESS_ECH_CONFIG" ] || fail "VLESS ECH 服务端没有输出 ECHConfigList"

run "VLESS + ECH 正向：32B 回显（服务端确认 ECH accepted + VLESS 头）" \
    "$BIN" vless --server 127.0.0.1 --port "$VLESS_ECH_PORT" \
        --uuid "$VLESS_UUID" --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
        --bytes 32 --set tls=true --set sni=inner.example \
        --set skip-cert-verify=true \
        --map ech-opts.enable=true --map ech-opts.config="$VLESS_ECH_CONFIG"
assert_log "$VLESS_ECH_LOG" "CONNECTION ECH_ACCEPTED=1 SNI=inner.example" \
    "VLESS 链路 ECH accepted，服务端看到内层 SNI"
assert_log "$VLESS_ECH_LOG" "VLESS_HEADER_OK VERSION=0 CMD=1 ATYP=0x01" \
    "VLESS 请求头按协议解析"
assert_log "$VLESS_ECH_LOG" "UUID_MATCH=1" "VLESS UUID 匹配"

run "VLESS + ECH 正向：1200B 回显" \
    "$BIN" vless --server 127.0.0.1 --port "$VLESS_ECH_PORT" \
        --uuid "$VLESS_UUID" --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
        --bytes 1200 --set tls=true --set sni=inner.example \
        --set skip-cert-verify=true \
        --map ech-opts.enable=true --map ech-opts.config="$VLESS_ECH_CONFIG"

# 服务端 B：VLESS + mTLS（要求客户端证书；用 CA 签发的 localhost 证书）
VLESS_MTLS_PORT=$(free_port)
VLESS_MTLS_LOG="$D/vless-mtls-server.log"
rm -f "$VLESS_MTLS_LOG"
"$ECH_SERVER" --port "$VLESS_MTLS_PORT" --cert "$C/server.crt" --key "$C/server.key" \
    --no-ech --vless-uuid "$VLESS_UUID" \
    --require-client-cert --client-ca "$C/ca.crt" > "$VLESS_MTLS_LOG" 2>&1 &
PIDS+=($!)
wait_for "$VLESS_MTLS_LOG" "READY" "VLESS+mTLS 服务端"

run "VLESS + mTLS 正向：客户端证书 + 系统信任 CA + 主机名校验" \
    env SSL_CERT_FILE="$C/ca.crt" "$BIN" vless \
        --server 127.0.0.1 --port "$VLESS_MTLS_PORT" --uuid "$VLESS_UUID" \
        --target-host 127.0.0.1 --target-port "$ECHO_PORT" --bytes 1200 \
        --set tls=true --set sni=localhost \
        --set-file certificate="$C/client.crt" \
        --set-file private-key="$C/client.key"
assert_log "$VLESS_MTLS_LOG" "CONNECTION ECH_ACCEPTED=0 SNI=localhost CLIENT_CERT=1" \
    "VLESS mTLS 服务端收到客户端证书"
assert_log "$VLESS_MTLS_LOG" "VLESS_HEADER_OK" "mTLS 链路上 VLESS 头解析成功"

run "VLESS + mTLS 负向：不带客户端证书必须失败" \
    env SSL_CERT_FILE="$C/ca.crt" "$BIN" vless \
        --server 127.0.0.1 --port "$VLESS_MTLS_PORT" --uuid "$VLESS_UUID" \
        --target-host 127.0.0.1 --target-port "$ECHO_PORT" --bytes 64 \
        --set tls=true --set sni=localhost --set name-cert-verify=localhost \
        --expect-fail-any
assert_log "$VLESS_MTLS_LOG" "HANDSHAKE_FAILED" "mTLS 负向：服务端拒绝无客户端证书的握手"

# 服务端 C：VLESS 裸 TLS（不要求客户端证书），用于 pinning / name-cert-verify /
# 默认系统 TLS 路径回归。
VLESS_PLAIN_PORT=$(free_port)
VLESS_PLAIN_LOG="$D/vless-plain-server.log"
rm -f "$VLESS_PLAIN_LOG"
"$ECH_SERVER" --port "$VLESS_PLAIN_PORT" --cert "$C/server.crt" --key "$C/server.key" \
    --no-ech --vless-uuid "$VLESS_UUID" > "$VLESS_PLAIN_LOG" 2>&1 &
PIDS+=($!)
wait_for "$VLESS_PLAIN_LOG" "READY" "VLESS 裸 TLS 服务端"

run "VLESS 默认系统 TLS 路径回归（skip-cert-verify，无特殊 TLS 选项）" \
    "$BIN" vless --server 127.0.0.1 --port "$VLESS_PLAIN_PORT" \
        --uuid "$VLESS_UUID" --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
        --bytes 1200 --set tls=true --set sni=localhost --set skip-cert-verify=true

run "VLESS pinning 正向：证书 DER SHA-256（强制走 BoringTLS）" \
    "$BIN" vless --server 127.0.0.1 --port "$VLESS_PLAIN_PORT" \
        --uuid "$VLESS_UUID" --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
        --bytes 1200 --set tls=true --set sni=localhost \
        --set fingerprint="$SERVER_PIN"

run "VLESS pinning 负向：错误指纹必须明确失败" \
    "$BIN" vless --server 127.0.0.1 --port "$VLESS_PLAIN_PORT" \
        --uuid "$VLESS_UUID" --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
        --set tls=true --set sni=localhost \
        --set fingerprint="0000000000000000000000000000000000000000000000000000000000000000" \
        --expect-fail "证书指纹不匹配"

run "VLESS name-cert-verify 正向：SNI 写错但显式名字校验通过" \
    env SSL_CERT_FILE="$C/ca.crt" "$BIN" vless \
        --server 127.0.0.1 --port "$VLESS_PLAIN_PORT" --uuid "$VLESS_UUID" \
        --target-host 127.0.0.1 --target-port "$ECHO_PORT" --bytes 64 \
        --set tls=true --set sni=wrong.example --set name-cert-verify=localhost

run "VLESS name-cert-verify 负向：显式名字不匹配必须失败" \
    env SSL_CERT_FILE="$C/ca.crt" "$BIN" vless \
        --server 127.0.0.1 --port "$VLESS_PLAIN_PORT" --uuid "$VLESS_UUID" \
        --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
        --set tls=true --set sni=localhost --set name-cert-verify=wrong.example \
        --expect-fail "CERTIFICATE_VERIFY_FAILED"

# ── §4c VMess：默认系统 TLS 回归 + 特殊选项接线 ─────────────────────
info "§4c VMess（xray vmess+tls inbound）：默认路径回归 + ECH 接线"
XRAY_BIN="${XRAY_BIN:-$ROOT/build/xray}"
if [ ! -x "$XRAY_BIN" ]; then
    echo "==> 编译 Xray-core（仅作 VMess TLS 测试对端）"
    (cd Tools/XrayServer && GOFLAGS=-mod=mod GOPROXY="${GOPROXY:-off}" GOSUMDB=off \
        go build -o "$ROOT/build/xray" github.com/xtls/xray-core/main) \
        || fail "Xray-core 编译失败（VMess TLS E2E 需要它）"
    XRAY_BIN="$ROOT/build/xray"
fi
VMESS_PORT=$(free_port)
VMESS_LOG="$D/vmess-xray.log"
rm -f "$VMESS_LOG"
cat > "$D/vmess-xray.json" <<JSON
{
  "log": {"loglevel": "warning"},
  "inbounds": [{
    "listen": "127.0.0.1",
    "port": $VMESS_PORT,
    "protocol": "vmess",
    "settings": {"clients": [{"id": "$VLESS_UUID"}]},
    "streamSettings": {
      "network": "tcp",
      "security": "tls",
      "tlsSettings": {
        "certificates": [{
          "certificateFile": "$C/server.crt",
          "keyFile": "$C/server.key"
        }]
      }
    }
  }],
  "outbounds": [{"protocol": "freedom"}]
}
JSON
"$XRAY_BIN" run -c "$D/vmess-xray.json" > "$VMESS_LOG" 2>&1 &
PIDS+=($!)
wait_for "$VMESS_LOG" "started" "xray vmess+tls inbound"

run "VMess 默认系统 TLS 路径回归（skip-cert-verify，无特殊 TLS 选项）" \
    "$BIN" vmess --server 127.0.0.1 --port "$VMESS_PORT" \
        --uuid "$VLESS_UUID" --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
        --bytes 1200 --set tls=true --set sni=localhost --set skip-cert-verify=true

run "VMess 特殊选项确实接进 BoringTLS：ECH 配置打到非 ECH 服务端必须 ECH_REJECTED" \
    "$BIN" vmess --server 127.0.0.1 --port "$VMESS_PORT" \
        --uuid "$VLESS_UUID" --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
        --set tls=true --set sni=inner.example --set skip-cert-verify=true \
        --map ech-opts.enable=true --map ech-opts.config="$VLESS_ECH_CONFIG" \
        --expect-fail "ECH_REJECTED"

# ── §5 真实协议接线：AnyTLS（mihomo inbound）────────────────────────
info "§5 AnyTLS（mihomo anytls inbound：明文 + mTLS 两个 listener）"
ANYTLS_HOME="$D/mihomo-home"
mkdir -p "$ANYTLS_HOME"
cp "$C/server.crt" "$C/server.key" "$C/ca.crt" "$ANYTLS_HOME/"
ANYTLS_PORT=$(free_port)
ANYTLS_MTLS_PORT=$(free_port)
cat > "$ANYTLS_HOME/config.yaml" <<YAML
log-level: info
mode: rule
ipv6: false
listeners:
  - name: anytls-plain
    type: anytls
    port: $ANYTLS_PORT
    listen: 127.0.0.1
    users:
      testuser: testpass
    certificate: server.crt
    private-key: server.key
  - name: anytls-mtls
    type: anytls
    port: $ANYTLS_MTLS_PORT
    listen: 127.0.0.1
    users:
      testuser: testpass
    certificate: server.crt
    private-key: server.key
    client-auth-type: require-and-verify
    client-auth-cert: ca.crt
rules:
  - MATCH,DIRECT
YAML
MIHOMO_LOG="$D/mihomo.log"
rm -f "$MIHOMO_LOG"
"$MIHOMO" -d "$ANYTLS_HOME" -f "$ANYTLS_HOME/config.yaml" > "$MIHOMO_LOG" 2>&1 &
PIDS+=($!)
wait_for "$MIHOMO_LOG" "proxy listening" "mihomo anytls inbound"
ANYTLS_LOG="$D/anytls-server.log"
cp "$MIHOMO_LOG" "$ANYTLS_LOG"

run "AnyTLS 默认系统 TLS 路径回归（skip-cert-verify，未走 BoringTLS）" \
    "$BIN" anytls --server 127.0.0.1 --port "$ANYTLS_PORT" \
        --password testpass --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
        --bytes 1200 --set skip-cert-verify=true

run "AnyTLS 链/名校验路径（name-cert-verify 强制 BoringTLS + 系统信任 CA）" \
    env SSL_CERT_FILE="$C/ca.crt" "$BIN" anytls \
        --server 127.0.0.1 --port "$ANYTLS_PORT" --password testpass \
        --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
        --bytes 1200 --set sni=localhost --set name-cert-verify=localhost

run "AnyTLS + mTLS 正向（BoringTLS + 客户端证书，服务端 require-and-verify）" \
    env SSL_CERT_FILE="$C/ca.crt" "$BIN" anytls \
        --server 127.0.0.1 --port "$ANYTLS_MTLS_PORT" --password testpass \
        --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
        --bytes 1200 --set sni=localhost \
        --set-file certificate="$C/client.crt" \
        --set-file private-key="$C/client.key"

run "AnyTLS mTLS 负向：无客户端证书必须失败" \
    env SSL_CERT_FILE="$C/ca.crt" "$BIN" anytls \
        --server 127.0.0.1 --port "$ANYTLS_MTLS_PORT" --password testpass \
        --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
        --bytes 64 --set sni=localhost --set name-cert-verify=localhost \
        --expect-fail-any

# ── §6 真实协议接线：HTTPS 代理（默认系统 TLS 回归 + mTLS）──────────
info "§6 HTTPProxyDialer（https）：默认系统 TLS 路径回归 + mTLS"
PROXY_PORT=$(free_port)
PROXY_LOG="$D/https-proxy.log"
rm -f "$PROXY_LOG"
"$PY" "$D/connect_proxy.py" --port "$PROXY_PORT" --cert "$C/server.crt" \
    --key "$C/server.key" --log "$PROXY_LOG" &
PIDS+=($!)
wait_for "$PROXY_LOG" "READY" "python HTTPS CONNECT 代理"

PROXY_MTLS_PORT=$(free_port)
PROXY_MTLS_LOG="$D/https-proxy-mtls.log"
rm -f "$PROXY_MTLS_LOG"
"$PY" "$D/connect_proxy.py" --port "$PROXY_MTLS_PORT" --cert "$C/server.crt" \
    --key "$C/server.key" --ca "$C/ca.crt" --require-client-cert \
    --log "$PROXY_MTLS_LOG" &
PIDS+=($!)
wait_for "$PROXY_MTLS_LOG" "READY" "python HTTPS CONNECT 代理（mTLS）"

run "HTTPS 代理默认系统 TLS 路径回归（skip-cert-verify，未走 BoringTLS）" \
    "$BIN" https --server 127.0.0.1 --port "$PROXY_PORT" \
        --target-host 127.0.0.1 --target-port "$ECHO_PORT" --bytes 1200 \
        --set skip-cert-verify=true
assert_log "$PROXY_LOG" "CONNECT 127.0.0.1:$ECHO_PORT" "代理完成 CONNECT"

run "HTTPS 代理默认 TLS 路径负向：自签证书不 skip 必须失败" \
    "$BIN" https --server 127.0.0.1 --port "$PROXY_PORT" \
        --target-host 127.0.0.1 --target-port "$ECHO_PORT" \
        --expect-fail "TLS"

run "HTTPS 代理 + mTLS：BoringTLS 客户端证书 + 系统信任 CA + CONNECT 回显" \
    env SSL_CERT_FILE="$C/ca.crt" "$BIN" https \
        --server 127.0.0.1 --port "$PROXY_MTLS_PORT" \
        --target-host 127.0.0.1 --target-port "$ECHO_PORT" --bytes 1200 \
        --set sni=localhost \
        --set-file certificate="$C/client.crt" \
        --set-file private-key="$C/client.key"
assert_log "$PROXY_MTLS_LOG" "CONNECT 127.0.0.1:$ECHO_PORT" "mTLS 代理完成 CONNECT"

# ── §7 supports 矩阵 ────────────────────────────────────────────────
info "§7 supports() 接受/拒绝矩阵"
run "Trojan / AnyTLS / VLESS / VMess / HTTP 的 TLS 修饰器接受 & 其它修饰器明确拒绝" "$BIN" supports

echo ""
echo "=============================================="
echo "PASS run-tls-mtls-ech-selftest（全部用例）"
echo "=============================================="
