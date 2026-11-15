#!/bin/bash
# OpenVPN 原生客户端自检（官方 OpenVPN 服务端 + userspace tun；不启动 VPN）。
#
# 覆盖：
#   - LZO1X 压缩/解压：与系统 liblzo2 双向向量互验
#     （swift 压缩 → liblzo2 解压；liblzo2 压缩 → swift 解压）
#   - comp-lzo adaptive：UDP / TCP 下 64/512/1200B ICMP 回显
#   - IPv6：ifconfig-ipv6 / route-ipv6 / tun-ipv6 解析与 ICMPv6 回显，UDP / TCP
#
# 服务端用 `--dev-node unix:<脚本>` 把 tun 交给 userspace 回显程序，
# 因此不需要 root/utun，也不是「启动 VPN」。
#
# 环境变量：
#   OPENVPN=/path/to/openvpn
#       默认取 PATH 里的 openvpn（本机为官方 2.7.9）
#   OPENVPN_WITH_COMPRESSOR=/path/to/openvpn
#       可选：一个「发送侧仍会压缩」的构建（官方 2.7 起不再压缩发送）。
#       设置后会额外跑一轮，验证客户端解压真实压缩回包。
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
D="$ROOT/build/openvpn-selftest"
rm -rf "$D"
mkdir -p "$D"

OPENVPN="${OPENVPN:-$(command -v openvpn || true)}"
if [ -z "$OPENVPN" ] || [ ! -x "$OPENVPN" ]; then
    echo "找不到 openvpn（用 OPENVPN=/path/to/openvpn 指定）" >&2
    exit 1
fi
echo "==> 服务端：$("$OPENVPN" --version | head -1)"

# ── 编译自检工具 ────────────────────────────────────────────────────────
echo "==> 编译 LZO 向量自检"
xcrun swiftc -O -swift-version 5 \
    ne/Merged/OVPNLZO.swift Tools/OVPNLZOSelfTest.swift \
    -o "$D/lzotest"

echo "==> 编译 OpenVPN 数据面探针"
xcrun swiftc -O -swift-version 5 -strict-concurrency=minimal \
    ne/Merged/Diag.swift ne/Merged/EngineProtocol.swift ne/Merged/LatencyStore.swift \
    ne/Merged/OVPNLZO.swift ne/Merged/OpenVPNProtocol.swift ne/Merged/OpenVPNEngine.swift \
    Tools/OpenVPNNativeSelfTest.swift \
    -framework NetworkExtension -framework Security -framework CryptoKit -framework Network \
    -o "$D/probe"

# ── LZO1X 向量：两个方向都与 liblzo2 互验 ───────────────────────────────
echo "==> LZO1X 向量互验（liblzo2）"
"$D/lzotest" gen "$D/lzo" > "$D/lzo-gen.log"
python3 - "$D/lzo" <<'PY'
import ctypes
import ctypes.util
import sys

out_dir = sys.argv[1]
path = ctypes.util.find_library("lzo2")
if not path:
    raise SystemExit("找不到 liblzo2（OpenVPN 依赖 LZO，理论上应存在）")
lib = ctypes.CDLL(path)
lib.lzo1x_1_compress.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p,
                                 ctypes.POINTER(ctypes.c_size_t), ctypes.c_char_p]
lib.lzo1x_1_compress.restype = ctypes.c_int
lib.lzo1x_decompress_safe.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p,
                                      ctypes.POINTER(ctypes.c_size_t), ctypes.c_char_p]
lib.lzo1x_decompress_safe.restype = ctypes.c_int

def compress(data):
    out = ctypes.create_string_buffer(len(data) + len(data) // 16 + 128)
    olen = ctypes.c_size_t(len(out))
    wrk = ctypes.create_string_buffer(16384 * 8)
    assert lib.lzo1x_1_compress(data, len(data), out, ctypes.byref(olen), wrk) == 0
    return out.raw[:olen.value]

def decompress(data, size):
    out = ctypes.create_string_buffer(size + 64)
    olen = ctypes.c_size_t(len(out))
    rc = lib.lzo1x_decompress_safe(data, len(data), out, ctypes.byref(olen), None)
    assert rc == 0, rc
    return out.raw[:olen.value]

index = 0
swift_ok = 0
while True:
    try:
        raw = open(f"{out_dir}/raw-{index}.bin", "rb").read()
    except FileNotFoundError:
        break
    ref = compress(raw)
    open(f"{out_dir}/ref-{index}.lzo", "wb").write(ref)
    assert decompress(ref, len(raw)) == raw, index
    # liblzo2 解我们压缩器的输出
    ours = open(f"{out_dir}/swift-{index}.lzo", "rb").read()
    assert decompress(ours, len(raw)) == raw, f"liblzo2 解不了 swift 输出 #{index}"
    swift_ok += 1
    index += 1
print(f"liblzo2 双向互验：{swift_ok} 组向量通过")
PY
"$D/lzotest" verify "$D/lzo" "$D/lzo" | tail -3

# ── 证书 ────────────────────────────────────────────────────────────────
echo "==> 生成测试 CA / 证书"
openssl genrsa -out "$D/ca.key" 2048 2>/dev/null
openssl req -x509 -new -key "$D/ca.key" -sha256 -days 3650 \
    -subj "/CN=SDP OpenVPN Test CA" -out "$D/ca.crt" 2>/dev/null
for name in server client; do
    openssl genrsa -out "$D/$name.key" 2048 2>/dev/null
    openssl req -new -key "$D/$name.key" -subj "/CN=$name" -out "$D/$name.csr" 2>/dev/null
    openssl x509 -req -in "$D/$name.csr" -CA "$D/ca.crt" -CAkey "$D/ca.key" \
        -CAcreateserial -days 3650 -sha256 -out "$D/$name.crt" 2>/dev/null
done

free_port() {
    python3 - "$1" <<'PY'
import socket
import sys
kind = sys.argv[1]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if kind == "udp" else socket.SOCK_STREAM)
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

# 每个用例一个 tun 回显包装，日志分开便于定位。
write_tun() {
    local name="$1"
    cat > "$D/tun-$name.sh" <<EOF
#!/bin/bash
export TUN_ECHO_LOG="$D/tun-$name.log"
exec /usr/bin/python3 "$ROOT/scripts/ovpn-tun-echo.py"
EOF
    chmod +x "$D/tun-$name.sh"
}

# run_case <name> <server-proto> <client-proto> <mode> <comp-lzo:yes|no> <ipv6:yes|no> [with-compressor:yes|no]
run_case() {
    local name="$1" server_proto="$2" client_proto="$3" mode="$4" comp="$5" ipv6="$6"
    local with_compressor="${7:-no}"
    local bin="$OPENVPN"
    if [ "$with_compressor" = "yes" ]; then
        bin="$OPENVPN_WITH_COMPRESSOR"
        if [ -z "${bin:-}" ] || [ ! -x "$bin" ]; then
            echo "跳过 ${name}：没有设置 OPENVPN_WITH_COMPRESSOR" >&2
            return 0
        fi
    fi
    local port server_verb=6
    if [ "$with_compressor" = "yes" ]; then
        # D_COMP（"LZO compress/decompress"）是 verb 9 才打印的调试日志。
        server_verb=9
    fi
    port=$(free_port "$client_proto")

    write_tun "$name"
    local conf="$D/server-$name.conf"
    cat > "$conf" <<EOF
mode server
tls-server
dev tun
dev-node unix:$D/tun-$name.sh
proto $server_proto
local 127.0.0.1
port $port
topology subnet
server 10.77.0.0 255.255.255.0
ca $D/ca.crt
cert $D/server.crt
key $D/server.key
dh none
tls-version-min 1.2
cipher AES-256-GCM
data-ciphers AES-256-GCM:AES-128-GCM
auth SHA256
keepalive 10 60
verb ${server_verb}
script-security 2
EOF
    if [ "$comp" = "yes" ]; then
        echo "comp-lzo adaptive" >> "$conf"
    fi
    if [ "$ipv6" = "yes" ]; then
        cat >> "$conf" <<'EOF'
server-ipv6 2001:db8:0:123::/64
push "route-ipv6 2001:db8:99::/48"
EOF
    fi

    local probe_json="$D/probe-$name.json"
    python3 - "$probe_json" "$D" "$port" "$client_proto" "$mode" "$comp" <<'PY'
import json
import sys

path, d, port, proto, mode, comp = sys.argv[1:7]
cfg = {
    "server": "127.0.0.1",
    "port": int(port),
    "proto": proto,
    "cipher": "AES-256-GCM",
    "auth": "SHA256",
    "ca": f"{d}/ca.crt",
    "cert": f"{d}/client.crt",
    "key": f"{d}/client.key",
    "mode": mode,
    "sizes": "64,512,1200",
}
if comp == "yes":
    cfg["comp-lzo"] = "adaptive"
if mode == "ipv4":
    cfg["expect-local4"] = "10.77.0.2"
    cfg["peer4"] = "10.77.0.1"
else:
    cfg["expect-local6"] = "2001:db8:0:123::1000"
    cfg["expect-route6"] = "2001:db8:99::/48"
    cfg["peer6"] = "2001:db8:0:123::1"
open(path, "w").write(json.dumps(cfg, indent=2))
PY

    rm -f "$D/tun-$name.log" "$D/server-$name.log"
    echo "==> 用例 ${name}（proto=${server_proto} mode=${mode} comp-lzo=${comp}）"
    "$bin" --config "$conf" > "$D/server-$name.log" 2>&1 &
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

    "$D/probe" "$probe_json" | tee "$D/probe-$name.log"
    grep -q "RESULT PASS" "$D/probe-$name.log"

    local replies
    replies=$(grep -c '^echo reply' "$D/tun-$name.log" || true)
    if [ "$replies" -ne 3 ]; then
        echo "FAIL ${name}：tun 回显了 $replies 次，期望 3 次" >&2
        cat "$D/tun-$name.log" >&2
        cleanup
        return 1
    fi
    if grep -q "is used inconsistently" "$D/server-$name.log"; then
        echo "FAIL ${name}：OCC 选项不一致：" >&2
        grep "is used inconsistently" "$D/server-$name.log" >&2
        cleanup
        return 1
    fi
    if [ "$mode" = "ipv6" ] && ! grep -q '2001:db8:0:123::/64' "$D/server-$name.log"; then
        : # 服务端不打印路由；地址/路由已由探针通过 engine.addresses/routes 断言
    fi
    if [ "$with_compressor" = "yes" ]; then
        grep -q 'LZO decompress [0-9].* -> ' "$D/server-$name.log" || {
            echo "FAIL ${name}：服务端没有解压我们发去的压缩帧" >&2
            cleanup
            return 1
        }
        grep -q 'LZO compress [0-9].* -> ' "$D/server-$name.log" || {
            echo "FAIL ${name}：服务端没有压缩回包" >&2
            cleanup
            return 1
        }
        echo "   服务端压缩日志：$(grep -c 'LZO compress [0-9]' "$D/server-$name.log") 次压缩 / $(grep -c 'LZO decompress [0-9]' "$D/server-$name.log") 次解压"
    fi

    cleanup
    echo "    PASS ${name}"
}

# ── 用例 ────────────────────────────────────────────────────────────────
run_case comp-lzo-udp udp udp ipv4 yes no
run_case comp-lzo-tcp tcp-server tcp ipv4 yes no
run_case ipv6-udp udp udp ipv6 no yes
run_case ipv6-tcp tcp-server tcp ipv6 no yes
# 官方 2.7 起发送侧不再压缩；用带发送压缩的构建补测「下载方向」解压。
run_case comp-lzo-download udp udp ipv4 yes no yes

echo
echo "RESULT PASS：LZO 向量 + comp-lzo（UDP/TCP）+ IPv6（UDP/TCP）全部通过"
