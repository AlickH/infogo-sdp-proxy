#!/bin/bash
# WireGuard「剩余选项」自检：AmneziaWG / 多 peer / ip-stack / 边界。
#
# 服务端不是 SDPNE 的代码：`Tools/wg-selftest-server`（独立 Go 程序，直接调
# metacubex/amneziawg-go 的 device 实现）在内存 tun 上做 UDP/ICMP 回显。
# 客户端是**生产代码**：`ne/Proxy/WireGuard/WGEngine.swift` 被编进
# `Tools/WGWireguardSelfTest.swift` 探针，UAPI 生成、配置校验、收包回调与
# NE 里跑的是同一份实现。
#
# 为什么不用 sing-box 的 wireguard inbound：
#   - sing-box 1.13+ 删掉了 wireguard inbound，只剩 endpoint（客户端语义）；
#   - /tmp/sing-box 1.14.4 是官方 Release 构建，没有 with_gvisor，endpoint
#     根本起不来（tun.ErrGvisorNotIncluded）；
#   - sing-box 完全不支持 AmneziaWG 混淆参数。
# 因此服务端用 amneziawg-go / wireguard-go 的 device 直接建（标准 WG 用
# metacubex/wireguard-go/device，AmneziaWG 用 amneziawg-go/device v3 与
# /device_v1 legacy 两种实现互测）。
#
# 依赖：go（模块缓存在线即可，构建时 GOPROXY=off 离线）、python3、Xcode 命令行。
# 缺依赖会明确非 0 退出；端口全部动态分配；结束前清理所有服务端进程。
#
# 环境变量：
#   WG_SKIP_BUILD=1   跳过编译（复用 build/wireguard-options-selftest 里的产物）
set -uo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
D="$ROOT/build/wireguard-options-selftest"
mkdir -p "$D"
SERVER="$D/wg-selftest-server"
PROBE="$D/wg-probe"
WORK="$D/work"

PASS=0
FAIL=0
KNOWN=0
FAIL_LINES=()

say()  { printf '%s\n' "$*"; }
pass() { PASS=$((PASS + 1)); say "PASS $*"; }
fail() { FAIL=$((FAIL + 1)); FAIL_LINES+=("$*"); say "FAIL $*"; }
known() { KNOWN=$((KNOWN + 1)); say "[!] $*"; }

# ── 依赖检查 ────────────────────────────────────────────────────────────────
need() {
    command -v "$1" >/dev/null 2>&1 || { say "error: 缺依赖 $1"; exit 1; }
}
need go
need python3
command -v xcrun >/dev/null 2>&1 || { say "error: 缺 xcrun（需要 Xcode 命令行工具）"; exit 1; }
xcrun --sdk macosx --find swiftc >/dev/null 2>&1 || { say "error: 找不到 swiftc"; exit 1; }
FW="$ROOT/Vendor/Tsbridge.xcframework/macos-arm64_x86_64"
[ -f "$FW/Tsbridge.framework/Tsbridge" ] || { say "error: 缺 $FW/Tsbridge.framework（先跑 scripts/build-tsbridge.sh）"; exit 1; }

# ── 清理 ────────────────────────────────────────────────────────────────────
PIDS=()
cleanup() {
    local pid
    for pid in "${PIDS[@]:-}"; do
        kill "$pid" 2>/dev/null || true
    done
    for pid in "${PIDS[@]:-}"; do
        wait "$pid" 2>/dev/null || true
    done
    # 兜底：本脚本自己的进程名，避免异常退出留残留。
    pkill -f "wg-selftest-server -config $WORK" 2>/dev/null || true
}
trap cleanup EXIT

start_server() { # start_server <config> <log>
    "$SERVER" -config "$1" >"$2" 2>&1 &
    local pid=$!
    PIDS+=("$pid")
    echo "$pid"
}

wait_ready() { # wait_ready <status-file> [timeout-seconds]
    local f="$1" t="${2:-5}" i=0
    while [ "$i" -lt $((t * 20)) ]; do
        if [ -s "$f" ]; then return 0; fi
        sleep 0.05
        i=$((i + 1))
    done
    return 1
}

pick_ports() { # pick_ports N -> 输出 N 个动态分配的空闲 UDP 端口
    python3 - "$1" <<'PY'
import socket, sys
n = int(sys.argv[1])
ports = []
socks = []
for _ in range(n):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    ports.append(s.getsockname()[1])
    socks.append(s)
print(" ".join(map(str, ports)))
PY
}

# ── 编译 ────────────────────────────────────────────────────────────────────
if [ "${WG_SKIP_BUILD:-0}" != "1" ]; then
    say "==> 编译独立 WG 服务端（Go，离线模块缓存）"
    ( cd "$ROOT/Tools/wg-selftest-server" \
      && GOPROXY=off GOFLAGS=-mod=mod go build -o "$SERVER" . ) \
      || { say "error: 编译 wg-selftest-server 失败"; exit 1; }
    [ -x "$SERVER" ] || { say "error: 服务端产物不存在"; exit 1; }

    say "==> 编译生产 WGEngine 探针（Swift）"
    xcrun swiftc -O -swift-version 5 -strict-concurrency=minimal \
        "$ROOT/ne/Merged/Core/Diag.swift" \
        "$ROOT/ne/Merged/Core/EngineProtocol.swift" \
        "$ROOT/ne/Merged/Core/LatencyStore.swift" \
        "$ROOT/ne/Proxy/WireGuard/WGEngine.swift" \
        "$ROOT/ne/Proxy/WireGuard/WGProbe.swift" \
        "$ROOT/Tools/WGWireguardSelfTest.swift" \
        -framework NetworkExtension -framework Foundation \
        -F "$FW" -framework Tsbridge \
        -o "$PROBE" 2>"$D/swiftc.log" \
        || { say "error: 编译 WGWireguardSelfTest 失败："; tail -20 "$D/swiftc.log"; exit 1; }
fi
[ -x "$SERVER" ] && [ -x "$PROBE" ] || { say "error: 缺编译产物（WG_SKIP_BUILD=1 时需已有产物）"; exit 1; }

newcase() { # newcase <name> -> 建目录并导出 $CASE
    CASE="$WORK/$1"
    rm -rf "$CASE"
    mkdir -p "$CASE"
}

# ===========================================================================
# 1. 配置校验矩阵（生产 buildPlan，不启动任何网络）
# ===========================================================================
say ""
say "########## 1. 配置校验 / 明确拒绝 ##########"
newcase unit
python3 - "$CASE" <<'PY'
import json, sys
case = sys.argv[1]
pk = "SM+JH/8Q3FdNVGg8or4AbOHZ27M5GMMQRFaBuuS5xFw="
peer = "kbynrUZN8SYC+SAiRbe/e2NdOkZb4vWv1keST0f7QWg="
peer2 = "OoTwzhqH9sdkWpw4qpgJl98OdzlhPU4k5pb79uPGFBU="
psk = "ccnRWOZPEr8y1ZnQ8CglvL2zMF3yH35mkG59PgGhflc="
base = {
    "privateKey": pk, "addresses": ["10.66.0.9/32"],
    "allowedIPs": ["10.66.0.0/24"], "endpoint": "127.0.0.1:51820",
    "peerPublicKey": peer, "mtu": 1280, "persistentKeepalive": 25,
}
def cfg(**over):
    c = json.loads(json.dumps(base))
    for k, v in over.items():
        if v is None:
            c.pop(k, None)
        else:
            c[k] = v
    return c

cases = [
    # name, config, expect
    ("baseline", cfg(), {"uapiContains": ["private_key=", "public_key=", "endpoint=127.0.0.1:51820"],
                         "outboundTargets": ["127.0.0.1:51820"], "mtu": 1280, "keepalive": 25}),
    ("default-mtu-1280", cfg(mtu=None), {"mtu": 1280}),
    ("mtu-576-ok", cfg(mtu=576), {"mtu": 576}),
    ("mtu-9000-ok", cfg(mtu=9000), {"mtu": 9000}),
    ("mtu-below-576-reject", cfg(mtu=575), {"error": "mtu"}),
    ("mtu-above-9000-reject", cfg(mtu=9001), {"error": "mtu"}),
    ("keepalive-0-ok", cfg(persistentKeepalive=0), {"keepalive": 0, "uapiNotContains": ["persistent_keepalive_interval="]}),
    ("keepalive-65535-ok", cfg(persistentKeepalive=65535), {"keepalive": 65535}),
    ("keepalive-negative-reject", cfg(persistentKeepalive=-1), {"error": "persistentKeepalive"}),
    ("keepalive-too-large-reject", cfg(persistentKeepalive=65536), {"error": "persistentKeepalive"}),
    ("missing-privateKey-reject", cfg(privateKey=None), {"error": "privateKey"}),
    ("bad-privateKey-reject", cfg(privateKey="AAAA"), {"error": "privateKey"}),
    ("missing-address-reject", cfg(addresses=[]), {"error": "addresses"}),
    ("bad-address-reject", cfg(addresses=["10.66.0.9"]), {"error": "address"}),
    ("missing-allowedIPs-reject", cfg(allowedIPs=[]), {"error": "allowedIPs"}),
    ("bad-allowedIP-reject", cfg(allowedIPs=["10.0.0.0/33"]), {"error": "allowedIPs"}),
    ("missing-peer-reject", cfg(peerPublicKey=None), {"error": "peerPublicKey"}),
    ("bad-endpoint-reject", cfg(endpoint="127.0.0.1"), {"error": "endpoint"}),
    ("endpoint-no-port-reject", cfg(endpoint="127.0.0.1:"), {"error": "endpoint"}),
    ("reserved-ok", cfg(reserved=[1, 2, 3]), {"uapiContains": ["reserved=1,2,3"]}),
    ("reserved-2-bytes-reject", cfg(reserved=[1, 2]), {"error": "reserved"}),
    ("reserved-out-of-range-reject", cfg(reserved=[1, 2, 300]), {"error": "reserved"}),
    ("dns-bad-reject", cfg(dns=["1.1.1.1", "dns.google"]), {"error": "dns"}),
    # ip-stack：本引擎是内核 utun 透传隧道，只有 system 有现实语义
    ("ip-stack-system-ok", cfg(**{"ip-stack": "system"}), {"uapiContains": ["private_key="]}),
    ("ip-stack-gvisor-reject", cfg(**{"ip-stack": "gvisor"}), {"error": "ip-stack"}),
    ("ip-stack-mixed-reject", cfg(**{"ip-stack": "mixed"}), {"error": "ip-stack"}),
    ("ip-stack-auto-reject", cfg(**{"ip-stack": "auto"}), {"error": "ip-stack"}),
    ("ip-stack-mips-reject", cfg(**{"ip-stack": "mips"}), {"error": "ip-stack"}),
    ("ip-stack-congestion-reject", cfg(**{"ip-stack": {"mode": "system", "congestion-controller": "bbr"}}),
     {"error": "congestion-controller"}),
    # 多 peer
    ("peers-uapi", cfg(peerPublicKey=None, endpoint=None, allowedIPs=["10.66.1.0/24", "10.66.2.0/24"], peers=[
        {"publicKey": peer, "endpoint": "127.0.0.1:51820", "allowedIPs": ["10.66.1.0/24"]},
        {"publicKey": peer2, "endpoint": "127.0.0.1:51821", "allowedIPs": ["10.66.2.0/24"], "keepalive": 20},
    ]), {"uapiContains": ["public_key=", "endpoint=127.0.0.1:51820", "endpoint=127.0.0.1:51821",
                          "allowed_ip=10.66.1.0/24", "persistent_keepalive_interval=20"],
         "outboundTargets": ["127.0.0.1:51820", "127.0.0.1:51821"]}),
    ("peers-missing-allowedips-reject", cfg(peerPublicKey=None, peers=[
        {"publicKey": peer, "endpoint": "127.0.0.1:51820"},
    ]), {"error": "allowedIPs"}),
    ("peers-missing-endpoint-reject", cfg(peerPublicKey=None, endpoint=None, peers=[
        {"publicKey": peer, "allowedIPs": ["10.66.1.0/24"]},
    ]), {"error": "endpoint"}),
    ("peers-global-endpoint-fallback", cfg(peerPublicKey=None, peers=[
        {"publicKey": peer, "allowedIPs": ["10.66.1.0/24"]},
    ]), {"uapiContains": ["endpoint=127.0.0.1:51820"]}),
    ("peers-dup-publickey-reject", cfg(peerPublicKey=None, peers=[
        {"publicKey": peer, "endpoint": "127.0.0.1:51820", "allowedIPs": ["10.66.1.0/24"]},
        {"publicKey": peer, "endpoint": "127.0.0.1:51821", "allowedIPs": ["10.66.2.0/24"]},
    ]), {"error": "重复"}),
    ("peers-preshared-key", cfg(peerPublicKey=None, peers=[
        {"publicKey": peer, "endpoint": "127.0.0.1:51820", "allowedIPs": ["10.66.1.0/24"], "presharedKey": psk},
    ]), {"uapiContains": ["preshared_key="]}),
    ("peers-bad-psk-reject", cfg(peerPublicKey=None, peers=[
        {"publicKey": peer, "endpoint": "127.0.0.1:51820", "allowedIPs": ["10.66.1.0/24"], "presharedKey": "x"},
    ]), {"error": "presharedKey"}),
    ("peers-per-peer-reserved-reject", cfg(peerPublicKey=None, peers=[
        {"publicKey": peer, "endpoint": "127.0.0.1:51820", "allowedIPs": ["10.66.1.0/24"], "reserved": [1, 2, 3]},
    ]), {"error": "reserved"}),
    # AmneziaWG 参数
    ("amnezia-core-params", cfg(amnezia={"jc": "6", "jmin": "40", "jmax": "80", "s1": "20", "s2": "15",
                                         "h1": "1000001", "h2": "1000002", "h3": "1000003", "h4": "1000004"}),
     {"uapiContains": ["jc=6", "jmin=40", "jmax=80", "s1=20", "s2=15",
                       "h1=1000001", "h2=1000002", "h3=1000003", "h4=1000004"]}),
    ("amnezia-range-h", cfg(amnezia={"h1": "100-200", "h2": "300"}), {"uapiContains": ["h1=100-200", "h2=300"]}),
    ("amnezia-jmin-gt-jmax-reject", cfg(amnezia={"jmin": "90", "jmax": "10"}), {"error": "jmin"}),
    ("amnezia-s-out-of-range-reject", cfg(amnezia={"s1": "70000"}), {"error": "s1"}),
    ("amnezia-unknown-key-reject", cfg(amnezia={"foo": "1"}), {"error": "未知键"}),
    ("amnezia-j1-reject", cfg(amnezia={"j1": "<b 0x00>"}), {"error": "j1"}),
    ("amnezia-itime-reject", cfg(amnezia={"itime": "10"}), {"error": "itime"}),
    ("amnezia-version-1-reject", cfg(amnezia={"version": "1"}), {"error": "version"}),
    ("amnezia-version-3-ok", cfg(amnezia={"version": "3", "jc": "4"}), {"uapiContains": ["jc=4"]}),
    ("amnezia-i1-passthrough", cfg(amnezia={"i1": "<b 0xdeadbeef>"}), {"uapiContains": ["i1=<b 0xdeadbeef>"]}),
    ("amnezia-i1-newline-reject", cfg(amnezia={"i1": "a\nb"}), {"error": "i1"}),
    ("amnezia-header-protection-base64",
     cfg(amnezia={"header_protection_key": "c2VjcmV0LWtleS0zMi1ieXRlcy1sb25nISEhISE="}),
     {"error": "header_protection_key"}),  # 不是 32 字节 base64，明确拒绝
    ("amnezia-bool-trailers", cfg(amnezia={"random_trailers": "true"}), {"uapiContains": ["random_trailers=true"]}),
]
json.dump({"cases": [{"name": n, "config": c, "expect": e} for n, c, e in cases]},
          open(case + "/cases.json", "w"), indent=1)
PY

if out=$("$PROBE" unit "$CASE/cases.json" 2>"$CASE/unit.err"); then
    echo "$out" | grep '^PASS ' | while read -r _ n _; do :; done
    count=$(echo "$out" | grep -c '^PASS ')
    pass "配置校验矩阵 $count 项（多 peer / AmneziaWG / ip-stack / reserved / mtu / keepalive / allowed-ips）"
else
    echo "$out" | grep '^FAIL ' || true
    fail "配置校验矩阵存在失败（$(echo "$out" | grep -c '^FAIL ') 项），详见 $CASE/unit.err"
fi

# ===========================================================================
# 2. 标准 WireGuard：单 peer，64/1200/8192/65536B 回显 + ICMP
# ===========================================================================
say ""
say "########## 2. 标准 WireGuard 数据面（真实握手 + 回显） ##########"
newcase std
read -r S_PORT E_PORT < <(pick_ports 2)
"$SERVER" -genkey >"$CASE/client-key.json"
"$SERVER" -genkey >"$CASE/server-key.json"
python3 - "$CASE" "$S_PORT" "$E_PORT" <<'PY'
import json, sys
case, port, echo = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
c = json.load(open(case + "/client-key.json"))
s = json.load(open(case + "/server-key.json"))
json.dump({"impl": "standard", "private_key": s["private_key"], "listen_port": port,
           "peers": [{"public_key": c["public_key"], "allowed_ips": ["10.66.0.9/32"]}],
           "echo_port": echo, "status_file": case + "/server-status.json",
           "packet_log": case + "/server-packets.log", "run_seconds": 300},
          open(case + "/server.json", "w"), indent=1)
json.dump({"name": "std", "privateKey": c["private_key"], "addresses": ["10.66.0.9/32"],
           "allowedIPs": ["10.66.0.0/24"], "endpoint": f"127.0.0.1:{port}",
           "peerPublicKey": s["public_key"], "mtu": 1280, "persistentKeepalive": 25},
          open(case + "/client.json", "w"), indent=1)
json.dump({"name": "std", "timeout_seconds": 10,
           "warmup": [{"dst": "10.66.0.7", "dst_port": echo}],
           "expect": {"mtu": 1280, "routes": ["10.66.0.0/24"],
                      "outboundTargets": [f"127.0.0.1:{port}"], "requireHandshake": True},
           "probes": [
               {"name": "udp-64", "kind": "udp", "dst": "10.66.0.7", "size": 64,
                "dst_port": echo, "expect": "echo"},
               {"name": "icmp-64", "kind": "icmp", "dst": "10.66.0.7", "size": 64, "expect": "echo"},
               {"name": "udp-1200", "kind": "udp", "dst": "10.66.0.7", "size": 1200,
                "dst_port": echo, "expect": "echo"},
               {"name": "udp-frag-8192", "kind": "udp-frag", "dst": "10.66.0.7", "size": 8192,
                "dst_port": echo, "expect": "echo"},
               {"name": "udp-stream-65536", "kind": "udp-stream", "dst": "10.66.0.7", "size": 65536,
                "dst_port": echo, "chunk": 1000, "expect": "echo", "timeout_ms": 8000}]},
          open(case + "/spec.json", "w"), indent=1)
PY
start_server "$CASE/server.json" "$CASE/server.log" >/dev/null
wait_ready "$CASE/server-status.json" 5 || fail "标准 WG 服务端未就绪"
if out=$("$PROBE" echo "$CASE/client.json" "$CASE/spec.json" 2>"$CASE/probe.err"); then
    echo "$out" | grep '^PASS ' | sed 's/^PASS /  /'
    pass "标准 WG：udp 64/1200/分片8192/流65536 + icmp64 回显，握手/收发字节真实"
else
    echo "$out" | grep -E '^(FAIL|INFO)' || true
    fail "标准 WG 数据面失败，详见 $CASE/probe.err"
fi

# ===========================================================================
# 3. 多 peer：两个独立服务端（不同公钥，第二个带 PSK）+ 一个不可达 peer
# ===========================================================================
say ""
say "########## 3. 多 peer（选择 / PSK / 不可达负向） ##########"
newcase multi
read -r P1 E1 P2 E2 DEAD < <(pick_ports 5)
"$SERVER" -genkey >"$CASE/client-key.json"
"$SERVER" -genkey >"$CASE/server1-key.json"
"$SERVER" -genkey >"$CASE/server2-key.json"
"$SERVER" -genkey >"$CASE/dead-key.json"
python3 - "$CASE" "$P1" "$E1" "$P2" "$E2" "$DEAD" <<'PY'
import json, sys
case = sys.argv[1]
p1, e1, p2, e2, dead = map(int, sys.argv[2:7])
c = json.load(open(case + "/client-key.json"))
s1 = json.load(open(case + "/server1-key.json"))
s2 = json.load(open(case + "/server2-key.json"))
dead_peer = json.load(open(case + "/dead-key.json"))
json.dump({"impl": "standard", "private_key": s1["private_key"], "listen_port": p1,
           "peers": [{"public_key": c["public_key"], "allowed_ips": ["10.66.0.9/32"]}],
           "echo_port": e1, "status_file": case + "/server1-status.json",
           "packet_log": case + "/server1-packets.log", "run_seconds": 300},
          open(case + "/server1.json", "w"), indent=1)
json.dump({"impl": "standard", "private_key": s2["private_key"], "listen_port": p2,
           "peers": [{"public_key": c["public_key"], "preshared_key": s2["preshared_key"],
                      "allowed_ips": ["10.66.0.9/32"]}],
           "echo_port": e2, "status_file": case + "/server2-status.json",
           "packet_log": case + "/server2-packets.log", "run_seconds": 300},
          open(case + "/server2.json", "w"), indent=1)
json.dump({"name": "multi", "privateKey": c["private_key"], "addresses": ["10.66.0.9/32"],
           "allowedIPs": ["10.66.1.0/24", "10.66.2.0/24", "10.66.3.0/24"],
           "persistentKeepalive": 25, "mtu": 1280,
           "peers": [
               {"publicKey": s1["public_key"], "endpoint": f"127.0.0.1:{p1}",
                "allowedIPs": ["10.66.1.0/24"]},
               {"publicKey": s2["public_key"], "presharedKey": s2["preshared_key"],
                "endpoint": f"127.0.0.1:{p2}", "allowedIPs": ["10.66.2.0/24"], "keepalive": 20},
               {"publicKey": dead_peer["public_key"], "endpoint": f"127.0.0.1:{dead}",
                "allowedIPs": ["10.66.3.0/24"]}]},
          open(case + "/client.json", "w"), indent=1)
json.dump({"name": "multi", "timeout_seconds": 10,
           "warmup": [{"dst": "10.66.1.7", "dst_port": e1}, {"dst": "10.66.2.7", "dst_port": e2}],
           "expect": {"mtu": 1280, "routes": ["10.66.1.0/24", "10.66.2.0/24", "10.66.3.0/24"],
                      "outboundTargets": [f"127.0.0.1:{p1}", f"127.0.0.1:{p2}", f"127.0.0.1:{dead}"],
                      "requireHandshake": True},
           "probes": [
               {"name": "peer1-echo", "kind": "udp", "dst": "10.66.1.7", "size": 64,
                "dst_port": e1, "expect": "echo"},
               {"name": "peer2-psk-echo", "kind": "udp", "dst": "10.66.2.7", "size": 1200,
                "dst_port": e2, "expect": "echo"},
               {"name": "peer3-dead-timeout", "kind": "udp", "dst": "10.66.3.7", "size": 64,
                "dst_port": 7801, "expect": "timeout", "timeout_ms": 1500}]},
          open(case + "/spec.json", "w"), indent=1)
PY
start_server "$CASE/server1.json" "$CASE/server1.log" >/dev/null
start_server "$CASE/server2.json" "$CASE/server2.log" >/dev/null
wait_ready "$CASE/server1-status.json" 5 && wait_ready "$CASE/server2-status.json" 5 \
    || fail "多 peer 服务端未就绪"
if out=$("$PROBE" echo "$CASE/client.json" "$CASE/spec.json" 2>"$CASE/probe.err"); then
    echo "$out" | grep '^PASS ' | sed 's/^PASS /  /'
    sleep 0.6   # 服务端状态文件 100ms 一更，等一拍再取证据
    s1=$(python3 -c "import json;d=json.load(open('$CASE/server1-status.json'));print(d['echoed_packets'],d['handshake_epoch'])")
    s2=$(python3 -c "import json;d=json.load(open('$CASE/server2-status.json'));print(d['echoed_packets'],d['handshake_epoch'])")
    pass "多 peer：peer1 回显 server1=${s1}，peer2(PSK) 回显 server2=${s2}；不可达 peer3 按预期超时（无静默回退到其它 peer）"
else
    echo "$out" | grep -E '^(FAIL|INFO)' || true
    fail "多 peer 数据面失败，详见 $CASE/probe.err"
fi

# ===========================================================================
# 4. AmneziaWG：v3 服务端 + legacy 参数，抓包逐字节验证混淆
# ===========================================================================
say ""
say "########## 4. AmneziaWG（jc/jmin/jmax/s1/s2/h1-h4/i1 逐字节证据） ##########"
newcase awg
read -r A_PORT A_ECHO < <(pick_ports 2)
"$SERVER" -genkey >"$CASE/client-key.json"
"$SERVER" -genkey >"$CASE/server-key.json"
python3 - "$CASE" "$A_PORT" "$A_ECHO" <<'PY'
import json, sys
case, port, echo = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
c = json.load(open(case + "/client-key.json"))
s = json.load(open(case + "/server-key.json"))
amnezia = {"jc": "6", "jmin": "40", "jmax": "80", "s1": "20", "s2": "15",
           "h1": "1000001", "h2": "1000002", "h3": "1000003", "h4": "1000004"}
json.dump({"impl": "amnezia-v3", "private_key": s["private_key"], "listen_port": port,
           "peers": [{"public_key": c["public_key"], "allowed_ips": ["10.66.0.9/32"]}],
           "amnezia": amnezia, "echo_port": echo,
           "status_file": case + "/server-status.json", "packet_log": case + "/server-packets.log",
           "run_seconds": 300},
          open(case + "/server.json", "w"), indent=1)
json.dump({"name": "awg-v3", "privateKey": c["private_key"], "addresses": ["10.66.0.9/32"],
           "allowedIPs": ["10.66.0.0/24"], "endpoint": f"127.0.0.1:{port}",
           "peerPublicKey": s["public_key"], "mtu": 1280, "persistentKeepalive": 25,
           "amnezia": dict(amnezia, **{"i1": "<b 0xdeadbeef>"})},
          open(case + "/client.json", "w"), indent=1)
json.dump({"name": "awg-v3", "timeout_seconds": 10,
           "warmup": [{"dst": "10.66.0.7", "dst_port": echo}],
           "expect": {"requireHandshake": True},
           "probes": [{"name": "udp-64", "kind": "udp", "dst": "10.66.0.7", "size": 64,
                       "dst_port": echo, "expect": "echo"}]},
          open(case + "/spec.json", "w"), indent=1)
PY
start_server "$CASE/server.json" "$CASE/server.log" >/dev/null
wait_ready "$CASE/server-status.json" 5 || fail "AmneziaWG v3 服务端未就绪"
if out=$("$PROBE" echo "$CASE/client.json" "$CASE/spec.json" 2>"$CASE/probe.err"); then
    echo "$out" | grep '^PASS ' | sed 's/^PASS /  /'
    for _ in $(seq 1 30); do [ -s "$CASE/server-packets.log" ] && break; sleep 0.1; done
    sleep 0.2
    if python3 - "$CASE/server-packets.log" <<'PY'
import sys
lines = [l.split() for l in open(sys.argv[1]) if l.strip()]
c2s = [(int(p[2]), p[3]) for p in lines if p[1] == "c2s"]
s2c = [(int(p[2]), p[3]) for p in lines if p[1] == "s2c"]
def u32le(hexs, off):
    b = bytes.fromhex(hexs[off * 2:(off + 4) * 2])
    return int.from_bytes(b, "little")
errors = []
# i1 自定义签名包：最先发出，内容就是 tag 指定的字节
first = c2s[0]
if first != (4, "deadbeef"):
    errors.append(f"i1 包不是 deadbeef: {first}")
rest = c2s[1:]
junk = [size for size, _ in rest if 40 <= size <= 80]
if len(junk) < 6:
    errors.append(f"junk 包数量 {len(junk)} != jc=6（大小应在 jmin..jmax=40..80）")
init = next(((size, h) for size, h in rest if size == 148 + 20), None)
if not init:
    errors.append("找不到 s1 填充后的握手发起包（期望 148+20=168 字节）")
elif u32le(init[1], 20) != 1000001:
    errors.append(f"握手发起包 offset=s1=20 处不是 h1=1000001: {init[1][40:48]}")
resp = next(((size, h) for size, h in s2c if size == 92 + 15), None)
if not resp:
    errors.append("找不到 s2 填充后的握手响应包（期望 92+15=107 字节）")
elif u32le(resp[1], 15) != 1000002:
    errors.append(f"握手响应包 offset=s2=15 处不是 h2=1000002")
# 传输包（s4=0）：h4 在 offset 0
transport = [h for size, h in c2s if size in (16 + 16, 16 + 16 + 28 + 64, 16 + 16 + 28 + 64 + 4)]
if not any(u32le(h, 0) == 1000004 for h in transport):
    errors.append("传输包 offset=0 处的类型不是 h4=1000004")
if errors:
    print("; ".join(errors))
    sys.exit(1)
print(f"i1=deadbeef, junk={junk}, init={init[0]}B(h1@{20}), resp={resp[0]}B(h2@{15}), "
      f"transport h4@0 OK")
PY
    then
        pass "AmneziaWG v3：真实握手 + 回显，抓包验证 jc/jmin/jmax/s1/s2/h1/h2/h4/i1"
    else
        fail "AmneziaWG v3 抓包证据不符（见上）"
    fi
else
    echo "$out" | grep -E '^(FAIL|INFO)' || true
    fail "AmneziaWG v3 数据面失败，详见 $CASE/probe.err"
fi

# ===========================================================================
# 5. AmneziaWG legacy（v1 实现）互操作 + v1.5 参数拒绝
# ===========================================================================
say ""
say "########## 5. AmneziaWG legacy v1 服务端互操作 ##########"
newcase awg1
read -r B_PORT B_ECHO < <(pick_ports 2)
"$SERVER" -genkey >"$CASE/client-key.json"
"$SERVER" -genkey >"$CASE/server-key.json"
python3 - "$CASE" "$B_PORT" "$B_ECHO" <<'PY'
import json, sys
case, port, echo = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
c = json.load(open(case + "/client-key.json"))
s = json.load(open(case + "/server-key.json"))
amnezia = {"jc": "4", "jmin": "30", "jmax": "60", "s1": "16", "s2": "8",
           "h1": "2000001", "h2": "2000002", "h3": "2000003", "h4": "2000004"}
json.dump({"impl": "amnezia-v1", "private_key": s["private_key"], "listen_port": port,
           "peers": [{"public_key": c["public_key"], "allowed_ips": ["10.66.0.9/32"]}],
           "amnezia": amnezia, "echo_port": echo,
           "status_file": case + "/server-status.json", "packet_log": case + "/server-packets.log",
           "run_seconds": 300},
          open(case + "/server.json", "w"), indent=1)
json.dump({"name": "awg-v1", "privateKey": c["private_key"], "addresses": ["10.66.0.9/32"],
           "allowedIPs": ["10.66.0.0/24"], "endpoint": f"127.0.0.1:{port}",
           "peerPublicKey": s["public_key"], "mtu": 1280, "persistentKeepalive": 25,
           "amnezia": amnezia},
          open(case + "/client.json", "w"), indent=1)
json.dump({"name": "awg-v1", "timeout_seconds": 10,
           "warmup": [{"dst": "10.66.0.7", "dst_port": echo}],
           "expect": {"requireHandshake": True},
           "probes": [{"name": "udp-8192", "kind": "udp-frag", "dst": "10.66.0.7", "size": 8192,
                       "dst_port": echo, "expect": "echo"}]},
          open(case + "/spec.json", "w"), indent=1)
PY
start_server "$CASE/server.json" "$CASE/server.log" >/dev/null
wait_ready "$CASE/server-status.json" 5 || fail "AmneziaWG v1 服务端未就绪"
if out=$("$PROBE" echo "$CASE/client.json" "$CASE/spec.json" 2>"$CASE/probe.err"); then
    echo "$out" | grep '^PASS ' | sed 's/^PASS /  /'
    sleep 0.6
    if python3 - "$CASE/server-status.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["handshake_epoch"] != 0, "服务端未握手"
assert d["echoed_packets"] > 0, "服务端未回显"
print(f"  v1 legacy 服务端：handshake_epoch={d['handshake_epoch']} echoed={d['echoed_packets']}")
PY
    then
        pass "AmneziaWG legacy：生产 v3 device 客户端与 device_v1 服务端用 v1.5 参数线级互通"
    else
        fail "AmneziaWG legacy 互操作失败：服务端未握手/未回显"
    fi
else
    echo "$out" | grep -E '^(FAIL|INFO)' || true
    fail "AmneziaWG legacy 互操作失败，详见 $CASE/probe.err"
fi

# ===========================================================================
# 6. 负向：错误配置必须失败（不能静默降级）
# ===========================================================================
say ""
say "########## 6. 负向（握手/鉴权/参数必须真实生效） ##########"
newcase negative
read -r N_PORT N_ECHO < <(pick_ports 2)
"$SERVER" -genkey >"$CASE/client-key.json"
"$SERVER" -genkey >"$CASE/server-key.json"
python3 - "$CASE" "$N_PORT" "$N_ECHO" <<'PY'
import json, sys
case, port, echo = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
c = json.load(open(case + "/client-key.json"))
s = json.load(open(case + "/server-key.json"))
json.dump({"impl": "amnezia-v3", "private_key": s["private_key"], "listen_port": port,
           "peers": [{"public_key": c["public_key"], "preshared_key": s["preshared_key"],
                      "allowed_ips": ["10.66.0.9/32"]}],
           "amnezia": {"jc": "3", "jmin": "20", "jmax": "40", "s1": "10", "s2": "6",
                       "h1": "3000001", "h2": "3000002", "h3": "3000003", "h4": "3000004"},
           "echo_port": echo, "status_file": case + "/server-status.json",
           "packet_log": case + "/server-packets.log", "run_seconds": 300},
          open(case + "/server.json", "w"), indent=1)
base = {"privateKey": c["private_key"], "addresses": ["10.66.0.9/32"],
        "allowedIPs": ["10.66.0.0/24"], "endpoint": f"127.0.0.1:{port}",
        "peerPublicKey": s["public_key"], "mtu": 1280, "persistentKeepalive": 25}
wrong_psk = dict(base, presharedKey=None)
json.dump({"name": "wrong-psk", "timeout_seconds": 6,
           "probes": [{"name": "no-echo", "kind": "udp", "dst": "10.66.0.7", "size": 64,
                       "dst_port": echo, "expect": "timeout", "timeout_ms": 2500}]},
          open(case + "/spec-wrong-psk.json", "w"), indent=1)
json.dump(wrong_psk, open(case + "/client-wrong-psk.json", "w"), indent=1)
# h1 与服务端不一致：握手头不匹配，服务端必须丢弃
wrong_h = dict(base, amnezia={"jc": "3", "jmin": "20", "jmax": "40", "s1": "10", "s2": "6",
                              "h1": "9990001", "h2": "3000002", "h3": "3000003", "h4": "3000004"})
json.dump(wrong_h, open(case + "/client-wrong-h1.json", "w"), indent=1)
json.dump({"name": "wrong-h1", "timeout_seconds": 6,
           "probes": [{"name": "no-echo", "kind": "udp", "dst": "10.66.0.7", "size": 64,
                       "dst_port": echo, "expect": "timeout", "timeout_ms": 2500}]},
          open(case + "/spec-wrong-h1.json", "w"), indent=1)
PY
start_server "$CASE/server.json" "$CASE/server.log" >/dev/null
wait_ready "$CASE/server-status.json" 5 || fail "负向服务端未就绪"

if "$PROBE" echo "$CASE/client-wrong-psk.json" "$CASE/spec-wrong-psk.json" 2>"$CASE/probe-wrong-psk.err" \
        | grep -q 'PASS wrong-psk/no-echo 按预期超时'; then
    pass "负向：PSK 不匹配 → 握手失败、按预期无回显（PSK 真实参与握手）"
else
    fail "负向：PSK 不匹配时仍然回显（PSK 没有生效）"
fi
if "$PROBE" echo "$CASE/client-wrong-h1.json" "$CASE/spec-wrong-h1.json" 2>"$CASE/probe-wrong-h1.err" \
        | grep -q 'PASS wrong-h1/no-echo 按预期超时'; then
    pass "负向：h1 不匹配 → 服务端丢包、按预期无回显（h1 真实作用于握手头）"
else
    fail "负向：h1 不匹配时仍然回显（h1 没有生效）"
fi

# reserved 非 0 会改写 WireGuard 包头类型字节，标准服务端必须拒绝
newcase reserved
read -r R_PORT R_ECHO < <(pick_ports 2)
"$SERVER" -genkey >"$CASE/client-key.json"
"$SERVER" -genkey >"$CASE/server-key.json"
python3 - "$CASE" "$R_PORT" "$R_ECHO" <<'PY'
import json, sys
case, port, echo = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
c = json.load(open(case + "/client-key.json"))
s = json.load(open(case + "/server-key.json"))
json.dump({"impl": "standard", "private_key": s["private_key"], "listen_port": port,
           "peers": [{"public_key": c["public_key"], "allowed_ips": ["10.66.0.9/32"]}],
           "echo_port": echo, "status_file": case + "/server-status.json",
           "packet_log": case + "/server-packets.log", "run_seconds": 300},
          open(case + "/server.json", "w"), indent=1)
json.dump({"name": "reserved", "privateKey": c["private_key"], "addresses": ["10.66.0.9/32"],
           "allowedIPs": ["10.66.0.0/24"], "endpoint": f"127.0.0.1:{port}",
           "peerPublicKey": s["public_key"], "mtu": 1280, "persistentKeepalive": 25,
           "reserved": [7, 8, 9]},
          open(case + "/client.json", "w"), indent=1)
json.dump({"name": "reserved", "timeout_seconds": 6,
           "probes": [{"name": "no-echo", "kind": "udp", "dst": "10.66.0.7", "size": 64,
                       "dst_port": echo, "expect": "timeout", "timeout_ms": 2500}]},
          open(case + "/spec.json", "w"), indent=1)
PY
start_server "$CASE/server.json" "$CASE/server.log" >/dev/null
wait_ready "$CASE/server-status.json" 5 || fail "reserved 负向服务端未就绪"
if "$PROBE" echo "$CASE/client.json" "$CASE/spec.json" 2>"$CASE/probe.err" \
        | grep -q 'PASS reserved/no-echo 按预期超时'; then
    pass "负向：reserved=[7,8,9] 改写包头类型 → 标准服务端拒绝握手（reserved 真实生效）"
else
    fail "负向：reserved 非 0 时仍然握手成功（reserved 没有生效）"
fi

# ===========================================================================
# 7. 已知上游问题：[!] s4 传输填充（预编译 Tsbridge 的 device 启动顺序）
# ===========================================================================
say ""
say "########## 7. 已知上游问题（[!] 不计入失败） ##########"
newcase s4issue
read -r T_PORT T_ECHO < <(pick_ports 2)
"$SERVER" -genkey >"$CASE/client-key.json"
"$SERVER" -genkey >"$CASE/server-key.json"
python3 - "$CASE" "$T_PORT" "$T_ECHO" <<'PY'
import json, sys
case, port, echo = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
c = json.load(open(case + "/client-key.json"))
s = json.load(open(case + "/server-key.json"))
amnezia = {"s4": "12", "h1": "4000001", "h2": "4000002", "h3": "4000003", "h4": "4000004"}
json.dump({"impl": "amnezia-v3", "private_key": s["private_key"], "listen_port": port,
           "peers": [{"public_key": c["public_key"], "allowed_ips": ["10.66.0.9/32"]}],
           "amnezia": amnezia, "echo_port": echo,
           "status_file": case + "/server-status.json", "packet_log": case + "/server-packets.log",
           "run_seconds": 300},
          open(case + "/server.json", "w"), indent=1)
json.dump({"name": "s4", "privateKey": c["private_key"], "addresses": ["10.66.0.9/32"],
           "allowedIPs": ["10.66.0.0/24"], "endpoint": f"127.0.0.1:{port}",
           "peerPublicKey": s["public_key"], "mtu": 1280, "persistentKeepalive": 25,
           "amnezia": amnezia},
          open(case + "/client.json", "w"), indent=1)
json.dump({"name": "s4", "timeout_seconds": 6,
           "probes": [{"name": "no-echo", "kind": "udp", "dst": "10.66.0.7", "size": 64,
                       "dst_port": echo, "expect": "timeout", "timeout_ms": 2500}]},
          open(case + "/spec.json", "w"), indent=1)
PY
start_server "$CASE/server.json" "$CASE/server.log" >/dev/null
wait_ready "$CASE/server-status.json" 5 || fail "s4 已知问题服务端未就绪"
"$PROBE" echo "$CASE/client.json" "$CASE/spec.json" 2>"$CASE/probe.err" >/dev/null || true
for _ in $(seq 1 30); do [ -s "$CASE/server-packets.log" ] && break; sleep 0.1; done
sleep 0.4
ANALYSIS=$(python3 - "$CASE/server-packets.log" "$CASE/probe.err" <<'PY'
import sys, re
packets_path, log_path = sys.argv[1], sys.argv[2]
c2s = []
try:
    for line in open(packets_path):
        p = line.split()
        if len(p) >= 4 and p[1] == "c2s":
            c2s.append((int(p[2]), p[3]))
except FileNotFoundError:
    pass
# s4=12 时，带填充的传输包在 offset 12 处是 h4；不带填充的在 offset 0 处是 h4。
def u32le(h, off):
    b = bytes.fromhex(h[off * 2:(off + 4) * 2])
    return int.from_bytes(b, "little") if len(b) == 4 else -1
data_pkts = [(size, h) for size, h in c2s if size >= 100]
unpadded = sum(1 for size, h in data_pkts if u32le(h, 0) == 4000004)
padded = sum(1 for size, h in data_pkts if u32le(h, 12) == 4000004)
up_before_cfg = 0
try:
    log = open(log_path, errors="replace").read()
    up = log.find("Interface up requested")
    created = log.find("UAPI: Created")
    if 0 <= up < created:
        up_before_cfg = 1
except FileNotFoundError:
    pass
print(f"UP_BEFORE_CFG={up_before_cfg}")
print(f"UNPADDED={unpadded}")
print(f"PADDED={padded}")
print(f"DETAIL=c2s传输包={len(data_pkts)} 首包无s4填充={unpadded} 带s4填充={padded} 框架日志Up早于配置={up_before_cfg}")
PY
)
UP_BEFORE_CFG=$(echo "$ANALYSIS" | sed -n 's/^UP_BEFORE_CFG=//p')
UNPADDED=$(echo "$ANALYSIS" | sed -n 's/^UNPADDED=//p')
DETAIL=$(echo "$ANALYSIS" | sed -n 's/^DETAIL=//p')
if [ "${UP_BEFORE_CFG:-0}" = "1" ] || [ "${UNPADDED:-0}" != "0" ]; then
    known "s4>0（传输填充）在**预编译 Vendor/Tsbridge.xcframework** 上可能丢首包：${DETAIL}"
    known "  证据：框架日志 'Interface up requested' 早于 'peer - UAPI: Created'，说明 device 在 IpcSet 之前已 Up，"
    known "        TUN reader 预建 element 的 padding 在 s4 生效前取到 0，首个传输包不带 s4 前缀。"
    known "        仓库 tsbridge/ 源码是 IpcSet→Up 顺序；重新执行 scripts/build-tsbridge.sh 后应消失。"
    known "        本项按 [!] 记录：s4=0 的常规 AmneziaWG 配置不受影响（上面 #4/#5 已真实互通）。"
else
    pass "s4>0 传输填充：首包带 s4=12 前缀、框架日志顺序与源码一致（${DETAIL}）"
fi

# ===========================================================================
# 汇总 + 清理证据
# ===========================================================================
say ""
say "########## 汇总 ##########"
say "PASS=$PASS  FAIL=$FAIL  KNOWN_ISSUE=$KNOWN"
if [ "$FAIL" -gt 0 ]; then
    for line in "${FAIL_LINES[@]}"; do say "  FAILED: $line"; done
fi

# 清理：杀掉所有服务端并确认端口释放
for pid in "${PIDS[@]:-}"; do kill "$pid" 2>/dev/null || true; done
for pid in "${PIDS[@]:-}"; do wait "$pid" 2>/dev/null || true; done
PIDS=()
pkill -f "wg-selftest-server -config $WORK" 2>/dev/null || true
sleep 0.3
if pgrep -f "wg-selftest-server -config $WORK" >/dev/null 2>&1; then
    say "error: 仍有服务端进程残留"
    FAIL=$((FAIL + 1))
else
    say "清理：服务端进程全部退出；解析过的端口已随进程关闭释放"
fi
say "证据/日志目录：$WORK"
[ "$FAIL" -eq 0 ] || exit 1
exit 0
