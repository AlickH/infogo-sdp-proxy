#!/bin/bash
# WireGuard「剩余选项」自检：AmneziaWG / 多 peer / ip-stack / 边界。
#
# 服务端不是 SDPNE 的代码：`Tools/wg-selftest-server`（独立 Go 程序，直接调
# metacubex/amneziawg-go 的 device 实现）在内存 tun 上做 UDP/ICMP 回显。
# 客户端是**生产代码**：`ne/Proxy/WireGuard/WGEngine.swift` 被编进
# `Tools/WGWireguardSelfTest.swift` 探针，UAPI 生成、配置校验、收包回调与
# NE 里跑的是同一份实现。
#
# 覆盖（除明确标注的负向外，都是真实握手/回显 + 抓包字节证据）：
#   1. 配置校验矩阵（生产 buildPlan，明确拒绝非法/不支持项）
#   2. 标准 WireGuard 数据面（udp 64/1200/分片8192/流65536 + ICMP）
#   3. 多 peer（选择 / PSK / 不可达负向）
#   4. AmneziaWG v3（jc/jmin/jmax/s1/s2/h1-h4/i1 逐字节证据）
#   5. AmneziaWG legacy v1 互操作
#   6. 负向（PSK / h1 / reserved）
#   7. s4>0 传输填充：严格正向断言（真回显 + c2s/s2c 传输包首字节都带 s4
#      前缀 + device Up 在 IpcSet 之后；任一不满足即 FAIL，不再当已知问题放过）
#   8. header_protection_key 完整 E2E：S1-S4≥12 + h1-h4 + 32B key，真实握手
#      +回显，抓包用 ChaCha20(key, padding[0:12]) 解出 h1/h2/h4（线上看不到
#      明文类型字）；服务端无 key / 客户端无 key / 两端 key 不同 / S1<12
#      四种情形都必须明确失败
#   9. s3 cookie 填充 E2E：用 MAC1 合法、MAC2 缺失的握手包压满生产客户端的
#      handshake 队列（under-load），触发客户端发 cookie reply；抓包断言
#      cookie reply = s3 前缀 + 64B、h3 与 receiver 索引逐字节吻合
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
    pkill -f "wg-probe hold $WORK" 2>/dev/null || true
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
        "$ROOT/ne/Merged/Net/SourceRewriter.swift" \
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
# 7. s4>0 传输填充：严格正向断言（真回显 + 首包字节 + 框架 Up 顺序）
# ===========================================================================
say ""
say "########## 7. AmneziaWG s4>0 传输填充（正向断言，不再按已知问题放过） ##########"
newcase s4
read -r T_PORT T_ECHO < <(pick_ports 2)
"$SERVER" -genkey >"$CASE/client-key.json"
"$SERVER" -genkey >"$CASE/server-key.json"
python3 - "$CASE" "$T_PORT" "$T_ECHO" <<'PY'
import json, sys
case, port, echo = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
c = json.load(open(case + "/client-key.json"))
s = json.load(open(case + "/server-key.json"))
# s4=12 是传输包的填充前缀；h1-h4 必须是互不重叠的明文类型字。
amnezia = {"s4": "12", "h1": "4000001", "h2": "4000002", "h3": "4000003", "h4": "4000004"}
json.dump({"impl": "amnezia-v3", "private_key": s["private_key"], "listen_port": port,
           "peers": [{"public_key": c["public_key"], "allowed_ips": ["10.66.0.9/32"]}],
           "amnezia": amnezia, "echo_port": echo,
           "status_file": case + "/server-status.json", "packet_log": case + "/server-packets.log",
           "run_seconds": 120},
          open(case + "/server.json", "w"), indent=1)
json.dump({"name": "s4", "privateKey": c["private_key"], "addresses": ["10.66.0.9/32"],
           "allowedIPs": ["10.66.0.0/24"], "endpoint": f"127.0.0.1:{port}",
           "peerPublicKey": s["public_key"], "mtu": 1280, "persistentKeepalive": 25,
           "amnezia": amnezia},
          open(case + "/client.json", "w"), indent=1)
json.dump({"name": "s4", "timeout_seconds": 10,
           "warmup": [{"dst": "10.66.0.7", "dst_port": echo}],
           "expect": {"requireHandshake": True},
           "probes": [{"name": "udp-64", "kind": "udp", "dst": "10.66.0.7", "size": 64,
                       "dst_port": echo, "expect": "echo"}]},
          open(case + "/spec.json", "w"), indent=1)
PY
rm -f "$CASE/server-status.json" "$CASE/server-packets.log"
start_server "$CASE/server.json" "$CASE/server.log" >/dev/null
wait_ready "$CASE/server-status.json" 5 || fail "s4 服务端未就绪"
if out=$("$PROBE" echo "$CASE/client.json" "$CASE/spec.json" 2>"$CASE/probe.err"); then
    printf '%s\n' "$out" >"$CASE/probe.out"
    echo "$out" | grep '^PASS ' | sed 's/^PASS /  /'
    for _ in $(seq 1 50); do [ -s "$CASE/server-packets.log" ] && break; sleep 0.1; done
    sleep 0.2
    if DETAIL=$(python3 - "$CASE/server-packets.log" "$CASE/probe.err" <<'PY'
import sys
packets_path, log_path = sys.argv[1], sys.argv[2]
S4, H1, H4 = 12, 4000001, 4000004
try:
    lines = [l.split() for l in open(packets_path) if l.strip()]
except FileNotFoundError:
    print("抓包日志不存在：" + packets_path)
    sys.exit(1)
c2s = [(int(p[2]), p[3]) for p in lines if p[1] == "c2s"]
s2c = [(int(p[2]), p[3]) for p in lines if p[1] == "s2c"]
def u32le(h, off):
    b = bytes.fromhex(h[off * 2:(off + 4) * 2])
    return int.from_bytes(b, "little") if len(b) == 4 else -1
errors = []
# 握手发起包：s1=0，所以 h1 在 offset 0。
if not any(size == 148 and u32le(h, 0) == H1 for size, h in c2s):
    errors.append("找不到 c2s 握手发起包（148B、offset 0 处 h1）")
# 传输包：合格 = 带 s4 前缀；不合格 = offset 0 处直接是 h4（按 s4=0 落位）。
padded_c2s = [(size, h) for size, h in c2s if size >= 100 and u32le(h, S4) == H4]
unpadded_c2s = [(size, h) for size, h in c2s if size >= 100 and u32le(h, 0) == H4]
if not padded_c2s:
    errors.append("找不到带 s4=12 前缀的 c2s 传输包（期望 offset=12 处是 h4）")
if unpadded_c2s:
    errors.append(f"发现 {len(unpadded_c2s)} 个无 s4 前缀的 c2s 传输包（offset=0 处是 h4，大小 {[n for n, _ in unpadded_c2s]}）")
padded_s2c = [(size, h) for size, h in s2c if size >= 100 and u32le(h, S4) == H4]
unpadded_s2c = [(size, h) for size, h in s2c if size >= 100 and u32le(h, 0) == H4]
if not padded_s2c:
    errors.append("找不到带 s4=12 前缀的 s2c 传输包（服务端回显也必须是 s4 前缀）")
if unpadded_s2c:
    errors.append(f"发现 {len(unpadded_s2c)} 个无 s4 前缀的 s2c 传输包")
# 框架 Up 顺序：device 必须在 IpcSet（peer UAPI: Created）之后才 Up。
try:
    log = open(log_path, errors="replace").read()
except FileNotFoundError:
    log = ""
created = log.find("UAPI: Created")
up = log.find("Interface up requested")
if created < 0:
    errors.append("框架日志缺 'UAPI: Created'，无法断言 IpcSet→Up 顺序")
if up < 0:
    errors.append("框架日志缺 'Interface up requested'")
if created >= 0 and up >= 0 and up < created:
    errors.append("框架日志顺序错误：'Interface up requested' 早于 'UAPI: Created'（device 在 IpcSet 前 Up）")
if errors:
    print("; ".join(errors))
    sys.exit(1)
first = padded_c2s[0][1]
print(f"c2s 传输包 {len(padded_c2s)} 个带 s4 前缀、0 个无前缀（首包 {padded_c2s[0][0]}B，"
      f"wire[12:20]={first[24:40]}）；s2c 传输包 {len(padded_s2c)} 个带前缀、0 个无前缀；"
      f"Up 在 IpcSet 之后")
PY
    ); then
        printf '%s\n' "$DETAIL" >"$CASE/evidence.txt"
        pass "s4>0 传输填充：真实握手+回显；${DETAIL}"
    else
        fail "s4>0 传输填充未通过：${DETAIL}"
    fi
else
    echo "$out" | grep -E '^(FAIL|INFO)' || true
    fail "s4>0 数据面失败（首包丢包/不回显，说明修复未生效），详见 $CASE/probe.err"
fi

# ===========================================================================
# 8. header_protection_key：S1-S4≥12 + 32B key，抓包 ChaCha20 解出 h1/h2/h4
# ===========================================================================
say ""
say "########## 8. AmneziaWG header_protection_key（正向抓包证据 + 负向） ##########"
newcase headerprot
read -r H_PORT N1_PORT N2_PORT N3_PORT < <(pick_ports 4)
"$SERVER" -genkey >"$CASE/client-key.json"
"$SERVER" -genkey >"$CASE/server-key.json"
python3 - "$CASE" "$H_PORT" "$N1_PORT" "$N2_PORT" "$N3_PORT" <<'PY'
import base64, json, os, sys
case = sys.argv[1]
h_port, n1, n2, n3 = map(int, sys.argv[2:6])
c = json.load(open(case + "/client-key.json"))
s = json.load(open(case + "/server-key.json"))
key = os.urandom(32)
keyhex = key.hex()               # 服务端 UAPI 直接吃 hex
keyb64 = base64.b64encode(key).decode()   # 客户端配置用 base64
# header protection 的 nonce 是每个包填充前缀的前 12 字节，因此 S1-S4 必须 >=12。
am = {"s1": "16", "s2": "14", "s3": "13", "s4": "12",
      "h1": "8000001", "h2": "8000002", "h3": "8000003", "h4": "8000004"}
server_am = dict(am, header_protection_key=keyhex)
client_am = dict(am, header_protection_key=keyb64)
json.dump({"keyhex": keyhex}, open(case + "/key.json", "w"))

def server_cfg(path, port, status, packets, amnezia):
    json.dump({"impl": "amnezia-v3", "private_key": s["private_key"], "listen_port": port,
               "peers": [{"public_key": c["public_key"], "allowed_ips": ["10.66.0.9/32"]}],
               "amnezia": amnezia, "echo_port": 7801,
               "status_file": case + "/" + status, "packet_log": case + "/" + packets,
               "run_seconds": 120}, open(case + "/" + path, "w"), indent=1)

def client_cfg(path, port, amnezia):
    json.dump({"name": "hp", "privateKey": c["private_key"], "addresses": ["10.66.0.9/32"],
               "allowedIPs": ["10.66.0.0/24"], "endpoint": f"127.0.0.1:{port}",
               "peerPublicKey": s["public_key"], "mtu": 1280, "persistentKeepalive": 25,
               "amnezia": amnezia}, open(case + "/" + path, "w"), indent=1)

server_cfg("server.json", h_port, "server-status.json", "server-packets.log", server_am)
client_cfg("client.json", h_port, client_am)
json.dump({"name": "hp", "timeout_seconds": 10, "dump_status": True,
           "warmup": [{"dst": "10.66.0.7", "dst_port": 7801}],
           "expect": {"requireHandshake": True},
           "probes": [{"name": "udp-64", "kind": "udp", "dst": "10.66.0.7", "size": 64,
                       "dst_port": 7801, "expect": "echo"}]},
          open(case + "/spec.json", "w"), indent=1)
json.dump({"name": "hp-neg", "timeout_seconds": 6,
           "probes": [{"name": "no-echo", "kind": "udp", "dst": "10.66.0.7", "size": 64,
                       "dst_port": 9, "expect": "timeout", "timeout_ms": 2500}]},
          open(case + "/spec-neg.json", "w"), indent=1)
# 负向 1：服务端没有 key，客户端有 key
server_cfg("server-nokey.json", n1, "neg1-status.json", "neg1-packets.log", am)
client_cfg("client-neg1.json", n1, client_am)
# 负向 2：服务端有 key，客户端没 key
server_cfg("server-neg2.json", n2, "neg2-status.json", "neg2-packets.log", server_am)
client_cfg("client-neg2.json", n2, am)
# 负向 3：两端 key 不同
server_cfg("server-neg3.json", n3, "neg3-status.json", "neg3-packets.log", server_am)
client_cfg("client-neg3.json", n3, dict(am, header_protection_key=base64.b64encode(os.urandom(32)).decode()))
# 负向 4：客户端配了 key 但 s1=8（<12）→ 客户端 IpcSet 必须明确失败
bad = dict(am, s1="8", header_protection_key=keyb64)
client_cfg("client-bads1.json", h_port, bad)
PY

hp_negative() { # hp_negative <name> <server-config> <client-config> <说明>
    local name="$1" servercfg="$2" clientcfg="$3" desc="$4"
    local status="$CASE/${name}-status.json"
    local log="$CASE/${name}-probe.out"
    rm -f "$status"
    start_server "$CASE/$servercfg" "$CASE/${name}-server.log" >/dev/null
    if ! wait_ready "$status" 5; then
        fail "${desc}：服务端未就绪"
        return
    fi
    if "$PROBE" echo "$CASE/$clientcfg" "$CASE/spec-neg.json" >"$log" 2>"$CASE/${name}-probe.err" \
            && grep -q '按预期超时' "$log"; then
        sleep 0.4
        if python3 - "$status" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
errors = []
if d["handshake_epoch"] != 0:
    errors.append(f"服务端竟然握手成功（handshake_epoch={d['handshake_epoch']}）")
if d["echoed_packets"] != 0:
    errors.append(f"服务端竟然回显了 {d['echoed_packets']} 个包")
if errors:
    print("; ".join(errors))
    sys.exit(1)
pass  # 状态断言通过，细节由调用方打印
PY
        then
            echo "  （服务端 handshake_epoch=0 echoed=0）"
            pass "${desc}：客户端按预期超时、服务端未握手未回显（header protection 真实生效）"
        else
            fail "${desc}：服务端状态显示握手/回显发生（header protection 没有拦住）"
        fi
    else
        if grep -q 'FAIL hp-neg/no-echo' "$log" 2>/dev/null; then
            fail "${desc}：客户端仍然收到回显（header protection 没有生效）"
        else
            fail "${desc}：探针没有跑出预期超时（见 $log 与 $CASE/${name}-probe.err）"
        fi
    fi
}

rm -f "$CASE/server-status.json" "$CASE/server-packets.log"
start_server "$CASE/server.json" "$CASE/server.log" >/dev/null
wait_ready "$CASE/server-status.json" 5 || fail "header_protection 服务端未就绪"
if out=$("$PROBE" echo "$CASE/client.json" "$CASE/spec.json" 2>"$CASE/probe.err"); then
    printf '%s\n' "$out" >"$CASE/probe.out"
    echo "$out" | grep '^PASS ' | sed 's/^PASS /  /'
    if ! grep -q '^header_protection_key=' <<<"$out"; then
        fail "header_protection：客户端 IpcGet 里没有 header_protection_key（配置没下发到 device）"
    else
        for _ in $(seq 1 50); do [ -s "$CASE/server-packets.log" ] && break; sleep 0.1; done
        sleep 0.2
        if DETAIL=$(python3 - "$CASE" "$CASE/server-packets.log" <<'PY'
import json, struct, sys
case, packets_path = sys.argv[1], sys.argv[2]
key = bytes.fromhex(json.load(open(case + "/key.json"))["keyhex"])
S1, S2, S4 = 16, 14, 12
H1, H2, H4 = 8000001, 8000002, 8000004

def rotl(v, n):
    return ((v << n) | (v >> (32 - n))) & 0xffffffff

def qr(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & 0xffffffff; s[d] ^= s[a]; s[d] = rotl(s[d], 16)
    s[c] = (s[c] + s[d]) & 0xffffffff; s[b] ^= s[c]; s[b] = rotl(s[b], 12)
    s[a] = (s[a] + s[b]) & 0xffffffff; s[d] ^= s[a]; s[d] = rotl(s[d], 8)
    s[c] = (s[c] + s[d]) & 0xffffffff; s[b] ^= s[c]; s[b] = rotl(s[b], 7)

def chacha20_keystream(key, nonce, n):
    # Go chacha20.NewUnauthenticatedCipher：12B nonce、counter 从 0 开始。
    assert len(key) == 32 and len(nonce) == 12
    state = (list(struct.unpack('<4I', b'expand 32-byte k'))
             + list(struct.unpack('<8I', key)) + [0] + list(struct.unpack('<3I', nonce)))
    out = b""
    counter = 0
    while len(out) < n:
        work = state[:]
        work[12] = counter
        block = work[:]
        for _ in range(10):
            qr(block, 0, 4, 8, 12); qr(block, 1, 5, 9, 13)
            qr(block, 2, 6, 10, 14); qr(block, 3, 7, 11, 15)
            qr(block, 0, 5, 10, 15); qr(block, 1, 6, 11, 12)
            qr(block, 2, 7, 8, 13); qr(block, 3, 4, 9, 14)
        out += struct.pack('<16I', *[(block[i] + work[i]) & 0xffffffff for i in range(16)])
        counter += 1
    return out[:n]

def xor32(raw, off, nonce):
    stream = chacha20_keystream(key, nonce, 4)
    return int.from_bytes(bytes(a ^ b for a, b in zip(raw[off:off + 4], stream)), "little")

def u32le(raw, off):
    return int.from_bytes(raw[off:off + 4], "little")

try:
    lines = [l.split() for l in open(packets_path) if l.strip()]
except FileNotFoundError:
    print("抓包日志不存在：" + packets_path)
    sys.exit(1)
c2s = [(int(p[2]), bytes.fromhex(p[3])) for p in lines if p[1] == "c2s"]
s2c = [(int(p[2]), bytes.fromhex(p[3])) for p in lines if p[1] == "s2c"]
errors, notes = [], []

# 每次 sender 用 padding 前缀的前 12 字节当 nonce；wire 上前 12 字节原样可见。
init = [(n, r) for n, r in c2s if n == S1 + 148]
if not init:
    errors.append("找不到 c2s 握手发起包（期望 %dB）" % (S1 + 148))
else:
    size, raw = init[0]
    if u32le(raw, S1) == H1:
        errors.append("c2s 发起包的 h1 以明文出现在线上（header protection 未生效）")
    got = xor32(raw, S1, raw[:12])
    if got != H1:
        errors.append("c2s 发起包偏移 %d 处 XOR ChaCha20 后是 %d，不是 h1=%d" % (S1, got, H1))
    notes.append("init %dB wire[%d:%d]=%s xorChaCha20->h1" %
                 (size, S1, S1 + 4, raw[S1:S1 + 4].hex()))

transport = [(n, r, xor32(r, S4, r[:12])) for n, r in c2s if n >= S4 + 32]
padded = [(n, r) for n, r, t in transport if t == H4]
plaintext = [(n, r) for n, r in c2s if n >= S4 + 32 and u32le(r, S4) == H4]
if not padded:
    errors.append("c2s 里没有“XOR 后 == h4”的传输包（header protection 没生效）")
if plaintext:
    errors.append("c2s 传输包的 h4 以明文出现（%d 个）" % len(plaintext))
if padded:
    big = max(padded, key=lambda x: x[0])
    notes.append("c2s transport %dB wire[%d:%d]=%s xorChaCha20->h4" %
                 (big[0], S4, S4 + 4, big[1][S4:S4 + 4].hex()))

resp = [(n, r) for n, r in s2c if n == S2 + 92]
if not resp:
    errors.append("找不到 s2c 握手响应包（期望 %dB）" % (S2 + 92))
else:
    size, raw = resp[0]
    if u32le(raw, S2) == H2:
        errors.append("s2c 响应包的 h2 以明文出现在线上")
    got = xor32(raw, S2, raw[:12])
    if got != H2:
        errors.append("s2c 响应包偏移 %d 处 XOR ChaCha20 后是 %d，不是 h2=%d" % (S2, got, H2))
    notes.append("resp %dB wire[%d:%d]=%s xorChaCha20->h2" %
                 (size, S2, S2 + 4, raw[S2:S2 + 4].hex()))

st = [(n, r, xor32(r, S4, r[:12])) for n, r in s2c if n >= S4 + 32]
st_padded = [(n, r) for n, r, t in st if t == H4]
if not st_padded:
    errors.append("s2c 里没有“XOR 后 == h4”的传输包（服务端回包的 header protection 没生效）")
if st_padded:
    big = max(st_padded, key=lambda x: x[0])
    notes.append("s2c transport %dB wire[%d:%d]=%s xorChaCha20->h4" %
                 (big[0], S4, S4 + 4, big[1][S4:S4 + 4].hex()))

if errors:
    print("; ".join(errors))
    sys.exit(1)
print("；".join(notes))
PY
        ); then
            printf '%s\n' "$DETAIL" >"$CASE/evidence.txt"
            pass "header_protection_key：S1-S4≥12 + 32B key 下真实握手+回显；抓包 ${DETAIL}"
        else
            fail "header_protection 抓包证据不符：${DETAIL}"
        fi
    fi
else
    echo "$out" | grep -E '^(FAIL|INFO)' || true
    fail "header_protection 数据面失败，详见 $CASE/probe.err"
fi

hp_negative neg1 server-nokey.json client-neg1.json "header protection 负向：服务端未配 key（客户端有）"
hp_negative neg2 server-neg2.json client-neg2.json "header protection 负向：客户端未配 key（服务端有）"
hp_negative neg3 server-neg3.json client-neg3.json "header protection 负向：两端 key 不同"

# 负向 4：S1<12 时客户端必须拒绝（IpcSet 明确报错，不能静默忽略 key）
if "$PROBE" echo "$CASE/client-bads1.json" "$CASE/spec-neg.json" >"$CASE/bads1.out" 2>"$CASE/bads1.err"; then
    fail "header protection 负向：s1=8 + header_protection_key 竟然启动成功（校验缺失）"
elif grep -q 'must be more then' "$CASE/bads1.out" "$CASE/bads1.err"; then
    pass "header protection 负向：s1=8（<12）配 header_protection_key → 客户端 IpcSet 明确拒绝"
else
    fail "header protection 负向：s1=8 被拒绝了但不是 header protection 的取值范围校验（见 bads1.err）"
fi

# ===========================================================================
# 9. s3 cookie 填充：压满生产客户端 handshake 队列触发 cookie reply，抓字节
# ===========================================================================
say ""
say "########## 9. AmneziaWG s3 cookie 填充（客户端 under-load cookie reply） ##########"
newcase cookie
"$SERVER" -genkey >"$CASE/client-key.json"
"$SERVER" -genkey >"$CASE/server-key.json"
if python3 - "$CASE" "$PROBE" >"$CASE/evidence.txt" 2>&1 <<'PY'
import base64, hashlib, json, os, socket, struct, subprocess, sys, time
case, probe = sys.argv[1], sys.argv[2]
c = json.load(open(case + "/client-key.json"))
peer = json.load(open(case + "/server-key.json"))   # 只借一个合法公钥当 endpoint 对端
h1, h3, s1, s3 = 7000001, 7000003, 16, 16
marker = bytes.fromhex("11223344")   # 塞进发起包 receiver 字段，回收 cookie reply 时逐字节核对

sink = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sink.bind(("127.0.0.1", 0))
sink.setblocking(False)
sink_port = sink.getsockname()[1]
json.dump({"name": "cookie", "privateKey": c["private_key"], "addresses": ["10.66.0.9/32"],
           "allowedIPs": ["10.66.0.0/24"], "endpoint": f"127.0.0.1:{sink_port}",
           "peerPublicKey": peer["public_key"], "mtu": 1280, "persistentKeepalive": 25,
           "amnezia": {"s1": str(s1), "s3": str(s3),
                       "h1": str(h1), "h2": "7000002", "h3": str(h3), "h4": "7000004"}},
          open(case + "/client.json", "w"), indent=1)

proc = subprocess.Popen([probe, "hold", case + "/client.json", "6", "Sending cookie response"],
                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
lines = []
listen_port = None
deadline = time.time() + 10
try:
    while time.time() < deadline:
        line = proc.stdout.readline()
        if not line:
            break
        lines.append(line.rstrip())
        if line.startswith("LISTEN_PORT "):
            listen_port = int(line.split()[1])
            break
    if not listen_port:
        print("拿不到客户端 listen_port：\n" + "\n".join(lines[-10:]))
        sys.exit(1)

    # MAC1 = blake2s128(key=blake2s256("mac1----" || device_pubkey), 消息去掉末尾 32B 的 MAC1/MAC2)
    pub = base64.b64decode(c["public_key"])
    mac1_key = hashlib.blake2s(b"mac1----" + pub).digest()
    msg = bytearray(os.urandom(148))
    msg[0:4] = struct.pack("<I", h1)
    msg[4:8] = marker
    msg[116:148] = bytes(32)
    msg[116:132] = hashlib.blake2s(bytes(msg[0:116]), key=mac1_key, digest_size=16).digest()
    wire = os.urandom(s1) + bytes(msg)   # 发起包按客户端 s1=16 补齐

    time.sleep(0.4)   # 等 device 完成 bind/Up
    cookie_bound, init_s1 = 0, 0
    first_cookie = b""
    sizes = {}
    for attempt in range(3):
        for _ in range(12000):
            try:
                sink.sendto(wire, ("127.0.0.1", listen_port))
            except BlockingIOError:
                time.sleep(0.0001)
        replies = []
        deadline = time.time() + 1.2
        while time.time() < deadline:
            try:
                data, _ = sink.recvfrom(4096)
            except BlockingIOError:
                time.sleep(0.002)
                continue
            replies.append(data)
        for data in replies:
            sizes[len(data)] = sizes.get(len(data), 0) + 1
            # 客户端自己发给 endpoint 的握手发起包：s1=16 前缀 + 148B 明文 h1
            if len(data) == s1 + 148 and struct.unpack("<I", data[s1:s1 + 4])[0] == h1:
                init_s1 += 1
            # cookie reply 线上布局：[s3 随机前缀][64B: Type=h3, Receiver, Nonce, Cookie]
            # receiver 索引是本端发起包里的 sender 字段（我们写的 marker）。
            if (len(data) == s3 + 64
                    and struct.unpack("<I", data[s3:s3 + 4])[0] == h3
                    and data[s3 + 4:s3 + 8] == marker):
                cookie_bound += 1
                if not first_cookie:
                    first_cookie = data
        if cookie_bound:
            break
    proc.wait(timeout=20)
    rest = proc.stdout.read().splitlines()
finally:
    if proc.poll() is None:
        proc.kill()
        proc.wait()
    sink.close()

wglog = [l for l in (lines + rest) if "Sending cookie response" in l]
print(f"client listen_port={listen_port} 收到的 datagram 大小分布={sizes}")
print(f"cookie reply（{s3}B s3 前缀 + 64B，h3@{s3}，receiver==marker）= {cookie_bound} 个"
      + (f"，首个 {len(first_cookie)}B：{first_cookie[:32].hex()}" if first_cookie else ""))
print(f"客户端发起包 s1=16 前缀证据 = {init_s1} 个")
print(f"客户端日志 'Sending cookie response' 命中 = {len(wglog)} 条")
if wglog:
    print(wglog[0])
errors = []
if cookie_bound == 0:
    errors.append("没有抓到客户端发出的 cookie reply（under-load 未触发或 s3 填充缺失）")
if init_s1 == 0:
    errors.append("没抓到客户端发起包（s1=16 前缀证据缺失）")
if not wglog:
    errors.append("客户端日志没有 'Sending cookie response'（cookie 路径未触发）")
if proc.returncode != 0:
    errors.append(f"hold 探针退出码 {proc.returncode}")
if errors:
    print("; ".join(errors))
    sys.exit(1)
sys.exit(0)
PY
then
    sed 's/^/  /' "$CASE/evidence.txt"
    pass "s3 cookie 填充：生产客户端 under-load 触发 cookie reply，线上为 s3=16 前缀 + 64B（h3/receiver 逐字节吻合）"
else
    sed 's/^/  /' "$CASE/evidence.txt"
    fail "s3 cookie 填充 E2E 未通过（见上；若 under-load 不可构造需诚实标 [!] 而不是放过）"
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
pkill -f "wg-probe hold $WORK" 2>/dev/null || true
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
