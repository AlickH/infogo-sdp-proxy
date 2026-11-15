#!/bin/bash
# EasyTier 客户端能力自检（本机多进程组网 + 本机 STUN/NAT 模拟器 + dig）。
#
# 覆盖：
#   1. NAT 类型探测（full-cone / restricted / port-restricted / symmetric /
#      symmetric-easy-inc/dec，以及 open 的 NoPAT 归类）
#   2. 中继使用路径 + advertised-routes / 子网代理（3 个进程，UDP）
#   3. 出口节点（正向 + 未开启 enable-exit-node 时丢弃）
#   4. 打洞直连（打洞成功后杀掉中继，数据仍通）
#   5. 多传输：UDP 与 TCP 链路混用，经同一中继互通
#   6. MagicDNS（dig：A / AAAA / PTR / SOA / NXDOMAIN / 多 zone 隔离）
#
# 不需要签名扩展、不启动 VPN。
set -uo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"
BUILD="$ROOT/build/easytier-suite"
mkdir -p "$BUILD" /tmp/easytier-suite

PASS=0
FAIL=0
fail() { echo "  FAIL  $*"; FAIL=$((FAIL+1)); }
pass() { echo "  PASS  $*"; PASS=$((PASS+1)); }
check() { if [ "$1" = "1" ]; then pass "$2"; else fail "$2"; fi; }

core_sources() {
  find Vendor/SpotierCore -name '*.swift'
}

echo "== 编译内核与测试工具（swiftc -O）"
swiftc -O -swift-version 5 -parse-as-library $(core_sources) \
  Tools/EasyTierNetTest.swift \
  -framework NetworkExtension -framework Network -o "$BUILD/net-test" || exit 1
swiftc -O -swift-version 5 -parse-as-library $(core_sources) \
  Tools/EasyTierNATSelfTest.swift \
  -framework NetworkExtension -framework Network -o "$BUILD/nat-test" || exit 1
swiftc -O -swift-version 5 -parse-as-library $(core_sources) \
  Tools/EasyTierCoreUnitTest.swift \
  -framework NetworkExtension -framework Network -o "$BUILD/unit-test" || exit 1

wait_all() { for pid in "$@"; do wait "$pid"; done; }

# 纯逻辑单元自检（路由语义 / MagicDNS / 协议编解码）
"$BUILD/unit-test" >/tmp/easytier-suite/unit.log 2>&1
UNIT_OUT=$(grep -E "通过 [0-9]+ 项" /tmp/easytier-suite/unit.log | tail -1)
if echo "$UNIT_OUT" | grep -q "失败 0 项"; then
  pass "内核单元自检（${UNIT_OUT}）"
else
  fail "内核单元自检：${UNIT_OUT:-无输出}"
  grep FAIL /tmp/easytier-suite/unit.log | head -10
fi

# ---------------------------------------------------------------- 1. NAT 类型
echo "== 1. NAT 类型探测（本机 STUN + NAT 模拟器）"
LOOP=127.0.0.1
# 模拟器需要两个「可达的非回环地址」：一个做第二台服务器，一个做换 IP
# 响应的源地址。宿主机上不是每个配置了 IPv4 的接口都能从回环客户端
# 收发（虚拟网卡/隧道地址会 EADDRNOTAVAIL），先探测再选。
REACHABLE=$(python3 Tools/easytier_pick_nat_ips.py)
IP2=${REACHABLE%%,*}
IP3=${REACHABLE##*,}
if [ -z "$IP2" ] || [ -z "$IP3" ] || [ "$IP2" = "$IP3" ]; then
  IP2=""; IP3=""
fi
NAT_IPS="$LOOP,$IP2,$IP3"
run_nat() {
  local mode="$1" expect="$2"
  if [ -z "${IP2:-}" ] || [ -z "${IP3:-}" ]; then
    fail "NAT 分类 ${mode}（缺少两个可达的非回环地址）"
    return
  fi
  python3 Tools/easytier_stun_sim.py "$mode" "$NAT_IPS" >/tmp/easytier-suite/sim-$mode.log 2>&1 &
  local pid=$!
  sleep 0.4
  if ! grep -q READY /tmp/easytier-suite/sim-$mode.log 2>/dev/null; then
    fail "NAT 模拟器 $mode 未能启动"
    kill $pid 2>/dev/null; wait $pid 2>/dev/null; return
  fi
  local out
  out=$("$BUILD/nat-test" \
    --servers "$LOOP:34780,$IP2:34780" \
    --extra-server "$LOOP:34782" \
    --expect "$expect" 2>&1)
  kill $pid 2>/dev/null; wait $pid 2>/dev/null
  echo "$out" | grep -q "PASS nat-type" && pass "NAT 分类 $mode → $expect" \
    || fail "NAT 分类 $mode → 期望 ${expect}，实际 $(echo "$out" | head -1)"
}
run_nat full-cone full-cone
run_nat restricted restricted
run_nat port-restricted port-restricted
run_nat symmetric symmetric
run_nat symmetric-inc symmetric-easy-inc
run_nat symmetric-dec symmetric-easy-dec
run_nat open no-pat

# ------------------------------------------------------- 2. 中继 + 宣告路由
echo "== 2. 中继路径 + advertised-routes / 子网代理"
rm -f /tmp/easytier-suite/rl-*.json
BASE=24000
"$BUILD/net-test" node --name R --listen $BASE --ip 10.30.0.3/24 --no-punch --no-stun \
  --seconds 16 --result /tmp/easytier-suite/rl-r.json >/tmp/easytier-suite/rl-r.log 2>&1 &
P1=$!
sleep 0.4
"$BUILD/net-test" node --name B --listen $((BASE+1)) --peer udp://127.0.0.1:$BASE \
  --ip 10.30.0.2/24 --advertise 192.168.77.0/24 --echo --no-punch --no-stun \
  --seconds 16 --result /tmp/easytier-suite/rl-b.json >/tmp/easytier-suite/rl-b.log 2>&1 &
P2=$!
sleep 0.4
"$BUILD/net-test" node --name A --listen $((BASE+2)) --peer udp://127.0.0.1:$BASE \
  --ip 10.30.0.1/24 --no-punch --no-stun --probe --target 192.168.77.10 \
  --probe-source 10.30.0.1 --probe-delay 6 --probe-count 2 \
  --seconds 16 --result /tmp/easytier-suite/rl-a.json >/tmp/easytier-suite/rl-a.log 2>&1 &
P3=$!
wait_all $P1 $P2 $P3
SUITE_OUT=$(python3 - <<'PY'
import json
a=json.load(open('/tmp/easytier-suite/rl-a.json'))
b=json.load(open('/tmp/easytier-suite/rl-b.json'))
rx=[p for p in a.get('received',[]) if p.get('src')=='192.168.77.10']
routes=a['running_info'].get('routes',[])
relayed=[r for r in routes if r.get('proxy_cidrs')==['192.168.77.0/24'] and r.get('cost',0)==2]
bx=[p for p in b.get('received',[]) if p.get('dst')=='192.168.77.10']
print("OK" if len(rx)>=2 and relayed and len(bx)>=2 else
      "BAD rx=%d relayed=%s b_rx=%d" % (len(rx), bool(relayed), len(bx)))
PY
)
[ "$SUITE_OUT" = "OK" ] && pass "中继转发 + 子网代理（宣告路由 cost=2 via R）" \
  || fail "中继/子网代理：$SUITE_OUT"

# ---------------------------------------------------------------- 3. 出口节点
echo "== 3. 出口节点"
rm -f /tmp/easytier-suite/ex-*.json
BASE=24100
"$BUILD/net-test" node --name R --listen $BASE --ip 10.31.0.3/24 --no-punch --no-stun \
  --seconds 15 --result /tmp/easytier-suite/ex-r.json >/dev/null 2>&1 & P1=$!
sleep 0.4
"$BUILD/net-test" node --name B --listen $((BASE+1)) --peer udp://127.0.0.1:$BASE \
  --ip 10.31.0.2/24 --exit-node --echo --no-punch --no-stun \
  --seconds 15 --result /tmp/easytier-suite/ex-b.json >/dev/null 2>&1 & P2=$!
sleep 0.4
"$BUILD/net-test" node --name A --listen $((BASE+2)) --peer udp://127.0.0.1:$BASE \
  --ip 10.31.0.1/24 --no-punch --no-stun --exit-nodes 10.31.0.2 \
  --probe --target 203.0.113.7 --probe-source 10.31.0.1 --probe-delay 6 --probe-count 2 \
  --seconds 15 --result /tmp/easytier-suite/ex-a.json >/dev/null 2>&1 & P3=$!
wait_all $P1 $P2 $P3
EX_POS=$(python3 -c "
import json
a=json.load(open('/tmp/easytier-suite/ex-a.json'))
print(len([p for p in a.get('received',[]) if p.get('src')=='203.0.113.7']))")
[ "${EX_POS:-0}" -ge 2 ] && pass "出口节点代发并回程（$EX_POS 个回包）" \
  || fail "出口节点回程只有 ${EX_POS:-0} 个包"

rm -f /tmp/easytier-suite/exn-*.json
BASE=24120
"$BUILD/net-test" node --name R --listen $BASE --ip 10.31.0.3/24 --no-punch --no-stun \
  --seconds 14 --result /tmp/easytier-suite/exn-r.json >/dev/null 2>&1 & P1=$!
sleep 0.4
"$BUILD/net-test" node --name B --listen $((BASE+1)) --peer udp://127.0.0.1:$BASE \
  --ip 10.31.0.2/24 --echo --no-punch --no-stun \
  --seconds 14 --result /tmp/easytier-suite/exn-b.json >/dev/null 2>&1 & P2=$!
sleep 0.4
"$BUILD/net-test" node --name A --listen $((BASE+2)) --peer udp://127.0.0.1:$BASE \
  --ip 10.31.0.1/24 --no-punch --no-stun --exit-nodes 10.31.0.2 \
  --probe --target 203.0.113.7 --probe-source 10.31.0.1 --probe-delay 6 --probe-count 2 \
  --seconds 14 --result /tmp/easytier-suite/exn-a.json >/dev/null 2>&1 & P3=$!
wait_all $P1 $P2 $P3
EX_NEG=$(python3 -c "
import json
a=json.load(open('/tmp/easytier-suite/exn-a.json'))
print(len([p for p in a.get('received',[]) if p.get('src')=='203.0.113.7']))")
[ "${EX_NEG:-1}" -eq 0 ] && pass "对端未开启出口节点时丢弃 exit 包" \
  || fail "未开启出口节点仍然转发（${EX_NEG:-?} 个回包）"

# ----------------------------------------------------------------- 4. 打洞
echo "== 4. 打洞直连（打洞后杀掉中继）"
rm -f /tmp/easytier-suite/ph-*.json
BASE=24200
"$BUILD/net-test" node --name R --listen $BASE --ip 10.32.0.3/24 --no-stun \
  --seconds 18 --result /tmp/easytier-suite/ph-r.json >/dev/null 2>&1 & RPID=$!
sleep 0.4
"$BUILD/net-test" node --name B --listen $((BASE+1)) --peer udp://127.0.0.1:$BASE \
  --ip 10.32.0.2/24 --echo --no-stun \
  --seconds 18 --result /tmp/easytier-suite/ph-b.json >/dev/null 2>&1 & P2=$!
sleep 0.4
"$BUILD/net-test" node --name A --listen $((BASE+2)) --peer udp://127.0.0.1:$BASE \
  --ip 10.32.0.1/24 --no-stun --probe --target 10.32.0.2 --probe-source 10.32.0.1 \
  --probe-delay 11 --probe-count 2 --seconds 18 \
  --result /tmp/easytier-suite/ph-a.json >/dev/null 2>&1 & P3=$!
sleep 7
kill -9 $RPID 2>/dev/null
wait $RPID 2>/dev/null || true
wait_all $P2 $P3
PH=$(python3 -c "
import json
a=json.load(open('/tmp/easytier-suite/ph-a.json'))
rx=[p for p in a.get('received',[]) if p.get('src')=='10.32.0.2']
routes=a['running_info'].get('routes',[])
direct=[r for r in routes if r.get('peer_id')==r.get('next_hop_peer_id') and r.get('hostname')=='B']
print('OK' if len(rx)>=2 and direct else 'BAD rx=%d direct=%s' % (len(rx), bool(direct)))")
[ "$PH" = "OK" ] && pass "打洞成功，中继进程被杀后数据仍通" || fail "打洞/直连：$PH"

# -------------------------------------------------------------- 5. 多传输
echo "== 5. 多传输（UDP + TCP 混合，经同一中继）"
rm -f /tmp/easytier-suite/mt-*.json
BASE=24300
"$BUILD/net-test" node --name R --listen $BASE --ip 10.33.0.3/24 --no-punch --no-stun \
  --tcp-listen $((BASE+50)) --seconds 16 \
  --result /tmp/easytier-suite/mt-r.json >/dev/null 2>&1 & P1=$!
sleep 0.5
"$BUILD/net-test" node --name B --listen $((BASE+1)) --peer tcp://127.0.0.1:$((BASE+50)) \
  --ip 10.33.0.2/24 --echo --no-punch --no-stun --seconds 16 \
  --result /tmp/easytier-suite/mt-b.json >/dev/null 2>&1 & P2=$!
sleep 0.5
"$BUILD/net-test" node --name A --listen $((BASE+2)) --peer udp://127.0.0.1:$BASE \
  --ip 10.33.0.1/24 --no-punch --no-stun --probe --target 10.33.0.2 \
  --probe-source 10.33.0.1 --probe-delay 6 --probe-count 2 --seconds 16 \
  --result /tmp/easytier-suite/mt-a.json >/dev/null 2>&1 & P3=$!
wait_all $P1 $P2 $P3
MT=$(python3 -c "
import json
a=json.load(open('/tmp/easytier-suite/mt-a.json'))
b=json.load(open('/tmp/easytier-suite/mt-b.json'))
arx=[p for p in a.get('received',[]) if p.get('src')=='10.33.0.2']
brx=[p for p in b.get('received',[]) if p.get('src')=='10.33.0.1']
print('OK' if len(arx)>=2 and len(brx)>=2 else 'BAD a=%d b=%d' % (len(arx), len(brx)))")
[ "$MT" = "OK" ] && pass "A(UDP) ↔ R ↔ B(TCP) 数据互通" || fail "多传输：$MT"

rm -f /tmp/easytier-suite/ws-*.json
BASE=24340
"$BUILD/net-test" node --name R --listen $BASE --ip 10.35.0.3/24 --no-punch --no-stun \
  --ws-listen $((BASE+50)) --seconds 16 \
  --result /tmp/easytier-suite/ws-r.json >/dev/null 2>&1 & P1=$!
sleep 0.6
"$BUILD/net-test" node --name B --listen $((BASE+1)) --peer ws://127.0.0.1:$((BASE+50)) \
  --ip 10.35.0.2/24 --echo --no-punch --no-stun --seconds 16 \
  --result /tmp/easytier-suite/ws-b.json >/dev/null 2>&1 & P2=$!
sleep 0.6
"$BUILD/net-test" node --name A --listen $((BASE+2)) --peer udp://127.0.0.1:$BASE \
  --ip 10.35.0.1/24 --no-punch --no-stun --probe --target 10.35.0.2 \
  --probe-source 10.35.0.1 --probe-delay 6 --probe-count 2 --seconds 16 \
  --result /tmp/easytier-suite/ws-a.json >/dev/null 2>&1 & P3=$!
wait_all $P1 $P2 $P3
WS=$(python3 -c "
import json
a=json.load(open('/tmp/easytier-suite/ws-a.json'))
b=json.load(open('/tmp/easytier-suite/ws-b.json'))
arx=[p for p in a.get('received',[]) if p.get('src')=='10.35.0.2']
brx=[p for p in b.get('received',[]) if p.get('src')=='10.35.0.1']
print('OK' if len(arx)>=2 and len(brx)>=2 else 'BAD a=%d b=%d' % (len(arx), len(brx)))")
[ "$WS" = "OK" ] && pass "A(UDP) ↔ R ↔ B(WebSocket) 数据互通" || fail "WebSocket 传输：$WS"

# -------------------------------------------------------------- 6. MagicDNS
echo "== 6. MagicDNS（dig）"
rm -f /tmp/easytier-suite/dns-*.json
BASE=24400
"$BUILD/net-test" node --name A --listen $BASE --ip 10.34.0.1/24 --ip6 fd00::1 \
  --magic-dns --dns-zone et.net --dns-port 5300 --no-stun --no-punch \
  --seconds 16 --result /tmp/easytier-suite/dns-a.json >/dev/null 2>&1 & P1=$!
sleep 0.4
"$BUILD/net-test" node --name B --listen $((BASE+1)) --peer udp://127.0.0.1:$BASE \
  --ip 10.34.0.2/24 --ip6 fd00::2 --magic-dns --dns-zone corp.net --dns-port 5301 \
  --no-stun --no-punch --seconds 16 --result /tmp/easytier-suite/dns-b.json >/dev/null 2>&1 & P2=$!
sleep 3
dig_a=$(dig @127.0.0.1 -p 5300 a.et.net A +short +time=1 +tries=1 2>/dev/null | head -1)
dig_b=$(dig @127.0.0.1 -p 5300 b.et.net A +short +time=1 +tries=1 2>/dev/null | head -1)
dig_aaaa=$(dig @127.0.0.1 -p 5300 a.et.net AAAA +short +time=1 +tries=1 2>/dev/null | head -1)
dig_ptr=$(dig @127.0.0.1 -p 5300 -x 10.34.0.2 +short +time=1 +tries=1 2>/dev/null | head -1)
dig_soa=$(dig @127.0.0.1 -p 5300 et.net SOA +short +time=1 +tries=1 2>/dev/null | head -1)
dig_zone2=$(dig @127.0.0.1 -p 5301 b.corp.net A +short +time=1 +tries=1 2>/dev/null | head -1)
dig_nx=$(dig @127.0.0.1 -p 5300 nope.et.net A +noall +comments +time=1 +tries=1 2>/dev/null | grep -c NXDOMAIN)
wait_all $P1 $P2
[ "$dig_a" = "10.34.0.1" ] && pass "A a.et.net → 10.34.0.1" || fail "A 记录：$dig_a"
[ "$dig_b" = "10.34.0.2" ] && pass "A b.et.net（对端记录）→ 10.34.0.2" || fail "对端 A：$dig_b"
[ "$dig_aaaa" = "fd00::1" ] && pass "AAAA a.et.net → fd00::1" || fail "AAAA：$dig_aaaa"
case "$dig_ptr" in [Bb].et.net.) pass "PTR 10.34.0.2 → B.et.net." ;; *) fail "PTR：$dig_ptr" ;; esac
case "$dig_soa" in ns.et.net.*) pass "SOA et.net" ;; *) fail "SOA：$dig_soa" ;; esac
[ "$dig_zone2" = "10.34.0.2" ] && pass "多 zone：corp.net 由 B 的引擎回答" || fail "多 zone：$dig_zone2"
[ "$dig_nx" -ge 1 ] && pass "zone 内不存在名字返回 NXDOMAIN" || fail "NXDOMAIN 缺失"

echo
echo "== 汇总：通过 $PASS 项，失败 $FAIL 项"
[ "$FAIL" -eq 0 ]
