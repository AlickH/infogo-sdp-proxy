#!/bin/bash
# VM 内：量 NE 处理 WG 隧道的 CPU 时间（µs/包），并抓数据面计数与写回合并比。
# 用法：measure.sh [pps] [seconds] [size]
set -u
BASE="$HOME/sdp-e2e-wg"
G="$HOME/Library/Group Containers/KLU8GF65GP.com.alick.sdp-proxy"
PPS="${1:-10000}"; SECS="${2:-6}"; SIZE="${3:-1200}"
NE_PID=$(pgrep -f 'SDPNE.appex/Contents/MacOS/SDPNE' | head -1)
[ -z "$NE_PID" ] && { echo '{"error":"no SDPNE process"}'; exit 1; }

cpusec() {
  ps -o time= -p "$1" | awk '{print $1}' | python3 -c '
import sys
s = sys.stdin.read().strip()
parts = [p for p in s.split(":") if p]
acc = 0.0
for p in parts:
    acc = acc * 60 + float(p)
print(acc)'
}

cpu_before=$(cpusec "$NE_PID")
status_before=$(cat "$BASE/server-status.json" 2>/dev/null | tr -d '\n')
tjson=$(python3 "$BASE/traffic.py" 10.66.0.7 51889 "$PPS" "$SECS" "$SIZE")
cpu_after=$(cpusec "$NE_PID")
status_after=$(cat "$BASE/server-status.json" 2>/dev/null | tr -d '\n')

python3 - "$PPS" "$SECS" "$SIZE" "$cpu_before" "$cpu_after" "$tjson" "$status_before" "$status_after" <<'PYEOF'
import json, sys
pps, secs, size = float(sys.argv[1]), float(sys.argv[2]), int(sys.argv[3])
cpu_before, cpu_after = float(sys.argv[4]), float(sys.argv[5])
t = json.loads(sys.argv[6])
try:
    sb = json.loads(sys.argv[7]) if sys.argv[7].strip() else {}
except Exception:
    sb = {}
try:
    sa = json.loads(sys.argv[8]) if sys.argv[8].strip() else {}
except Exception:
    sa = {}
delta = max(0.0, cpu_after - cpu_before)
per_pkt = (delta / t["sent"] * 1e6) if t["sent"] else -1
def d(k):
    try: return int(sa.get(k, 0)) - int(sb.get(k, 0))
    except Exception: return -1
out = {
  "pps_target": pps, "seconds": secs, "size": size,
  "sent": t["sent"], "recv": t["recv"], "pps_actual": t["pps_actual"],
  "ne_cpu_seconds": round(delta, 3),
  "ne_us_per_packet": round(per_pkt, 2),
  "rtt_p50_ms": t.get("rtt_p50_ms", -1),
  "rtt_p99_ms": t.get("rtt_p99_ms", -1),
  "server_decrypted_delta": d("decrypted_packets"),
  "server_echoed_delta": d("echoed_packets"),
}
print("RESULT_JSON " + json.dumps(out, sort_keys=True))
PYEOF

echo "--- sdpne 写回/数据面日志（tail）"
grep -aE "写回 [0-9]+ 包|数据面 in_enq|deliverBatch" "$G/flame-ne.log" 2>/dev/null | tail -6
echo "--- utun 路由"
netstat -rn -f inet | grep -E "^10\.66|utun" | head -6
