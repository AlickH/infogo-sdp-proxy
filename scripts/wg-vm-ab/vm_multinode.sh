#!/bin/bash
# VM 内：两个 WG 引擎同时在线的回显 + NE CPU 验证（回归门槛 3 的「多节点」）。
set -u
BASE="$HOME/sdp-e2e-wg"
NE_PID=$(pgrep -f 'SDPNE.appex/Contents/MacOS/SDPNE' | head -1)
[ -z "$NE_PID" ] && { echo '{"error":"no SDPNE"}'; exit 1; }
cpusec() {
  ps -o time= -p "$1" | awk '{print $1}' | python3 -c '
import sys
parts=[p for p in sys.stdin.read().strip().split(":") if p]
acc=0.0
for p in parts: acc=acc*60+float(p)
print(acc)'
}
threads() { ps -M -p "$1" 2>/dev/null | tail -n +2 | wc -l | tr -d ' '; }

cpu0=$(cpusec "$NE_PID"); thr=$(threads "$NE_PID")
echo "NE pid=$NE_PID threads=$thr"
a=$(python3 "$BASE/traffic.py" 10.66.0.7 52889 3000 3 1200 2>/dev/null)
b=$(python3 "$BASE/traffic.py" 10.67.0.7 53889 3000 3 1200 2>/dev/null)
cpu1=$(cpusec "$NE_PID")
echo "$a" > "$BASE/multi-a.json"; echo "$b" > "$BASE/multi-b.json"
echo "A: $a"; echo "B: $b"
python3 - "$cpu0" "$cpu1" "$BASE/multi-a.json" "$BASE/multi-b.json" <<'PY'
import json, sys
cpu0, cpu1 = float(sys.argv[1]), float(sys.argv[2])
a = json.load(open(sys.argv[3])); b = json.load(open(sys.argv[4]))
sent = a["sent"] + b["sent"]; recv = a["recv"] + b["recv"]
ok = (a["recv"] >= a["sent"] * 0.95) and (b["recv"] >= b["sent"] * 0.95)
out = {"mode": "multinode", "pass": ok,
       "a_sent": a["sent"], "a_recv": a["recv"],
       "b_sent": b["sent"], "b_recv": b["recv"],
       "ne_cpu_seconds": round(cpu1 - cpu0, 3),
       "ne_us_per_packet": round((cpu1 - cpu0) / sent * 1e6, 2) if sent else -1}
print("RESULT_JSON " + json.dumps(out, sort_keys=True))
PY
