#!/bin/bash
# VM 内执行：10 分钟稳定压测，观察 NE 的 RSS / 线程数 / CPU 是否漂移。
#
# 前提：setup_vm.sh 已完成安装、注入单节点 WG 档案、隧道 Connected、
# wg-server 在跑（echo 51889）。
#
# 用法：vm_soak.sh [pps] [minutes]
# 输出：RESULT_JSON {"mode":"soak", ...}
set -u
BASE="$HOME/sdp-e2e-wg"
G="$HOME/Library/Group Containers/KLU8GF65GP.com.alick.sdp-proxy"
PPS="${1:-2000}"
MINUTES="${2:-10}"
SECS=$((MINUTES * 60))
NE_PID=$(pgrep -f 'SDPNE.appex/Contents/MacOS/SDPNE' | head -1)
[ -z "$NE_PID" ] && { echo '{"error":"no SDPNE process"}'; exit 1; }

cpusec() {
  ps -o time= -p "$1" | awk '{print $1}' | python3 -c '
import sys
parts = [p for p in sys.stdin.read().strip().split(":") if p]
acc = 0.0
for p in parts: acc = acc * 60 + float(p)
print(acc)'
}
rss_kb() { ps -o rss= -p "$1" | tr -d ' '; }
threads() { ps -M -p "$1" 2>/dev/null | tail -n +2 | wc -l | tr -d ' '; }

cpu0=$(cpusec "$NE_PID")
rss0=$(rss_kb "$NE_PID")
thr0=$(threads "$NE_PID")
echo "start pid=$NE_PID pps=$PPS minutes=$MINUTES rss0=${rss0}KB threads0=$thr0"

python3 "$BASE/traffic.py" 10.66.0.7 51889 "$PPS" "$SECS" 1200 > "$BASE/soak-traffic.json" 2>&1 &
TPID=$!
SAMPLES="$BASE/soak-samples.txt"
: > "$SAMPLES"
for i in $(seq 1 $((MINUTES * 2))); do
  sleep 30
  echo "$(date +%s) $(rss_kb "$NE_PID") $(threads "$NE_PID") $(cpusec "$NE_PID")" >> "$SAMPLES"
done
wait $TPID 2>/dev/null
cpu1=$(cpusec "$NE_PID")
rss1=$(rss_kb "$NE_PID")
thr1=$(threads "$NE_PID")
cat "$BASE/soak-traffic.json"

python3 - "$SAMPLES" "$rss0" "$rss1" "$thr0" "$thr1" "$cpu0" "$cpu1" "$PPS" "$SECS" <<'PY'
import json, sys
samples = []
for line in open(sys.argv[1]):
    p = line.split()
    if len(p) == 4:
        # 列：ts rss_kb threads cpu_seconds（cpu 是小数）
        samples.append((int(p[1]), int(p[2]), float(p[3])))
rss0, rss1, thr0, thr1 = int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
cpu0, cpu1 = float(sys.argv[6]), float(sys.argv[7])
pps, secs = int(sys.argv[8]), int(sys.argv[9])
traffic = {}
try:
    traffic = json.load(open(sys.argv[1].replace("soak-samples.txt", "soak-traffic.json")))
except Exception:
    pass
rss_max = max([r[0] for r in samples], default=rss1)
thr_max = max([r[1] for r in samples], default=thr1)
# 判据：隧道刚起来的前 2 分钟是预热（缓冲/表/日志首次分配，实测 75→111MB），
# 之后才是「漂移」判据——稳态 RSS 增长 <10MB 且线程数增长 ≤2。
warm = [r for r in samples if r[0] is not None]
steady = samples[4:] if len(samples) > 4 else samples
steady_rss0 = steady[0][0] if steady else rss0
steady_thr0 = steady[0][1] if steady else thr0
rss_growth_kb = rss1 - steady_rss0
thr_growth = thr1 - steady_thr0
warmup_growth_kb = steady_rss0 - rss0
ok = rss_growth_kb < 10 * 1024 and thr_growth <= 2 and rss_max - steady_rss0 < 15 * 1024
out = {
  "mode": "soak", "pps": pps, "seconds": secs,
  "rss_start_kb": rss0, "rss_end_kb": rss1, "rss_max_kb": rss_max,
  "threads_start": thr0, "threads_end": thr1, "threads_max": thr_max,
  "rss_growth_kb": rss_growth_kb, "warmup_growth_kb": warmup_growth_kb,
  "threads_growth": thr_growth,
  "ne_cpu_seconds": round(cpu1 - cpu0, 3),
  "traffic_sent": traffic.get("sent", -1), "traffic_recv": traffic.get("recv", -1),
  "pass": bool(ok),
}
print("RESULT_JSON " + json.dumps(out, sort_keys=True))
for s in samples[:3]:
    print("INFO sample rss=%dKB threads=%d cpu=%.1fs" % (s[0], s[1], s[2]))
print("INFO samples=%d（每 30s 一次，完整见 %s）" % (len(samples), sys.argv[1]))
PY
