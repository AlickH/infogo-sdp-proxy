#!/bin/bash
# VM 内：在 10k pps WG 流量下对 SDPNE 采样 5 秒，输出 CPU 采样文件。
set -u
BASE="$HOME/sdp-e2e-wg"
NE_PID=$(pgrep -f 'SDPNE.appex/Contents/MacOS/SDPNE' | head -1)
[ -z "$NE_PID" ] && { echo "no SDPNE"; exit 1; }
rm -f "$BASE/ne-sample.txt" "$BASE/traffic-bg.json"
python3 "$BASE/traffic.py" 10.66.0.7 51889 10000 12 1200 > "$BASE/traffic-bg.json" 2>&1 &
TPID=$!
sleep 1
sample "$NE_PID" 5 1 -file "$BASE/ne-sample.txt" >/dev/null 2>&1
wait $TPID 2>/dev/null || true
cat "$BASE/traffic-bg.json"
echo "--- sample top frames"
grep -aE "^\s+[0-9]+ " "$BASE/ne-sample.txt" | head -0
head -5 "$BASE/ne-sample.txt"
