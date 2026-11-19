#!/bin/bash
# 等宿主空闲后跑整套验证（批量内存 TUN 复测 + NE 级 A/B）。
#
# 为什么需要「等」：NE A/B 用 ps 的 CPU 时间差，宿主有重负载时（用户开视频
# 会议、跑 iOS 模拟器等）虚拟机时间片被抢，同一份构建的 µs/包 会漂 20%+，
# 数据不可用。selftest 也会因为调度延迟出现「udp-stream 缺 1-2 包」的假失败。
#
# 用法：
#   scripts/wg-vm-ab/run_full_validation.sh <current-app> [baseline-app]
#   MAX_WAIT_MIN=60 scripts/wg-vm-ab/run_full_validation.sh ...   # 最长等 60 分钟
#   --force                                                         # 不等，直接跑
#
# 输出：build/wg-vm-ab/full-validation-<时间戳>.log
set -uo pipefail
cd "$(dirname "$0")/../.."
ROOT="$PWD"
CURRENT_APP="${1:-}"
BASELINE_APP="${2:-/tmp/wgperf-base/Products/Flame.app}"
FORCE=0
[ "${1:-}" = "--force" ] && { FORCE=1; CURRENT_APP="${2:-}"; BASELINE_APP="${3:-/tmp/wgperf-base/Products/Flame.app}"; }
[ -d "$CURRENT_APP" ] || { echo "缺少 current-app: ${CURRENT_APP:-<空>}"; exit 2; }
[ -d "$BASELINE_APP" ] || { echo "缺少 baseline-app: $BASELINE_APP"; exit 2; }
MAX_LOAD="${MAX_LOAD:-40}"
MAX_WAIT_MIN="${MAX_WAIT_MIN:-30}"
STAMP=$(date +%Y%m%d-%H%M%S)
mkdir -p build/wg-vm-ab
LOG="build/wg-vm-ab/full-validation-$STAMP.log"
exec > >(tee -a "$LOG") 2>&1
echo "=== 验证开始 $STAMP"
echo "current=$CURRENT_APP baseline=$BASELINE_APP 阈值 load<$MAX_LOAD 最长等 ${MAX_WAIT_MIN}min"

load1() { uptime | sed -E 's/.*load averages?: ([0-9.]+).*/\1/'; }

if [ "$FORCE" != "1" ]; then
  waited=0
  while :; do
    L=$(load1)
    echo "  宿主 1min load=$L"
    awk -v a="$L" -v b="$MAX_LOAD" 'BEGIN{exit !(a<b)}' && break
    if [ "$waited" -ge $((MAX_WAIT_MIN * 60)) ]; then
      echo "RESULT: ABORT 宿主负载持续 >= ${MAX_LOAD}（等了 ${MAX_WAIT_MIN}min），数据不可用，主动放弃"
      exit 3
    fi
    sleep 60; waited=$((waited + 60))
  done
  echo "宿主已空闲，开始"
fi

rc_selftest=0
echo
echo "=== 1/2 全量 WG options selftest ×3"
for i in 1 2 3; do
  OUT="build/wg-vm-ab/selftest-$STAMP-$i.log"
  if ./scripts/run-wireguard-options-selftest.sh > "$OUT" 2>&1; then
    tail -4 "$OUT" | grep -E "PASS=|KNOWN_ISSUE" | sed "s/^/  run$i /"
  else
    echo "  run$i FAIL:"; tail -6 "$OUT"; rc_selftest=1
  fi
done

echo
echo "=== 2/2 NE A/B：基线 vs 当前，交替 3 轮"
declare -a B=(0 0 0) A=(0 0 0)
run_one() { # run_one <app> <tag> -> 输出两行 RESULT_JSON 到指定文件
  scripts/wg-vm-ab/run_ab.sh "$1" "$2" 2>/dev/null | grep RESULT_JSON
}
for i in 1 2 3; do
  for tag in base after; do
    app="$BASELINE_APP"; [ "$tag" = "after" ] && app="$CURRENT_APP"
    echo "  -- $tag round$i"
    out=$(run_one "$app" "$tag-r$i")
    echo "$out" | sed 's/^/     /'
    big=$(echo "$out" | head -1 | sed -E 's/.*"ne_us_per_packet": ([0-9.]+).*/\1/')
    small=$(echo "$out" | tail -1 | sed -E 's/.*"ne_us_per_packet": ([0-9.]+).*/\1/')
    if [ "$tag" = "base" ]; then B[$((i-1))]="$big/$small"; else A[$((i-1))]="$big/$small"; fi
  done
done

python3 - "${B[*]}" "${A[*]}" <<'PY'
import statistics, sys
def parse(s):
    big, small = [], []
    for pair in s.split():
        b, sm = pair.split("/")
        big.append(float(b)); small.append(float(sm))
    return big, small
bb, bs = parse(sys.argv[1])
ab, as_ = parse(sys.argv[2])
def med(x):
    return round(statistics.median(x), 1)
def pct(x, y):
    return round((y - x) / x * 100.0, 1) if x else 0.0
print()
print("=== 汇总（中位）")
print(f"  1200B@10kpps: base={med(bb)}µs → after={med(ab)}µs ({pct(med(bb), med(ab))}%)")
print(f"  120B@20kpps : base={med(bs)}µs → after={med(as_)}µs ({pct(med(bs), med(as_))}%)")
PY
echo
echo "RESULT_FULL selftest_rc=$rc_selftest log=$LOG"
echo "=== 验证结束（selftest 若失败见日志 ${LOG}）"
exit $rc_selftest
