#!/bin/bash
# VM 内执行：隧道 stop/start 与 App 重启后的自愈验证（回归门槛 3）。
#
# 前提：setup_vm.sh 已安装 App、注入单节点 WG 档案、隧道 Connected、wg-server 在跑。
# 覆盖：
#   1) scutil --nc stop/start "SDP"（NE 重连，不动 App）
#   2) kill App 后 --vpn-on 重启（App/NE 一起重启）
# 不覆盖：真实断网（会切断测试机 SSH，需另做）。
#
# 时序要点：状态查询会短暂返回旧值，必须显式等「先离开 Connected，再回到
# Connected」，并用 utun 路由 + 实际回显双重确认，不能只看一次 scutil。
set -u
BASE="$HOME/sdp-e2e-wg"
APP=/Applications/SDP.app
G="$HOME/Library/Group Containers/KLU8GF65GP.com.alick.sdp-proxy"

status() { scutil --nc status "SDP" 2>/dev/null | head -1; }
wait_status() { # wait_status <期望> <秒>
  local want="$1" n=$(( $2 * 2 ))
  for _ in $(seq 1 "$n"); do
    [ "$(status)" = "$want" ] && return 0
    sleep 0.5
  done
  echo "  (超时: $2s 内没到 ${want}，当前 $(status))"
  return 1
}
wait_route() { # wait_route <秒>：utun 上出现 10.66/24
  local n=$(( $1 * 2 ))
  for _ in $(seq 1 "$n"); do
    netstat -rn -f inet | grep -q '^10\.66/24' && return 0
    sleep 0.5
  done
  return 1
}
traffic_ok() { # traffic_ok <最少recv比例> —— 失败重试 3 次（每次先小包热身）
  local i out recv sent
  for i in 1 2 3; do
    python3 "$BASE/traffic.py" 10.66.0.7 51889 500 1 1200 >/dev/null 2>&1
    out=$(python3 "$BASE/traffic.py" 10.66.0.7 51889 3000 2 1200 2>/dev/null)
    echo "$out" > "$BASE/reconnect-traffic.json"
    recv=$(echo "$out" | sed -E 's/.*"recv": ([0-9]+).*/\1/')
    sent=$(echo "$out" | sed -E 's/.*"sent": ([0-9]+).*/\1/')
    if [ "${recv:-0}" -ge $(( ${sent:-1} * 95 / 100 )) ]; then
      echo "PASS recv=$recv/$sent"
      return 0
    fi
    echo "  第 $i 次回显不足 recv=$recv/${sent}，2s 后重试"
    sleep 2
  done
  echo "FAIL recv=$recv/$sent"
  return 1
}
dump_state() {
  echo "  status=$(status)"
  netstat -rn -f inet | grep '^10\.66' | head -2
  pgrep -f 'SDPNE.appex/Contents/MacOS/SDPNE' >/dev/null && echo "  NE 进程在" || echo "  NE 进程不在"
  tail -5 "$G/flame-ne.log" 2>/dev/null | sed 's/^/  log: /'
}

fail=0
echo "--- 初始状态: $(status)"
echo "--- 1) scutil --nc stop/start"
scutil --nc stop "SDP" >/dev/null 2>&1
wait_status Disconnected 30 || fail=1
before=$(date +%s)
scutil --nc start "SDP" >/dev/null 2>&1
if wait_status Connected 45; then
  echo "INFO NE 重连 Connected，用时 $(( $(date +%s) - before ))s"
else
  echo "FAIL NE 重连 45s 内未 Connected"; fail=1
fi
wait_route 15 || { echo "FAIL 重连后 utun 没有 10.66/24 路由"; fail=1; }
sleep 2
traffic_ok || { dump_state; fail=1; }

echo "--- 2) App 重启"
pkill -f "/Applications/SDP.app/Contents/MacOS/Flame" 2>/dev/null
sleep 2
pgrep -f "/Applications/SDP.app/Contents/MacOS/Flame" >/dev/null && { pkill -9 -f "/Applications/SDP.app/Contents/MacOS/Flame"; sleep 1; }
before=$(date +%s)
open -a "$APP" --args --vpn-on
if wait_status Connected 60; then
  echo "INFO App 重启后 Connected，用时 $(( $(date +%s) - before ))s"
else
  echo "FAIL App 重启 60s 内未 Connected"; fail=1
fi
wait_route 20 || { echo "FAIL App 重启后 utun 没有 10.66/24 路由"; fail=1; }
sleep 3
traffic_ok || { dump_state; fail=1; }

echo "--- 3) 对端断连恢复（kill 回显服务端 → 重启）"
SERVER_BIN="$BASE/wg-server"
SERVER_CFG="$BASE/server.json"
pkill -f "sdp-e2e-wg/wg-server -config" 2>/dev/null
sleep 3
out=$(python3 "$BASE/traffic.py" 10.66.0.7 51889 1000 2 1200 2>/dev/null)
recv=$(echo "$out" | sed -E 's/.*"recv": ([0-9]+).*/\1/')
sent=$(echo "$out" | sed -E 's/.*"sent": ([0-9]+).*/\1/')
if [ "${recv:-0}" -lt $(( ${sent:-1} / 5 )) ]; then
  echo "PASS 对端断开期间回显基本为 0（recv=$recv/${sent}）"
else
  echo "FAIL 对端断开后仍收到 $recv/${sent}，说明流量没走隧道"; fail=1
fi
: > "$BASE/server.log"
nohup "$SERVER_BIN" -config "$SERVER_CFG" >> "$BASE/server.log" 2>&1 &
echo $! > "$BASE/server.pid"
sleep 3
recovered=0
for i in $(seq 1 20); do
  out=$(python3 "$BASE/traffic.py" 10.66.0.7 51889 1000 1 1200 2>/dev/null)
  echo "$out" > "$BASE/reconnect-traffic.json"
  recv=$(echo "$out" | sed -E 's/.*"recv": ([0-9]+).*/\1/')
  sent=$(echo "$out" | sed -E 's/.*"sent": ([0-9]+).*/\1/')
  if [ "${recv:-0}" -ge $(( ${sent:-1} * 95 / 100 )) ]; then
    echo "PASS 对端恢复后回显恢复（第 $i 次尝试 recv=$recv/${sent}）"
    recovered=1; break
  fi
  sleep 3
done
[ "$recovered" = "1" ] || { echo "FAIL 对端重启后 60s 内未恢复回显"; dump_state; fail=1; }

echo "--- 收尾状态: $(status)"
python3 - "$fail" "$BASE/reconnect-traffic.json" <<'PY'
import json, sys
fail = int(sys.argv[1])
traffic = {}
try:
    traffic = json.load(open(sys.argv[2]))
except Exception:
    pass
out = {"mode": "reconnect", "pass": fail == 0,
       "traffic_sent": traffic.get("sent", -1),
       "traffic_recv": traffic.get("recv", -1),
       "note": "未覆盖真实断网（会切断测试机 SSH）"}
print("RESULT_JSON " + json.dumps(out, sort_keys=True))
PY
exit $fail
