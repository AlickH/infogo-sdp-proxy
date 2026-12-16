#!/bin/bash
# DoT 连接池 / 并发管线端到端自检。
#
# 真实链路：本地 Python DoT 服务端（TLS + 自签证书，逐字节解析/构造 DNS 报文，
# 统计 TCP 连接数、按查询名延迟/乱序、丢包、错误 question）↔ 生产
# `DnsProxy.askDoT` / `DoTConnectionPool`（本目录最小源文件清单编译进自检）。
#
# 覆盖：并发 14 查询只建 1 条 TLS 连接、乱序回包按本地 ID 分发、服务端关闭后
# 自动重连、单查询超时不泄漏、question 不匹配明确失败、自签证书校验/跳过对照、
# 空闲超时关闭、完整 DnsProxy.handle→fake-IP 链路、UDP/TCP/DoH/DoQ/公网 DoT 回归。
#
# 可重复跑：重新生成自签证书、重新起服务端、清空 build/dot-pool/。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh

BUILD=build/dot-pool
mkdir -p "$BUILD"

echo "==> 生成自签测试证书（SAN: DNS:dot.test, IP:127.0.0.1）"
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$BUILD/dot-key.pem" -out "$BUILD/dot-cert.pem" -days 2 \
  -subj "/CN=dot.test" \
  -addext "subjectAltName=DNS:dot.test,IP:127.0.0.1" >/dev/null 2>&1

echo "==> 编译（生产 DnsProxy + DnsDoTConnection + 依赖）"
SOURCES=(
  ne/Merged/Core/EngineProtocol.swift
  ne/Merged/Core/Diag.swift
  ne/Merged/Net/DnsMessage.swift
  ne/Proxy/Core/ProxyStream.swift
  ne/Merged/Net/DnsDoTConnection.swift
  ne/Merged/Net/DnsProxy.swift
  Tools/DoTPoolSelfTest.swift
)
BIN="$BUILD/dot-pool-selftest"
OK=0
for attempt in 1 2 3; do
  LOG="$BUILD/compile.log"
  # 并行开发时其它子智能体可能正在改共享文件；命中
  # "input file ... was modified during the build" 就重试，而不是当成编译错误。
  if swiftc -O -swift-version 5 -parse-as-library \
      "${SOURCES[@]}" \
      -framework Network -framework NetworkExtension -framework SystemConfiguration \
      -o "$BIN" >"$LOG" 2>&1; then
    OK=1
    break
  fi
  if grep -q "was modified during the build" "$LOG"; then
    echo "    (第 $attempt 次编译撞上并行修改，重试)"
    sleep 1
    continue
  fi
  echo "❌ 编译失败："; cat "$LOG"; exit 1
done
if [ "$OK" != "1" ]; then echo "❌ 编译重试 3 次仍失败"; cat "$LOG"; exit 1; fi
grep -E "warning:" "$LOG" | grep -v "VariableNeverMutated" | head -5 || true

OBS="$BUILD/oslog.txt"
SERVER_LOG="$BUILD/server.log"
> "$OBS"; > "$SERVER_LOG"

cleanup() {
  [ -n "${SERVER_PID:-}" ] && kill "$SERVER_PID" >/dev/null 2>&1 || true
  [ -n "${LOG_PID:-}" ] && kill "$LOG_PID" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "==> 采集生产 Diag os_log（subsystem com.alick.sdp-proxy.tunnel）"
log stream --predicate 'subsystem == "com.alick.sdp-proxy.tunnel"' \
  --style compact > "$OBS" 2>&1 &
LOG_PID=$!
sleep 0.5

echo "==> 启动本地 DoT 服务端"
python3 -u Tools/DoTPoolTestServer.py \
  --cert "$BUILD/dot-cert.pem" --key "$BUILD/dot-key.pem" \
  > "$SERVER_LOG" 2>&1 &
SERVER_PID=$!

echo "==> 启动 fallback DoT 服务端（198.51.100.9）"
FALLBACK_LOG="$BUILD/fallback-server.log"
: > "$FALLBACK_LOG"
python3 -u Tools/DoTPoolTestServer.py \
  --cert "$BUILD/dot-cert.pem" --key "$BUILD/dot-key.pem" \
  --answer-ip 198.51.100.9 > "$FALLBACK_LOG" 2>&1 &
FALLBACK_PID=$!
cleanup() {
  kill "$SERVER_PID" "$FALLBACK_PID" ${LOG_PID:-} >/dev/null 2>&1 || true
}
trap cleanup EXIT

FALLBACK_DOT=""
for _ in $(seq 1 100); do
  if grep -q "^READY " "$FALLBACK_LOG" 2>/dev/null; then
    FALLBACK_DOT="$(grep '^READY ' "$FALLBACK_LOG" | head -1 \
      | sed -E 's/^READY dot=([0-9]+).*/\1/')"
    break
  fi
  sleep 0.05
done
[ -n "$FALLBACK_DOT" ] || { echo "❌ fallback DoT 未就绪"; cat "$FALLBACK_LOG"; exit 1; }
echo "    fallback DoT 127.0.0.1:$FALLBACK_DOT"

DOT=""; CONTROL=""
for _ in $(seq 1 100); do
  if grep -q "^READY " "$SERVER_LOG" 2>/dev/null; then
    read -r DOT CONTROL <<<"$(grep '^READY ' "$SERVER_LOG" | head -1 \
      | sed -E 's/^READY dot=([0-9]+) control=([0-9]+).*/\1 \2/')"
    break
  fi
  sleep 0.05
done
if [ -z "$DOT" ] || [ -z "$CONTROL" ]; then
  echo "❌ DoT 服务端没有就绪"; cat "$SERVER_LOG"; exit 1
fi
echo "    DoT 127.0.0.1:$DOT  控制口 127.0.0.1:$CONTROL"

echo "==> 运行自检"
set +e
"$BIN" --dot-port "$DOT" --control-port "$CONTROL" \
  --fallback-dot-port "$FALLBACK_DOT"
rc=$?
set -e

sleep 0.3
echo
echo "== 服务端连接数证据（Python DoT 服务端逐条记录） =="
grep -aE "连接 #[0-9]+ 建立|TLS 握手失败|连接关闭|查询 (q[0-9]|same|drop-|mismatch-)" \
  "$SERVER_LOG" | head -40 || true
ACCEPTED=$(grep -ac "连接 #" "$SERVER_LOG" || true)
echo "  服务端累计 accept 并完成 TLS 握手的连接数: $ACCEPTED"

echo
echo "== 生产 Diag 日志证据（os_log 实时捕获） =="
if grep -aqE "DoT (已连接|连接断开|响应 question|空闲|查询超时|换新连接重试|握手失败)" "$OBS"; then
  grep -aE "DoT (已连接|连接断开|响应 question|空闲|查询超时|换新连接重试|握手失败)" "$OBS" | tail -20
else
  echo "  WARN os_log 未捕获到 Diag 行（不影响功能结论，代码路径见 DnsDoTConnection.swift）"
fi
if ! grep -aq "响应 question 与查询不匹配" "$OBS"; then
  echo "  WARN 未在 os_log 中看到 question 不匹配日志；自检已断言该查询明确失败"
fi

echo
if [ "${rc}" -eq 0 ]; then
  echo "✅ DoT 连接池自检通过"
else
  echo "❌ DoT 连接池自检失败（rc=${rc}）"
fi
exit "${rc}"
