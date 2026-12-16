#!/bin/bash
# HTTP/2 客户端通用请求（openRequest）自检：h2c 源站 + 真实帧/HPACK 往返。
set -euo pipefail
cd "$(dirname "$0")/.."
BUILD="build/h2-client"
mkdir -p "$BUILD"
WORK="$(mktemp -d -t h2-origin)"
ORIGIN_PID=""
cleanup() {
  [ -n "$ORIGIN_PID" ] && kill "$ORIGIN_PID" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

echo "==> 编译 h2c 源站"
( cd Tools/h2-origin && GOPROXY="${GOPROXY:-https://proxy.golang.org}" GOFLAGS=-mod=mod \
    go build -o "$WORK/h2-origin" . ) || { echo "❌ 源站编译失败"; exit 1; }

PORT=$(python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1]);s.close()')
"$WORK/h2-origin" -port "$PORT" >"$WORK/origin.log" 2>&1 &
ORIGIN_PID=$!
for _ in $(seq 1 100); do
  grep -q "^READY" "$WORK/origin.log" 2>/dev/null && break
  sleep 0.05
done
grep -q "^READY" "$WORK/origin.log" || { echo "❌ 源站未就绪"; cat "$WORK/origin.log"; exit 1; }
echo "  源站 127.0.0.1:$PORT"

echo "==> 编译/运行 Swift 探针"
swiftc -O -swift-version 5 -parse-as-library \
  ne/Proxy/HTTP2/HTTP2Client.swift ne/Proxy/HTTP2/HPACK.swift \
  ne/Proxy/SwiftQUIC/QUICHuffman.swift ne/Proxy/Core/ProxyStream.swift \
  Tools/H2ClientTestSupport.swift Tools/H2ClientSelfTest.swift \
  -framework Network -framework Foundation \
  -o "$BUILD/h2-client-selftest" || { echo "❌ 探针编译失败"; exit 1; }
set +e
"$BUILD/h2-client-selftest" "$PORT"
RC=$?
set -e
if [ "$RC" -ne 0 ]; then
  echo "==> 源站日志"; cat "$WORK/origin.log" || true
  exit "$RC"
fi

echo "==> 编译/运行 h1→h2 适配自检"
swiftc -O -swift-version 5 -parse-as-library \
  ne/Proxy/HTTP2/HTTP2Client.swift ne/Proxy/HTTP2/HPACK.swift \
  ne/Proxy/SwiftQUIC/QUICHuffman.swift \
  ne/MITM/H2UpstreamStream.swift ne/MITM/H2UpstreamPool.swift \
  ne/HTTP/HTTP1Head.swift ne/MITM/MITMHostList.swift \
  ne/Merged/Rule/WildcardMatch.swift \
  ne/Proxy/Core/ProxyStream.swift \
  Tools/H2ClientTestSupport.swift Tools/H2UpstreamSelfTest.swift \
  -framework Network -framework Foundation \
  -o "$BUILD/h2-upstream-selftest" || { echo "❌ 适配自检编译失败"; exit 1; }
"$BUILD/h2-upstream-selftest" "$PORT"
RC=$?
set -e
if [ "$RC" -ne 0 ]; then
  echo "==> 源站日志"; cat "$WORK/origin.log" || true
  exit "$RC"
fi

echo "==> 编译/运行连接池自检"
swiftc -O -swift-version 5 -parse-as-library \
  ne/Proxy/HTTP2/HTTP2Client.swift ne/Proxy/HTTP2/HPACK.swift \
  ne/Proxy/SwiftQUIC/QUICHuffman.swift ne/Proxy/Core/ProxyStream.swift \
  ne/MITM/H2UpstreamPool.swift \
  Tools/H2ClientTestSupport.swift Tools/H2PoolSelfTest.swift \
  -framework Network -framework Foundation \
  -o "$BUILD/h2-pool-selftest" || { echo "❌ 连接池自检编译失败"; exit 1; }
"$BUILD/h2-pool-selftest" "$PORT"
RC=$?
set -e
if [ "$RC" -ne 0 ]; then
  echo "==> 源站日志"; cat "$WORK/origin.log" || true
fi
exit "$RC"
