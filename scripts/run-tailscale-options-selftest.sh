#!/bin/bash
# Tailscale 客户端选项（exit-node / exit-node-allow-lan-access /
# accept-routes / accept-dns）自检。
#
# 三层验证：
#   1. Swift 层：TSOptions 解析（连字符/camelCase/字符串布尔值）、非法
#      exit-node 拒绝、TSTunnelRoutePolicy 的路由合并语义（accept-routes
#      =false 不装对端路由；exit node 选中才装默认路由）。
#   2. Go 层：tsbridge 纯逻辑单测（exit node 解析/校验、prefs 回读校验、
#      peer 主路由汇总、未启动句柄行为）。
#   3. 真实 E2E（RUN_HEADSCALE_E2E=1 时）：本机起 headscale（SQLite、
#      127.0.0.1:8080、无 TLS）+ 两个真实 tsnet 节点，验证 exit-node /
#      accept-routes 真的落到 prefs，并验证 A 的流量真的经 B 转发。
#      详见 tsbridge/headscale_e2e_test.go 开头的说明。
#
# E2E 依赖：
#   - Go 1.27+ 与网络（首次会 go install headscale v0.29.7，已装则直接用）
#   - 本机 8080/50443/9090 空闲
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build

echo "==> [1/3] Swift 选项/路由语义自检"
# TS_OPTIONS_CORE_ONLY 只编 TailscaleRuntime.swift（纯逻辑），不依赖
# macapp/TSManager.swift 及其不断增长的 App 层依赖。TSConfig/status 契约
# 那两节在完整宿主层自检里覆盖（README「宿主层自检」）。
swiftc -parse-as-library -target arm64-apple-macosx13.0 \
  -D TS_OPTIONS_CORE_ONLY \
  -framework NetworkExtension -framework Network \
  ne/Proxy/Tailscale/TailscaleRuntime.swift Tools/TSTunnelSelfTest.swift \
  -o build/ts-options-selftest
./build/ts-options-selftest

echo "==> [2/3] Go 桥选项逻辑单测"
(
  cd tsbridge
  GOSUMDB=off go test -count=1 -v \
    -run 'TestPrefsOptions|TestResolveExitNode|TestVerifyPrefs|TestPeerPrimaryRoutes|TestDeviceAPIs|TestDeviceConfigurePrefsBadJSON' .
)

if [ "${RUN_HEADSCALE_E2E:-0}" != "1" ]; then
  echo
  echo "（跳过真实 headscale E2E；用 RUN_HEADSCALE_E2E=1 $0 运行）"
  exit 0
fi

echo "==> [3/3] 真实 headscale E2E"
HS_VERSION="${HS_VERSION:-v0.29.7}"
HS_BIN="${HS_BIN:-$PWD/build/headscale/bin/headscale}"
if [ ! -x "$HS_BIN" ]; then
  echo "    未找到 ${HS_BIN}，go install headscale@${HS_VERSION} ..."
  mkdir -p "$(dirname "$HS_BIN")"
  (
    unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY
    cd "$PWD/build/headscale"
    GOSUMDB=off GOBIN="$PWD/bin" go install "github.com/juanfont/headscale/cmd/headscale@$HS_VERSION"
  )
fi

STAMP="$(date +%Y%m%d-%H%M%S)"
HS_DIR="$PWD/build/headscale/e2e-$STAMP"
mkdir -p "$HS_DIR"
HS_CONFIG="$HS_DIR/config.yaml"
cat > "$HS_CONFIG" <<EOF
server_url: http://127.0.0.1:8080
listen_addr: 127.0.0.1:8080
metrics_listen_addr: 127.0.0.1:9090
grpc_listen_addr: 127.0.0.1:50443
grpc_allow_insecure: true
noise:
  private_key_path: $HS_DIR/noise_private.key
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
derp:
  server:
    enabled: false
  urls:
    - https://controlplane.tailscale.com/derpmap/default
  paths: []
  auto_update_enabled: false
database:
  type: sqlite
  sqlite:
    path: $HS_DIR/db.sqlite
dns:
  magic_dns: true
  base_domain: ts.e2e
  override_local_dns: false
  nameservers:
    global: []
log:
  level: info
  format: text
policy:
  mode: database
unix_socket: $HS_DIR/headscale.sock
unix_socket_permission: "0770"
EOF

if lsof -nP -iTCP:8080 -sTCP:LISTEN >/dev/null 2>&1; then
  echo "❌ 8080 已被占用，E2E 需要独占 8080/50443/9090" >&2
  exit 1
fi

echo "    启动 headscale: $HS_CONFIG"
"$HS_BIN" --config "$HS_CONFIG" serve > "$HS_DIR/headscale.log" 2>&1 &
HS_PID=$!
cleanup() {
  kill "$HS_PID" >/dev/null 2>&1 || true
  wait "$HS_PID" 2>/dev/null || true
}
trap cleanup EXIT

for _ in $(seq 1 60); do
  if curl -s -m 1 -o /dev/null "http://127.0.0.1:8080/health"; then break; fi
  sleep 0.5
done
if ! curl -s -m 1 -o /dev/null "http://127.0.0.1:8080/health"; then
  echo "❌ headscale 未启动，日志：" >&2
  tail -20 "$HS_DIR/headscale.log" >&2
  exit 1
fi
echo "    headscale 已启动 (pid=$HS_PID, log=$HS_DIR/headscale.log)"

HS="$HS_BIN --config $HS_CONFIG"
$HS users create e2e >/dev/null
USER_ID="$($HS users list -o json | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["id"])')"
KEY_A="$($HS preauthkeys create --user "$USER_ID" --reusable -o json | python3 -c 'import json,sys; print(json.load(sys.stdin)["key"])')"
KEY_B="$($HS preauthkeys create --user "$USER_ID" --reusable -o json | python3 -c 'import json,sys; print(json.load(sys.stdin)["key"])')"
echo "    user=$USER_ID 两个 preauthkey 已创建"

(
  cd tsbridge
  TSBRIDGE_E2E_CONTROL_URL=http://127.0.0.1:8080 \
  TSBRIDGE_E2E_AUTHKEY_A="$KEY_A" \
  TSBRIDGE_E2E_AUTHKEY_B="$KEY_B" \
  TSBRIDGE_E2E_HEADSCALE_BIN="$HS_BIN" \
  TSBRIDGE_E2E_HEADSCALE_CONFIG="$HS_CONFIG" \
  GOSUMDB=off go test -count=1 -v -timeout 240s -run TestHeadscaleExitNodeE2E .
) 2>&1 | tee "$HS_DIR/e2e-test.log"

echo
echo "✅ Tailscale 选项自检通过"
echo "   headscale 日志: $HS_DIR/headscale.log"
echo "   E2E 日志:      $HS_DIR/e2e-test.log"
echo "   headscale 里的节点/路由证据（E2E 期间已断言，脚本退出前打印）："
"$HS_BIN" --config "$HS_CONFIG" nodes list -o json | python3 -c '
import json,sys
for node in json.load(sys.stdin):
    print("     node %-14s id=%-3s approved=%s available=%s" % (
        node.get("name"), node.get("id"),
        node.get("approved_routes"), node.get("available_routes")))
'
