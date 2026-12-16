#!/usr/bin/env bash
# 用真实节点验证一个原生拨号器：拨号 → 发 HTTP 请求 → 读响应。
#
# 用法（参数名与 Clash 节点字段一致）：
#   ./scripts/run-proxy-probe.sh --type trojan --server 1.2.3.4 --port 443 \
#       --password xxx --sni a.example.com --skip-cert-verify true \
#       --url http://www.gstatic.com/generate_204
#
# 大文件测速：
#   ./scripts/run-proxy-probe.sh --type anytls ... \
#       --url http://<你的测试源>/big.bin --max-bytes 0
#
# 退出码：0 = 拿到 HTTP 响应；1 = 拨号/读取失败。不经 NE，不需要签名。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh

BIN="${OUT:-build/proxyprobe}"
mkdir -p "$(dirname "$BIN")"

# 协议层的 objc++ 实现（BoringSSL / libssh2 封装）。Swift 侧引用它们的
# ObjC 类，链接时必须一并给出编译产物。
OBJ_DIR="$PWD/build/objc-probe"
mkdir -p "$OBJ_DIR"
PROBE_OBJS=()

swiftc -O -swift-version 5 \
    ${PROXY_SOURCES} \
    "${SELFTEST_NE_SOURCES[@]}" \
    Tools/MITMRuntimeTestStub.swift \
    ne/MITM/NWBridge.swift \
    ne/Capture/PcapRecorder.swift \
    "${PROBE_OBJS[@]}" \
    Tools/ProxyProbe/main.swift \
     -framework Tsbridge \
    Vendor/libssh2/lib/libssh2.a \
    -L third_party/hev/lib -lhev-socks5-tunnel -lhev-task-system -llwip -lyaml -lresolv \
    -framework Security -o "$BIN"

exec "$BIN" "$@"
