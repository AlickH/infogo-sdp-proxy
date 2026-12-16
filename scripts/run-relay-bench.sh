#!/usr/bin/env bash
# NativeRelay 吞吐基准（不经 NE、不需要签名）。
#
# 链路：本程序 ⇄ 回环 TCP ⇄ NativeRelay ⇄ NWConnection ⇄ 本地 SOCKS5 ⇄ 目标
# 与真实环境同形——NativeRelay 的 fd 在线上也是「hev 的 SOCKS5 客户端连过来后
# accept 出来的回环 TCP socket」，不是 socketpair。
#
# 用法：
#   ./scripts/run-relay-bench.sh                 # 128MB，双向 + 半关闭
#   ./scripts/run-relay-bench.sh --size 512
#   ./scripts/run-relay-bench.sh --direction down
#
# 只测本机转发机制。真实节点的速度还取决于线路 RTT 与代理服务器，
# 不能用这个数字代表最终体验。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh

BIN="${OUT:-build/relaybench}"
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
    Tools/RelayBench/main.swift \
     -framework Tsbridge \
    Vendor/libssh2/lib/libssh2.a \
    -L third_party/hev/lib -lhev-socks5-tunnel -lhev-task-system -llwip -lyaml -lresolv \
    -framework Security -o "$BIN"

exec "$BIN" "$@"
