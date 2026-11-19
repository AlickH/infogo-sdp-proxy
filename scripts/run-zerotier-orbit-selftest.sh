#!/bin/bash
# ZeroTier orbit 选项自检。
#
# mihomo ZeroTierOption.Orbit 的语义：orbit 是 {world, seed} 数组；
# world 为 16 位十六进制 moon/自定义 controller ID，seed 为 10 位十六进制
# node ID；Go 桥在 transport.Start 之后、node.Join 之前逐个
# node.Orbit(world, seed) 登记（与 mihomo ZeroTier.startLocked 顺序一致），
# world 重复/非法 must be 明确拒绝。
#
# 两层验证：
#   1. Swift：ZeroTierEngine.parseOrbit 的解析/校验/透传（world、seed、
#      重复 world、紧凑 world:seed 写法），以及 start 时非法 orbit 让启动失败。
#   2. Go：tsbridge 的 orbit 校验（ParseOrbit 之前先做长度/保留地址检查）
#      与 ad-hoc 网络下 status.orbits 回显。
#
# [!] 没有真实 ZeroTier controller/moon 的网络 E2E：本机没有可用
#     ZeroTier 控制器，orbit 的「加入 moon → 从该 world 的根节点拿网络
#     配置」链路无法闭环验证。真实 E2E 需要：
#       - 一个 ZeroTier 控制器（或自建 controller + 生成 moon/planet），
#       - 至少一个 moon 根节点（另一台机器或本机第二个实例），
#       - 两个节点都配置 planet + orbit 指向该 moon。
#     本脚本只验证配置/桥接语义，不做假 E2E。
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build

echo "==> [1/2] Swift orbit 解析/透传自检"
swiftc -O -swift-version 5 -parse-as-library \
  ne/Proxy/ZeroTier/ZeroTierTransport.swift \
  ne/Merged/Core/EngineProtocol.swift \
  ne/Merged/Core/Diag.swift \
  ne/Proxy/ZeroTier/ZeroTierEngine.swift \
  Tools/ZeroTierSelfTest.swift \
  -framework NetworkExtension -framework Network \
  -o build/zt-orbit-selftest
./build/zt-orbit-selftest

echo "==> [2/2] Go 桥 orbit 校验/回显单测"
(
  cd tsbridge
  GOSUMDB=off go test -count=1 -v -run 'TestOrbitConfigValidation|TestOrbitStatusAdHoc' .
)

echo
echo "✅ ZeroTier orbit 配置/桥接语义自检通过"
echo "[!] 真实 moon/controller 网络 E2E 未执行（需要外部 ZeroTier controller + moon，见脚本头部说明）"
