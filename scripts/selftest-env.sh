#!/bin/bash
# 自检脚本共用的编译参数。
#
# 为什么需要它：ne/Proxy 按协议拆成子目录（每个协议一个目录、公共部分在
# Core/）、ne/Merged 拆成 Core/Net/Rule/ 之后，各脚本里手写的
# `-Ine/Proxy` 与源文件路径会同时失效——目录挪一次就要全改一遍，漏一个
# 整条自检跑不起来。这些东西集中在这里，脚本只 source 一次。
#
# 用法：
#   source scripts/selftest-env.sh
#   swiftc ... "${SELFTEST_INCLUDES[@]}" ...
#
# 两部分：
#   - SELFTEST_INCLUDES：头文件搜索路径。**所有**脚本都该用，目录挪动时
#     只改这里。
#   - PROXY_SOURCES / SELFTEST_NE_SOURCES：链接整个协议层时才需要的源文件
#     清单（ProxyProbe / RelayBench / NativeProbeSelfTest 三个）。其余自检
#     只编译自己那几个文件，不要引用它们——共享清单会把无关协议拖进来、
#     互相依赖。

ROOT="${ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"

# ne/Proxy 下所有含头文件的子目录。用 glob 而不是写死列表，新增协议目录
# 时不必再改这里。
SELFTEST_INCLUDES=("-I$ROOT/ne/Proxy")
for _dir in "$ROOT"/ne/Proxy/*/; do
    if compgen -G "$_dir*.h" > /dev/null; then
        SELFTEST_INCLUDES+=("-I${_dir%/}")
    fi
done
for _dir in "$ROOT"/Vendor/*/; do
    if compgen -G "$_dir*.h" > /dev/null; then
        SELFTEST_INCLUDES+=("-I${_dir%/}")
    fi
done
unset _dir

# 纯 Swift TLS 核心及各桥接替代源码（原 SDPTransport / BoringSSL .mm 桥已全部纯 Swift 化）
SELFTEST_SWIFTTLS_SOURCES=(ne/Proxy/SwiftTLS/*.swift)
SELFTEST_BORINGTLS_SOURCES=(ne/Proxy/Core/BoringTLS.swift)
SELFTEST_QUICTLS_SOURCES=(ne/Proxy/SwiftQUIC/QUICTLSBridge.swift)
SELFTEST_REALITYTLS_SOURCES=(
    ne/Proxy/Reality/RealityTLSFingerprints.swift
    ne/Proxy/Reality/RealityTLSHandshake.swift
    ne/Proxy/Reality/RealityTLSStream.swift
)
SELFTEST_MITMTLS_SOURCES=(ne/MITM/MITMTLSServer.swift)
SELFTEST_OPENVPNTLS_SOURCES=(ne/Merged/OpenVPNTLS.swift)

# 「全部协议实现」的源文件清单。少数自检（ProxyProbe / RelayBench /
# NativeProbeSelfTest）要链接整个协议层，与 NE target 的范围一致。
#
# 顶层 4 个文件 + 所有协议子目录。原先写的是 `ne/Proxy/*.swift`——按协议
# 拆分目录后它只匹配到顶层那 4 个，编译立刻失败。
SELFTEST_PROXY_SOURCES=()
while IFS= read -r _f; do
    SELFTEST_PROXY_SOURCES+=("${_f#"$ROOT"/}")
done < <(find "$ROOT/ne/Proxy" -name '*.swift' | sort)
unset _f
PROXY_SOURCES="${SELFTEST_PROXY_SOURCES[*]}"

# NE target 的**非协议层**源码（project.yml 里逐个列出的那些）。
#
# 全量脚本原先各自手写这份清单，重构后一半路径失效。集中在这里，
# 与 project.yml 的 FlameNE target 保持一致；TailscaleRuntime 协议实现
# NativeTSRuntime 已在 PROXY_SOURCES 内，不再单列旧 TSBridgeRuntime。
SELFTEST_NE_SOURCES=(
    # Tools/TSBridgeRuntime.swift 不再纳入：其 Tsbridge 模块已随迁移删除，
    # 官方清单中由 ne/Proxy/Tailscale/Native/NativeTSRuntime.swift 实现同一协议。
    # 整个 Merged（NE target 也是整目录纳入）。不能只挑几个：协议层的
    # Core/ProviderRefresher.swift 引用 MergedProvider，而后者又牵出规则引擎、
    # 包分发等一整片。
    ne/Merged/OpenVPNTLS.swift
    ne/Merged/*/*.swift
    # SpotierCore 整个模块（NE target 也是整目录纳入）：EasyTier 引擎
    # 依赖 ETWireEngine / MeshEngineConfiguration，只给 ETKCP.swift 不够。
    ne/Proxy/EasyTier/*/*.swift
    Packages/FlameShared/Sources/FlameShared/NativeProxyTypes.swift
    # PacketDispatcher 的 buildSettings 用 TakeoverMode（App/NE 共用定义）。
    Packages/FlameShared/Sources/FlameShared/TakeoverMode.swift
    Packages/FlameShared/Sources/FlameShared/Profile.swift
    Packages/FlameShared/Sources/FlameShared/ProfileYAML.swift
    Packages/FlameShared/Sources/FlameShared/RuleSet.swift
    Packages/FlameShared/Sources/FlameShared/ProxyProviderLoader.swift
    Packages/FlameShared/Sources/FlameShared/RuleText.swift
    # Packages/FlameShared/Sources/FlameShared/Streams.swift 已收归 ne/Proxy/Core/Streams.swift（在 PROXY_SOURCES 中）
    Packages/FlameShared/Sources/FlameShared/SharedToken.swift
    Packages/FlameShared/Sources/FlameShared/SharedStore.swift
    Packages/FlameShared/Sources/FlameShared/DNS.swift
    Packages/FlameShared/Sources/FlameShared/Config.swift
    macapp/Core/RSA.swift
    Packages/FlameShared/Sources/FlameShared/ApiClient.swift
    Packages/FlameShared/Sources/FlameShared/SessionNum.swift
    Packages/FlameShared/Sources/FlameShared/TLSHTTP.swift
)
