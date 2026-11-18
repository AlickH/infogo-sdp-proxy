#!/bin/bash
# 用 gomobile 把 tsbridge/ 里的 Tailscale + ZeroTier Go 桥接包编译成 macOS xcframework。
#
# 产物内含 tailscale.com/tsnet 与 ZeroTier Go 引擎（MPL-2.0），导出
# Tsbridge*（Tailscale）与 TsbridgeZerotier*（ZeroTier）两组 API。
# 不能拆成两个 framework：两个 Go 静态库会重复定义 Go runtime 符号。
# 前置：go install golang.org/x/mobile/cmd/gomobile@latest && gomobile init
set -euo pipefail
cd "$(dirname "$0")/.."

# 清掉代理环境变量：本机 shell 里常驻的 https_proxy 指向一个本地代理，
# 它没在跑时 Go 的模块下载会全部失败（proxyconnect tcp: connection refused），
# 而失败信息看起来像是依赖本身有问题，容易误判。构建只走直连。
unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY

# sum.golang.org 在本网络下不可达（Google IP 被阻断），模块下载会卡在
# 校验阶段超时。关掉的是**全局校验和数据库**，不是校验本身：go.sum
# 仍然会逐模块比对哈希，对篡改的防护不受影响。
export GOSUMDB=off
export GOPROXY="${GOPROXY:-direct}"

OUT="${TSBRIDGE_XCFWK:-/tmp/Tsbridge.xcframework}"
TARGET="${TARGET:-macos}"
GOBIN_DIR="$(go env GOPATH)/bin"

# 相对路径转成基于项目根目录的绝对路径（后面会 cd 到 tsbridge/）
case "$OUT" in
    /*) ;;
    *) OUT="$PWD/$OUT" ;;
esac

if ! command -v gomobile >/dev/null 2>&1 && [ ! -x "$GOBIN_DIR/gomobile" ]; then
    cat >&2 <<'EOF'
未找到 gomobile，请先执行：
  go install golang.org/x/mobile/cmd/gomobile@latest
  export PATH="$(go env GOPATH)/bin:$PATH"
  gomobile init
EOF
    exit 1
fi
export PATH="$GOBIN_DIR:$PATH"

cd tsbridge
if ! grep -q "cmd/gobind" go.mod; then
    go get -tool golang.org/x/mobile/cmd/gobind
fi
go mod tidy

# 让 Go/CGO 产物与 App 的部署目标一致，避免链接时出现
# "built for newer macOS version (27.2) than being linked (13.0)" 警告
export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-13.0}"

rm -rf "$OUT"
echo "编译 Tsbridge: target=$TARGET deployment=$MACOSX_DEPLOYMENT_TARGET"
# 构建标签：只关掉**与我们重复**的那个出站。
#
#   no_tailscale  mihomo 自带的 tailscale 出站。我们有自己的 tsnet
#                 （tsbridge），配置里的 tailscale 类型在引擎分流阶段就被
#                 我们接管，永远不会走到 mihomo 这条。属于重复实现。
#
# zerotier / easytier / mieru / openvpn 这些是**独有的能力**，不砍。
TAGS="${TSBRIDGE_TAGS:-nomihomo}"
# mihomo（GPLv3）已从本项目移除。只允许 nomihomo；不能再用 full 标签
# 编出带 mihomo 的 framework，否则 App Store/闭源分发会违法。
case " $TAGS " in
    *" nomihomo "*) ;;
    *) echo "错误：只允许 nomihomo 构建（当前 TSBRIDGE_TAGS=${TAGS}）" >&2; exit 1 ;;
esac
echo "构建标签: $TAGS"
gomobile bind -target="$TARGET" -tags="$TAGS" -o "$OUT" tsbridge

echo "已生成: $OUT"
du -sh "$OUT"
echo "Swift 模块名: Tsbridge（头文件见 \$OUT/macos-arm64_x86_64/Tsbridge.framework/Headers/Tsbridge.objc.h）"
