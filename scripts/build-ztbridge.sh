#!/bin/bash
# 用 gomobile 把 ztbridge/ 里的 ZeroTier Go 桥接包编译成 macOS xcframework。
#
# 依赖是 MPL-2.0 的 github.com/metacubex/zerotier-go（纯 Go 的 ZeroTier One
# 节点引擎），不含 cgo；数据面用它的 iplink：虚拟以太网 ↔ 三层 IP 包。
# 导出 ZerotierStart / Stop / Status / DeliverInboundPacket / ReadOutboundPacket。
# 前置：go install golang.org/x/mobile/cmd/gomobile@latest && gomobile init
set -euo pipefail
cd "$(dirname "$0")/.."

unset http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY
export GOSUMDB=off
export GOPROXY="${GOPROXY:-direct}"

OUT="${ZEROTIER_XCFWK:-Vendor/Zerotier.xcframework}"
TARGET="${TARGET:-macos}"
GOBIN_DIR="$(go env GOPATH)/bin"

case "$OUT" in
    /*) ;;
    *) OUT="$PWD/$OUT" ;;
esac

if ! command -v gomobile >/dev/null 2>&1 && [ ! -x "$GOBIN_DIR/gomobile" ]; then
    echo "未找到 gomobile，请先执行：go install golang.org/x/mobile/cmd/gomobile@latest" >&2
    exit 1
fi
export PATH="$GOBIN_DIR:$PATH"

cd ztbridge
if ! grep -q "cmd/gobind" go.mod; then
    go get -tool golang.org/x/mobile/cmd/gobind
fi
rm -rf "$OUT"
echo "编译 Zerotier: target=$TARGET"
gomobile bind -target="$TARGET" -o "$OUT" .
echo "已生成: $OUT"
du -sh "$OUT"
