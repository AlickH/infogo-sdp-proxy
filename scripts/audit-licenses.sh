#!/bin/bash
# 许可证审计的机器可复核部分：lite 构建不得带 mihomo，许可证/NOTICE 文件齐全。
set -euo pipefail
cd "$(dirname "$0")/.."

fail=0
cd tsbridge
export GOFLAGS=-mod=mod GOSUMDB=off
lite=$(go list -deps -tags "nomihomo" ./... 2>/dev/null | grep -c "metacubex/mihomo" || true)
echo "nomihomo 构建的 mihomo 包数: $lite"
if [ "$lite" -ne 0 ]; then echo "FAIL nomihomo 仍包含 mihomo"; fail=1; fi
cd ..

# 当前 Vendor framework 与最终 SDPNE 都必须为 0。
VENDOR_LIB="Vendor/Tsbridge.xcframework/macos-arm64_x86_64/Tsbridge.framework/Versions/A/Tsbridge"
if [ -f "$VENDOR_LIB" ]; then
    n=$(strings -a "$VENDOR_LIB" | grep -c 'metacubex/mihomo' || true)
    echo "Vendor framework 的 mihomo 字符串数: $n"
    if [ "$n" -ne 0 ]; then echo "FAIL Vendor framework 仍含 mihomo"; fail=1; fi
fi
NE_BIN="build/lite/Flame.app/Contents/PlugIns/FlameNE.appex/Contents/MacOS/FlameNE"
if [ -f "$NE_BIN" ]; then
    n=$(strings -a "$NE_BIN" | grep -c 'metacubex/mihomo' || true)
    echo "构建产物 SDPNE 的 mihomo 字符串数: $n"
    if [ "$n" -ne 0 ]; then echo "FAIL SDPNE 仍含 mihomo"; fail=1; fi
fi

for f in \
  zerotier-go-LICENSE Zerotier-NOTICE.txt \
  Hysteria-LICENSE Hysteria-NOTICE.txt \
  Tailscale-LICENSE Tailscale-NOTICE.txt \
  BoringSSL-LICENSE ngtcp2-LICENSE nghttp3-LICENSE nghttp2-LICENSE \
  libssh2-LICENSE libssh2-NOTICE.txt \
  TransportLibs-NOTICE.txt \
  SpotierCore/LICENSE; do
  if [ ! -f "Vendor/$f" ]; then echo "FAIL 缺少 Vendor/$f"; fail=1; fi
done
[ "$fail" -eq 0 ] && echo "OK：无 mihomo，许可证/NOTICE 齐全"
exit "$fail"
