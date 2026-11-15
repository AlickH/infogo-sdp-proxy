#!/bin/bash
# 许可证审计的机器可复核部分：lite 构建不得带 mihomo，许可证/NOTICE 文件齐全。
set -euo pipefail
cd "$(dirname "$0")/.."

fail=0
cd tsbridge
export GOFLAGS=-mod=mod GOSUMDB=off
full=$(go list -deps ./... 2>/dev/null | grep -c "metacubex/mihomo" || true)
lite=$(go list -deps -tags "nomihomo" ./... 2>/dev/null | grep -c "metacubex/mihomo" || true)
echo "full 构建的 mihomo 包数: $full"
echo "lite 构建的 mihomo 包数: $lite"
if [ "$lite" -ne 0 ]; then echo "FAIL lite 仍包含 mihomo"; fail=1; fi
cd ..

for f in \
  Xray-core-LICENSE Xray-core-NOTICE.txt \
  zerotier-go-LICENSE Zerotier-NOTICE.txt \
  Hysteria-LICENSE Hysteria-NOTICE.txt \
  Tailscale-LICENSE Tailscale-NOTICE.txt \
  BoringSSL-LICENSE ngtcp2-LICENSE nghttp3-LICENSE nghttp2-LICENSE \
  libssh2-LICENSE libssh2-NOTICE.txt \
  TransportLibs-NOTICE.txt \
  SpotierCore/LICENSE; do
  if [ ! -f "Vendor/$f" ]; then echo "FAIL 缺少 Vendor/$f"; fail=1; fi
done
[ "$fail" -eq 0 ] && echo "OK：lite 无 mihomo，许可证/NOTICE 齐全"
exit "$fail"
