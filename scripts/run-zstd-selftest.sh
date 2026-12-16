#!/bin/bash
# ETZstdDecoder 回归自检：真实 zstd 压缩夹具 + 构造的边界/畸形帧。
#
# 依赖本机 zstd CLI 生成压缩数据（Raw / RLE / Compressed、带/不带 checksum、
# 单流与 4 流 Huffman、小窗口多块、长 match、串联多帧）。
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/selftest-env.sh
D="build/zstd-selftest"
F="$D/fixtures"
rm -rf "$F"
mkdir -p "$F"

ZSTD="${ZSTD:-$(command -v zstd || true)}"
if [[ -z "$ZSTD" || ! -x "$ZSTD" ]]; then
    echo "缺少 zstd CLI（可用 ZSTD=/path/to/zstd 指定）" >&2
    exit 1
fi

echo "==> 生成 zstd 夹具"
python3 - "$F" <<'PY'
import os
import random
import sys

out = sys.argv[1]
rnd = random.Random(20261216)

def write(name, data):
    with open(os.path.join(out, name), "wb") as f:
        f.write(data)

text = b"The quick brown fox jumps over the lazy dog. 0123456789\n"
write("empty.raw", b"")
small = (b"EasyTier wire compression regression test. " * 12 + bytes(range(32, 127))) * 2
write("small.raw", small)
write("rle.raw", bytes([0x41]) * 65536)
write("periodic.raw", b"abc" * 40000)

block2048 = bytes(rnd.randrange(256) for _ in range(2048))
write("longmatch.raw", block2048 * 100)

far = bytes(rnd.randrange(256) for _ in range(8192))
write("farmatch.raw", far + far)

parts = [
    bytes(rnd.randrange(32, 127) for _ in range(20000)),
    text * 1800,
    bytes(rnd.randrange(256) for _ in range(30000)),
    bytes(rnd.randrange(256) for _ in range(1024)) * 150,
]
mixed = b"".join(parts)
write("mixed.raw", mixed)
write("mixed-check.raw", mixed)
write("mixed-nocheck.raw", mixed)

write("literals.raw", bytes(rnd.randrange(32, 127) for _ in range(200000)))
sw = b"".join(bytes(rnd.randrange(32, 127) for _ in range(2000)) for _ in range(10))
write("smallwindow.raw", sw)
write("wlog27.raw", (text * 40) + bytes(rnd.randrange(256) for _ in range(512)))
PY

compress() {
    local name="$1"
    shift
    "$ZSTD" -q -c "$@" "$F/$name.raw" > "$F/$name.zst"
}

compress empty --check
compress small --check
compress rle --check -3
compress periodic --check -3
compress longmatch --check -3
compress farmatch --check -3
compress mixed-check --check -3
compress mixed-nocheck --no-check -19
compress literals --check -3
compress smallwindow --check --zstd=wlog=10 -5
compress wlog27 --check --zstd=wlog=27 -3

echo "==> 编译 ETZstdDecoder 自检"
xcrun swiftc -O -swift-version 5 -strict-concurrency=minimal \
    ne/Proxy/EasyTier/EasyTierWire/ETZstdDecoder.swift \
    Tools/ZstdDecoderSelfTest.swift \
    -framework Foundation \
    -o "$D/zstd-selftest"

echo "==> 运行 ETZstdDecoder 自检"
"$D/zstd-selftest" "$F"
