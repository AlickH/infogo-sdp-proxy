#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

OUT="${1:-.build/flame-mcp/flame-mcp}"
mkdir -p "$(dirname "$OUT")"

swiftc -O \
  Tools/FlameMCP/FlameAPIClient.swift \
  Tools/FlameMCP/PcapAnalyzer.swift \
  Tools/FlameMCP/MCPProtocol.swift \
  Tools/FlameMCP/main.swift \
  -o "$OUT"

chmod +x "$OUT"
echo "Built flame-mcp -> $OUT"
