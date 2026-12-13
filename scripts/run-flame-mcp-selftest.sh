#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

MCP_BIN="/tmp/flame-mcp-selftest-bin"
TEST_BIN="/tmp/flame-mcp-selftest"

bash scripts/build-flame-mcp.sh "$MCP_BIN"

swiftc -O -parse-as-library \
  Tools/FlameMCPSelfTest.swift \
  -o "$TEST_BIN"

"$TEST_BIN" "$MCP_BIN"
