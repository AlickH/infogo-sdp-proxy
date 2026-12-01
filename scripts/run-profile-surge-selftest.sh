#!/usr/bin/env bash
# Surge .conf 格式解析、序列化往返与 YAML 自动探测自检。
set -euo pipefail
cd "$(dirname "$0")/.."

BIN="/tmp/profile-surge-selftest.$$"
trap 'rm -f "$BIN"' EXIT

swiftc -O -parse-as-library \
  Shared/Profile.swift Shared/ProfileYAML.swift Shared/ProfileSurge.swift \
  Shared/ShareLinkParser.swift \
  Tools/ProfileSurgeSelfTest.swift \
  -o "$BIN"

"$BIN"
