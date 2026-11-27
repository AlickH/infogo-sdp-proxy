#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
BIN="/tmp/external-controller-selftest"

swiftc -O \
  ne/Merged/Core/Diag.swift \
  ne/Merged/Net/ExternalController.swift \
  Tools/ExternalControllerSelfTest.swift \
  -o "$BIN"

"$BIN"
