#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

BIN="/tmp/icloud-sync-selftest"
trap 'rm -f "$BIN"' EXIT

echo "==> 编译 ICloudProfileSyncSelfTest"
xcrun swiftc \
  -DICLOUD_SYNC_SELFTEST \
  -parse-as-library \
  Shared/Profile.swift \
  Shared/ProfileYAML.swift \
  Shared/ProfileSurge.swift \
  Shared/SharedStore.swift \
  macapp/Core/ProfileCatalog.swift \
  macapp/Core/ICloudProfileSync.swift \
  Tools/ICloudProfileSyncSelfTest.swift \
  -o "$BIN"

echo "==> 运行 ICloudProfileSyncSelfTest"
"$BIN"
