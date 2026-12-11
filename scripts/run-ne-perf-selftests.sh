#!/bin/bash
# NE 数据面性能相关自检汇总。需要先构建 FlameNE（供 FlameShared.o）。
set -uo pipefail
cd "$(dirname "$0")/.."

scripts=(
  run-smart-group-selftest.sh
  run-process-lookup-selftest.sh
  run-protocol-sniffer-selftest.sh
  run-dns-cache-selftest.sh
  run-hy2-udp-flow-selftest.sh
  run-udp-pending-selftest.sh
  run-internal-socks-handshake-selftest.sh
  run-tcp-eviction-selftest.sh
  run-lwip-direct-selftest.sh
  run-swift-quic-selftest.sh
)

failed=()
for name in "${scripts[@]}"; do
  echo "==> $name"
  if bash "scripts/$name" > "/tmp/ne-selftest-$name.log" 2>&1; then
    tail -1 "/tmp/ne-selftest-$name.log"
  else
    echo "FAIL $name（日志 /tmp/ne-selftest-$name.log）"
    tail -5 "/tmp/ne-selftest-$name.log"
    failed+=("$name")
  fi
done

if (( ${#failed[@]} > 0 )); then
  echo "自检失败：${failed[*]}"
  exit 1
fi
echo "ALL NE PERF SELFTESTS PASSED"
