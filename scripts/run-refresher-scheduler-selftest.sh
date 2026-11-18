#!/bin/bash
# 四个定时刷新器共享调度器（RefresherScheduler）的纯逻辑自检。
#
# 不需要 NE / 签名 / 真实网络：只编调度器与自检 main，用几十毫秒的短间隔
# 验证周期触发、多任务互不干扰、重复 start、stop、任务抛错与释放取消。
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build

swiftc -O -swift-version 6 -strict-concurrency=minimal \
    ne/Merged/Core/RefresherScheduler.swift \
    Tools/RefresherSchedulerSelfTest/main.swift \
    -o build/refresher-scheduler-selftest

exec build/refresher-scheduler-selftest
