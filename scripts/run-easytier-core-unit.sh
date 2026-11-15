#!/bin/bash
# EasyTier 内核纯逻辑自检：路由表语义 / MagicDNS / 打洞与 STUN 编解码。
# 不联网、不起进程。
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build
scripts/build-easytier-wire-tool.sh build/easytier-core-unit Tools/EasyTierCoreUnitTest.swift
./build/easytier-core-unit
