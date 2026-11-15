#!/bin/bash
# EasyTier 真实 UDP 自检：两个 MeshEngine 各开 UDP listener，
# 验证双向会话/路由/IPv4 包。
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build
scripts/build-easytier-wire-tool.sh build/easytier-udp-selftest Tools/EasyTierUDPSelfTest.swift
./build/easytier-udp-selftest
