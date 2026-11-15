#!/bin/bash
# EasyTier Swift 内核自检：in-memory transport 起两个 MeshEngine，验证
# 握手/会话/IPv4/IPv6 加密包转发。不需要真实网络或签名扩展。
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build
scripts/build-easytier-wire-tool.sh build/easytier-selftest Tools/EasyTierSelfTest.swift
./build/easytier-selftest
