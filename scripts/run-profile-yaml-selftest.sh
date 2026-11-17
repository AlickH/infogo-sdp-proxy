#!/bin/bash
# 配置解析的纯逻辑自检（不需要 NE、不需要签名）。
#
# 覆盖订阅里真实出现的行内 map 形态：
#   - reality-opts 的 public-key / short-id（少了 short-id，REALITY 必然认证失败）
#   - ws-opts 的嵌套 headers
#   - 引号内含逗号/中文冒号的名称
#   - wireguard 的 peers map 列表
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p build

swiftc -O -swift-version 5 \
    macapp/Core/Profile.swift macapp/Core/ProfileYAML.swift \
    Tools/ProfileYAMLSelfTest/main.swift \
    -o build/profile-yaml-selftest

exec build/profile-yaml-selftest
