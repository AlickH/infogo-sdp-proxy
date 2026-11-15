// Package xrayserver 只是一个构建锚点：让 `go build github.com/xtls/xray-core/main`
// 在本模块里可行（go.mod 里 require 了 Xray-core）。
//
// 真正的 REALITY 服务端由 scripts/run-reality-selftest.sh 生成配置并启动，
// 只作为测试对端；App 里的 REALITY 客户端是原生实现。
package xrayserver
