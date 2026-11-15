module xrayserver

// **仅用于本机自检**：把 Xray-core 编译成服务端二进制（scripts/run-reality-selftest.sh）。
// 它不参与 App 构建，也没有被 tsbridge / Swift / ObjC++ 链接。
// REALITY 客户端本身是原生实现（ne/Proxy/RealityTLS.mm + RealityVision.swift），
// 不依赖 Xray-core。
go 1.27.3

require github.com/xtls/xray-core v1.260327.0
