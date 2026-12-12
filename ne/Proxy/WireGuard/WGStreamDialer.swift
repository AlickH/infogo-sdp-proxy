import Foundation

// WireGuard 数据面已泛化为 `TunnelStreamDialer`（见
// `ne/Proxy/Core/TunnelStreamDialer.swift`）：由 `WGEngine.makeStreamDialer()`
// 按节点名构造、经 `WGDeviceRegistry.ensureNetstack` 复用同一设备的协议栈。
// 本文件保留旧路径，类本身已删除。
