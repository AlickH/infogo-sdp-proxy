import Foundation

/// ZeroTier 引擎依赖的最小数据面契约。
///
/// 生产环境由 `ZeroTierRuntime`（Tsbridge 的 Go 桥）实现；自检用 mock 实现，
/// 这样路由/地址/MTU 的编排逻辑不需要真实网络或签名扩展就能验证。
protocol ZeroTierTransport: AnyObject {
    func start(configuration: [String: Any],
               packetHandler: @escaping (Data) -> Void,
               completion: @escaping (Error?) -> Void)
    func deliverInboundPacket(_ packet: Data) -> Error?
    func statusJSON() -> Data?
    func stop()
    func setConfigUpdateHandler(_ handler: @escaping () -> Void)
}

extension ZeroTierTransport {
    func setConfigUpdateHandler(_ handler: @escaping () -> Void) {}
}
