// 独立 SSH 探针用：只镜像 DialerRegistry 依赖的 ProxyDialer 协议。
//
// 探针不编译整个 Dialer.swift（它引用全部 14 个 dialer 实现），否则为了
// 跑一个 SSH 用例要把 Reality/VLESS/VMess 等全拉进来。协议签名必须与
// ne/Proxy/Dialer.swift 保持一致；正式 App 编译时会校验真实实现。

import Foundation

#if SSH_PROBE_NEEDS_PROXYDIALER
protocol ProxyDialer: AnyObject {
    static var types: [String] { get }

    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool

    init(name: String, config: [String: String], maps: [String: [String: String]])

    func connect(host: String, port: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void)

    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport?
}

extension ProxyDialer {
    static func supports(config: [String: String],
                          maps: [String: [String: String]]) -> Bool { true }

    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? { nil }
}
#endif
