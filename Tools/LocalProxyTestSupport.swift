// 本地代理自检的最小桩：只声明 LocalProxyServer 用到的接口。
//
// 真正的 MITMRuntime / DialerRegistry 依赖整条 MITM 与 20 个原生拨号器；
// 本地代理的端口/认证测试不需要它们，用桩避免把测试变成全量编译。
import Foundation

protocol ProxyDialer: AnyObject {
    func connect(host: String, port: UInt16, queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void)
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport?
}

final class DialerRegistry: @unchecked Sendable {
    static let shared = DialerRegistry()
    func dialer(for policy: String) -> ProxyDialer? { nil }
}

// Streams.swift / LocalProxyServer 依赖的 NE 类型替身。
final class Tunnel {
    func send(_ data: Data) async throws {}
    func receive(max: Int) async throws -> Data? { nil }
    func cancel() {}
}

enum GatewayError: Error {
    case connect(String)
    case closed
}

enum PublicDNS {
    static func resolveIPv4(_ host: String) -> String? { nil }
    static func isIPv4(_ host: String) -> Bool { false }
}

struct MatchContext {
    let destination: UInt32
    var destination6: [UInt8]? = nil
    let port: UInt16?
    let domain: String?
    var ipProtocol: UInt8? = nil
    var source: UInt32 = 0
    var source6: [UInt8]? = nil
    var inType: String? = nil
    var inPort: UInt16? = nil
    var sniffedProtocol: String? = nil
    var realIP: UInt32? = nil
}

final class RuleEngine: @unchecked Sendable {
    var needsResolvedIP = false
    var finalOutbound: Outbound? = nil
    func matchedRule(for ctx: MatchContext) -> Int? { nil }
    func outbound(for rule: Int) -> Outbound { .direct }
}

struct UserAgentRules {
    struct Rule {}
    enum Action { case reject, direct, tunnel }
    static func decision(_ rules: [Rule], userAgent: String?) -> Action? { nil }
}
