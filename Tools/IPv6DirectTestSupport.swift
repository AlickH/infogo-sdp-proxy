import Foundation
import Network

// 自检专用的替身。
//
// 只存在于自检可执行文件里，不参与 App/扩展的编译：
// - RuleEngine：PacketDispatcher 只用到 Final 出站与按包判定；IPv6 路径根本
//   不查规则（规则引擎目前只有 IPv4 条件）。这里给一个空实现，让分类器可以
//   脱离整条规则栈被单独驱动。
// - DialerRegistry：StreamProxyEngine 的代理上游由它创建；本自检只验证
//   DIRECT（__direct__）出口，不需要任何真实代理实现。空实现同时保证
//   「没有原生 proxy 时不会意外走代理分支」这一前提是显式的。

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
    var rematchName: String? = nil
    var specialRules: String? = nil
    var processName: String? = nil
    var processPath: String? = nil
}

struct RoutingRule {
    let source: String
}

final class RuleEngine {
    var finalOutbound: Outbound?
    var finalRuleSource: String? { nil }
    var needsResolvedIP: Bool { false }
    var needsProcess: Bool { false }
    var needsProtocol: Bool { false }
    func signature() -> String { "" }
    func matchedRule(for ctx: MatchContext) -> RoutingRule? { nil }
    func outbound(for ctx: MatchContext) -> Outbound? { nil }
    func finalOutbound(for ctx: MatchContext) -> Outbound? { nil }
    func outbound(for rule: RoutingRule) -> Outbound { .direct }
    func outbound(for rule: RoutingRule, context: MatchContext) -> Outbound { .direct }
    static func groupName(fromRule rule: String?) -> String? { nil }
    private(set) var tunnelIPv4RuleCIDRs: [String] = []
}

protocol ProxyDialer: AnyObject {
    static var types: [String] { get }
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool
    init(name: String, config: [String: String], maps: [String: [String: String]])
    func connect(host: String, port: UInt16, queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void)
    func connectTimed(host: String, port: UInt16, queue: DispatchQueue,
                      timing: @escaping @Sendable (Int) -> Void,
                      completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void)
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport?
    var supportsEndpointIndependentUDP: Bool { get }
}

extension ProxyDialer {
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool { true }
    var supportsEndpointIndependentUDP: Bool { false }
    func connectTimed(host: String, port: UInt16, queue: DispatchQueue,
                      timing: @escaping @Sendable (Int) -> Void,
                      completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        connect(host: host, port: port, queue: queue, completion: completion)
    }
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? { nil }
}

final class DialerRegistry: @unchecked Sendable {
    static let shared = DialerRegistry()
    static func supports(type: String) -> Bool { false }
    @discardableResult
    func register(policy: String, type: String, config: [String: String],
                  maps: [String: [String: String]] = [:]) -> Bool { false }
    func unregister(policy: String) {}
    func type(of policy: String) -> String { "" }
    func dialer(for policy: String?) -> ProxyDialer? { nil }
    func policies() -> [String] { [] }
    func removeAll() {}
    struct ProbeTarget: Sendable {
        var host: String
        var port: UInt16
        var path: String = "/"
        var useTLS: Bool = false
        static func fromURLString(_ string: String) -> ProbeTarget? { nil }
        static let defaultTarget = ProbeTarget(host: "www.gstatic.com", port: 80,
                                               path: "/generate_204", useTLS: false)
    }
    func probe(policy: String, target: ProbeTarget, timeout: TimeInterval = 5,
               expectedStatus: String = "",
               completion: @escaping @Sendable (Double?) -> Void) -> Bool { false }
}

/// SDP 专用拨号器的类型替身：StreamProxyEngine 只做 `is SDPDialer` 判定，
/// 本自检不走任何代理出口。
final class SDPDialer: ProxyDialer {
    static var types: [String] { [] }
    init(name: String, config: [String: String], maps: [String: [String: String]]) {}
    init() { fatalError("自检替身不会被实例化") }
    func connect(host: String, port: UInt16, queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        completion(.failure(DialerError.transport("自检替身")))
    }
}

/// GEOIP 数据源替身：自检只驱动 DIRECT 出口，不需要国家判定。
final class GeoIPStore: @unchecked Sendable {
    static let shared = GeoIPStore()
    var hasCountryDB: Bool { false }
    func country(of ip: UInt32) -> String? { nil }
    func displayCountry(of ip: UInt32) -> String? { nil }
    func autonomousSystem(of ip: UInt32) -> (number: UInt64, org: String?)? { nil }
    func contains(_ code: String, ip: UInt32) -> Bool { false }
}

/// App Group 存储替身：本自检里只有 DnsProxy 需要 dataDirectory（不落盘）。
enum SharedStore {
    static var dataDirectory: URL? { nil }
    static var ruleHitsURL: URL? { nil }
    static var configURL: URL? { nil }
    static var stateURL: URL? { nil }
    static func secure(_ url: URL) {}
}


// HTTP2Client 的 MASQUE/默认 TLS 桩（本自检不链接 MASQUE/H2 C++）。
enum MASQUERequestKind { case ip, udp, tcp }

struct MASQUEIPRequestURI {
    let scheme: String
    let authority: String
    let path: String
    init(scheme: String, authority: String, path: String) {
        self.scheme = scheme
        self.authority = authority
        self.path = path
    }
}

func masqueLog(_ message: String) {}

final class HTTP2TLSStream {
    var handshakeMilliseconds: Double = 0
    var handshakeHandler: ((Error?) -> Void)?
    var dataHandler: ((Data) -> Void)?
    var failureHandler: ((Error) -> Void)?
    init(host: String, port: UInt16, sni: String?,
         privateKeyDER: Data?, certificateDER: Data?,
         pinnedServerKeyDER: Data?, skipVerify: Bool,
         allowMissingALPN: Bool, queue: DispatchQueue) {}
    func start() {}
    func write(_ data: Data, completion: @escaping (Error?) -> Void) { completion(nil) }
    func close() {}
}

// MARK: - StreamProxyEngine/PacketDispatcher 子集依赖的类型替身（自检不走 ICMP/劫持/QUIC 屏蔽路径）

final class TrustTunnelICMPTransport {
    func send(ipPacket: Data) -> Bool { false }
    func receive() -> Data? { nil }
    func close() {}
}

final class TrustTunnelDialer {
    func icmpTransport(queue: DispatchQueue) -> TrustTunnelICMPTransport? { nil }
}

/// StreamProxyEngine 网络切换复位时调用（自检无池状态）。
extension DialerRegistry {
    func resetAllPooledConnections() {}
}

enum TransportLayer {
    static func closeAllGRPCPools() {}
}

/// TunnelStreamDialer 替身：子集只做 `is TunnelStreamDialer` 类型判定
/// 与 ICMP 端口签名对齐，自检不会实例化。
final class TunnelStreamDialer: ProxyDialer {
    static var types: [String] { [] }
    init(name: String, config: [String: String], maps: [String: [String: String]]) {}
    init() { fatalError("自检替身不会被实例化") }
    func connect(host: String, port: UInt16, queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        completion(.failure(DialerError.transport("自检替身")))
    }
    func relayICMPEcho(_ packet: Data,
                       reply: @escaping @Sendable (Data?) -> Void) {
        reply(nil)
    }
}

typealias WGStreamDialer = TunnelStreamDialer

/// LocalProxyServer 替身：子集只读 currentSettings.mitmExternal（自检无本地代理入口）。
final class LocalProxyServer: @unchecked Sendable {
    static let shared = LocalProxyServer()

    struct Settings {
        var mitmExternal: Bool = false
    }

    var currentSettings = Settings()
}

// MARK: - ProxyTransport 的 Reality/QUIC 替身（自检只走 DIRECT，不建 Reality/QUIC 连接）

let RTLErrorDomain = "RTLErrorDomain"

final class RealityTLSStream {
    init(host: String, port: UInt16, sni: String, publicKey: Data, shortId: Data?,
         alpn: [String]?, preferHybridKeyShare: Bool) {}
    func whenReady(_ completion: @escaping (Error?) -> Void) {
        completion(DialerError.transport("自检替身"))
    }
    func cancel() {}
}

enum QUICCongestionControlKind {
    case newReno, bbr, brutal
}

final class SwiftQUICStream: ProxyStream, @unchecked Sendable {
    var onFailure: ((Error) -> Void)?
    func send(_ data: Data, completion: @escaping (Error?) -> Void) { completion(nil) }
    func receive(maximumLength: Int, completion: @escaping (Data?, Bool, Error?) -> Void) {
        completion(nil, true, nil)
    }
    func finishSend() {}
    func cancel() {}
}

final class SwiftQUICConnection: @unchecked Sendable {
    enum State {
        case idle, connecting, connected, closing, closed
    }

    struct Configuration {
        var serverName: String?
        var alpn: [String]
        var insecure: Bool = false
        var idleTimeout: Double = 30
        var pinnedCertificateSHA256: String?
        var echConfigList: Data?
        var clientCertificatePEM: String?
        var clientPrivateKeyPEM: String?
        var interfaceName: String = ""
        var ipVersion: String = "dual"
        var congestionControl: QUICCongestionControlKind = .newReno
        var initialMaxData: UInt64 = 4 * 1024 * 1024
        var initialMaxStreamData: UInt64 = 1024 * 1024
        var keepAliveInterval: Double = 0
        var keepAliveMaxIdle: Double = 0
    }

    private(set) var state: State = .idle

    init(host: String, port: UInt16, configuration: Configuration) {}

    func start(completion: @escaping (Result<Void, Error>) -> Void) {
        completion(.failure(DialerError.transport("自检替身")))
    }

    func openStream() -> SwiftQUICStream { SwiftQUICStream() }

    func close() {}
}
