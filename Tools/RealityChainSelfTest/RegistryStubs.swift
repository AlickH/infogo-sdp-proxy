import Foundation

/// `macapp/Core/DNS.swift` 的极简 DNS 解析。
///
/// 生产 `Dialer.swift` 的链接延迟探测（`tcpProbe`）在 server 写成域名时会调用
/// `PublicDNS.resolveIPv4`。本探针的 server 全部是 `127.0.0.1`，`tcpProbe` 走
/// inet_pton 分支、运行期不会调用到这里；但 `swiftc` 需要符号。
///
/// 探针不编译 `macapp/` 目录（那是 App 目标），因此按生产签名补一份最小实现：
/// IP 原样返回、域名不解析（自检没有域名 server，解析结果不参与任何断言）。
enum PublicDNS {
    static func resolveIPv4(_ host: String) -> String? { isIPv4(host) ? host : nil }
    static func isIPv4(_ host: String) -> Bool {
        var addr = in_addr()
        return inet_pton(AF_INET, host, &addr) == 1
    }
}

/// `DialerRegistry.implementations` 里只被本自检**链接**（不注册、不驱动）的
/// 协议的编译替身。
///
/// 为什么需要：REALITY 链式自检要验证的是生产链式分发（`DialerRegistry` +
/// `ChainedProxyDialer` + 链式 UDP 拒绝），而 `Dialer.swift` 的注册表把全部
/// 协议 metatype 列在一个数组里——只链接真实 Dialer.swift 而不链接其它协议
/// 实现就会缺符号。这里给自检没覆盖的协议一份最小桩：静态 `types` 与
/// `supports()=false`，运行时永远不会被注册。
///
/// 维护：`DialerRegistry.implementations` 新增协议时，这里会因缺类型而编译
/// 失败——按同一份清单补一行，保持自检能跑。
///
/// 真实实现见 ne/Proxy 各协议目录。
final class SOCKS5Dialer: ProxyDialer {
    static var types: [String] { ["socks5", "socks"] }
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool { false }
    init(name: String, config: [String: String],
         maps: [String: [String: String]]) {}
    func connect(host: String, port: UInt16, queue: DispatchQueue,
                 completion: @escaping @Sendable
                 (Result<ProxyStream, Error>) -> Void) {
        completion(.failure(DialerError.rejected("SOCKS5Dialer 在链式自检里是编译桩")))
    }
}

final class HTTPProxyDialer: ProxyDialer {
    static var types: [String] { ["http"] }
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool { false }
    init(name: String, config: [String: String],
         maps: [String: [String: String]]) {}
    func connect(host: String, port: UInt16, queue: DispatchQueue,
                 completion: @escaping @Sendable
                 (Result<ProxyStream, Error>) -> Void) {
        completion(.failure(DialerError.rejected("HTTPProxyDialer 在链式自检里是编译桩")))
    }
}

final class AnyTLSDialer: ProxyDialer {
    static var types: [String] { ["anytls"] }
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool { false }
    init(name: String, config: [String: String],
         maps: [String: [String: String]]) {}
    func connect(host: String, port: UInt16, queue: DispatchQueue,
                 completion: @escaping @Sendable
                 (Result<ProxyStream, Error>) -> Void) {
        completion(.failure(DialerError.rejected("AnyTLSDialer 在链式自检里是编译桩")))
    }
}

final class TUICDialer: ProxyDialer {
    static var types: [String] { ["tuic"] }
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool { false }
    init(name: String, config: [String: String],
         maps: [String: [String: String]]) {}
    func connect(host: String, port: UInt16, queue: DispatchQueue,
                 completion: @escaping @Sendable
                 (Result<ProxyStream, Error>) -> Void) {
        completion(.failure(DialerError.rejected("TUICDialer 在链式自检里是编译桩")))
    }
}

final class Hysteria2Dialer: ProxyDialer {
    static var types: [String] { ["hysteria2", "hy2"] }
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool { false }
    init(name: String, config: [String: String],
         maps: [String: [String: String]]) {}
    func connect(host: String, port: UInt16, queue: DispatchQueue,
                 completion: @escaping @Sendable
                 (Result<ProxyStream, Error>) -> Void) {
        completion(.failure(DialerError.rejected("Hysteria2Dialer 在链式自检里是编译桩")))
    }
}

final class Hysteria1Dialer: ProxyDialer {
    static var types: [String] { ["hysteria"] }
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool { false }
    init(name: String, config: [String: String],
         maps: [String: [String: String]]) {}
    func connect(host: String, port: UInt16, queue: DispatchQueue,
                 completion: @escaping @Sendable
                 (Result<ProxyStream, Error>) -> Void) {
        completion(.failure(DialerError.rejected("Hysteria1Dialer 在链式自检里是编译桩")))
    }
}

final class SnellDialer: ProxyDialer {
    static var types: [String] { ["snell"] }
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool { false }
    init(name: String, config: [String: String],
         maps: [String: [String: String]]) {}
    func connect(host: String, port: UInt16, queue: DispatchQueue,
                 completion: @escaping @Sendable
                 (Result<ProxyStream, Error>) -> Void) {
        completion(.failure(DialerError.rejected("SnellDialer 在链式自检里是编译桩")))
    }
}

final class SDPDialer: ProxyDialer {
    static var types: [String] { ["sdp"] }
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool { false }
    init(name: String, config: [String: String],
         maps: [String: [String: String]]) {}
    func connect(host: String, port: UInt16, queue: DispatchQueue,
                 completion: @escaping @Sendable
                 (Result<ProxyStream, Error>) -> Void) {
        completion(.failure(DialerError.rejected("SDPDialer 在链式自检里是编译桩")))
    }
}

final class SudokuDialer: ProxyDialer {
    static var types: [String] { ["sudoku"] }
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool { false }
    init(name: String, config: [String: String],
         maps: [String: [String: String]]) {}
    func connect(host: String, port: UInt16, queue: DispatchQueue,
                 completion: @escaping @Sendable
                 (Result<ProxyStream, Error>) -> Void) {
        completion(.failure(DialerError.rejected("SudokuDialer 在链式自检里是编译桩")))
    }
}

final class MieruDialer: ProxyDialer {
    static var types: [String] { ["mieru"] }
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool { false }
    init(name: String, config: [String: String],
         maps: [String: [String: String]]) {}
    func connect(host: String, port: UInt16, queue: DispatchQueue,
                 completion: @escaping @Sendable
                 (Result<ProxyStream, Error>) -> Void) {
        completion(.failure(DialerError.rejected("MieruDialer 在链式自检里是编译桩")))
    }
}

final class ShadowQUICDialer: ProxyDialer {
    static var types: [String] { ["shadowquic"] }
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool { false }
    init(name: String, config: [String: String],
         maps: [String: [String: String]]) {}
    func connect(host: String, port: UInt16, queue: DispatchQueue,
                 completion: @escaping @Sendable
                 (Result<ProxyStream, Error>) -> Void) {
        completion(.failure(DialerError.rejected("ShadowQUICDialer 在链式自检里是编译桩")))
    }
}

final class MASQUEDialer: ProxyDialer {
    static var types: [String] { ["masque"] }
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool { false }
    init(name: String, config: [String: String],
         maps: [String: [String: String]]) {}
    func connect(host: String, port: UInt16, queue: DispatchQueue,
                 completion: @escaping @Sendable
                 (Result<ProxyStream, Error>) -> Void) {
        completion(.failure(DialerError.rejected("MASQUEDialer 在链式自检里是编译桩")))
    }
}

final class SSHDialer: ProxyDialer {
    static var types: [String] { ["ssh"] }
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool { false }
    init(name: String, config: [String: String],
         maps: [String: [String: String]]) {}
    func connect(host: String, port: UInt16, queue: DispatchQueue,
                 completion: @escaping @Sendable
                 (Result<ProxyStream, Error>) -> Void) {
        completion(.failure(DialerError.rejected("SSHDialer 在链式自检里是编译桩")))
    }
}

final class GostRelayDialer: ProxyDialer {
    static var types: [String] { ["gost-relay"] }
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool { false }
    init(name: String, config: [String: String],
         maps: [String: [String: String]]) {}
    func connect(host: String, port: UInt16, queue: DispatchQueue,
                 completion: @escaping @Sendable
                 (Result<ProxyStream, Error>) -> Void) {
        completion(.failure(DialerError.rejected("GostRelayDialer 在链式自检里是编译桩")))
    }
}

final class TrustTunnelDialer: ProxyDialer {
    static var types: [String] { ["trusttunnel"] }
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool { false }
    init(name: String, config: [String: String],
         maps: [String: [String: String]]) {}
    func connect(host: String, port: UInt16, queue: DispatchQueue,
                 completion: @escaping @Sendable
                 (Result<ProxyStream, Error>) -> Void) {
        completion(.failure(DialerError.rejected("TrustTunnelDialer 在链式自检里是编译桩")))
    }
}
