import Foundation
import Network

/// 自检用的最小桩：SDPDialer.swift 同时包含 SDP 与 sudoku/mieru 两套实现，
/// 编译它需要 SDP 侧的几个符号。自检不会构造 SDPDialer，桩只满足类型检查。
protocol ProxyDialer: AnyObject {
    static var types: [String] { get }
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool
    init(name: String, config: [String: String], maps: [String: [String: String]])
    func connect(host: String, port: UInt16, queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void)
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport?
}

extension ProxyDialer {
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool { true }
    static func unsupportedTLSModifier(_ config: [String: String],
                                       type: String) -> String? {
        for key in ["client-fingerprint", "fingerprint"] {
            let value = (config[key] ?? "").trimmingCharacters(in: .whitespaces)
            guard !value.isEmpty else { continue }
            return "\(type) 尚未实现 \(key)（不能静默忽略）"
        }
        return nil
    }
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? { nil }
}

struct Rule {
    var pattern: String
    var resid: String
    var ports: String
}

final class RuleStore {
    /// `shared` 单例是真实实现的一部分（企业资源表迁入 NE 后 SDPDialer 直接
    /// 引用它）。桩必须跟上这个接口，否则编译 SDPDialer.swift 会因为
    /// `type 'RuleStore' has no member 'shared'` 失败。
    static let shared = RuleStore()
    func replacePolicy(_ rules: [Rule]) {}
    func resid(host: String, port: UInt16) -> String { "" }
}

enum SharedStore {
    static func readConfig() -> [String: Any]? { nil }
}

enum SharedToken {
    static func read() -> String? { nil }
}

final class Tunnel {
    let conn: NWConnection

    init() {
        conn = NWConnection(host: "127.0.0.1", port: 1, using: .tcp)
    }

    func send(_ data: Data) async throws {}
    func receive(max: Int = 65536) async throws -> Data? { nil }
    func cancel() {}
}

enum Gateway {
    static func dial(gateway: String, serverName: String, token: String,
                     host: String, port: UInt16, resid: String,
                     verifyTLS: Bool = false, timeout: TimeInterval = 12) async throws -> Tunnel {
        Tunnel()
    }
}
