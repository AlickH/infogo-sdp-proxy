import Foundation
import FlameShared
import CryptoKit
import Network

/// SDP 原生拨号器：直接和 SDP 网关建 TLS + SOCKS5 + auth + CONNECT 流。
///
/// 这是把 SDP 当成普通 stream 节点，而不是旧的 hev/L3 形态：
/// 一个进程只能跑一份 hev（lwIP），再起一套 L3 路径会和流式引擎冲突。
final class SDPDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["sdp"] }

    private let gateway: String
    private let serverName: String
    private let token: String
    private let store = RuleStore.shared

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        let runtime = (SharedStore.readConfig()?["sdp"] as? [String: Any]) ?? [:]
        let gateways = (runtime["gateways"] as? [String]) ?? []
        let configured = (config["gateway"] ?? "").trimmingCharacters(in: .whitespaces)
        self.gateway = configured.isEmpty ? (gateways.first ?? "") : configured
        self.serverName = config["serverName"]
            ?? (runtime["serverName"] as? String)
            ?? "sdp.cscec5b.com.cn"
        self.token = config["token"] ?? (runtime["token"] as? String) ?? ""
        if let arr = runtime["rules"] as? [[String: Any]] {
            let parsed = arr.compactMap { d -> Rule? in
                func text(_ v: Any?) -> String {
                    if let s = v as? String { return s }
                    if let n = v as? NSNumber { return n.stringValue }
                    return ""
                }
                let p = text(d["pattern"])
                let resid = text(d["resid"])
                guard !p.isEmpty, !resid.isEmpty else { return nil }
                return Rule(pattern: p, resid: resid, ports: text(d["ports"]))
            }
            store.replacePolicy(parsed)
            SDPDialerLog.log("sdp rules=\(parsed.count)")
        }
    }

    static func supports(config: [String: String],
                         maps: [String: [String: String]] = [:]) -> Bool {
        !(config["token"] ?? "").isEmpty || (SharedStore.readConfig()?["sdp"] as? [String: Any]) != nil
    }

    func connect(host: String, port: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        Task {
            do {
                let resid = store.resid(host: host, port: port)
                let liveToken = SharedToken.read() ?? token
                guard !gateway.isEmpty, !liveToken.isEmpty, !resid.isEmpty else {
                    throw DialerError.badConfig("sdp 无可用路由 resid=\(resid)")
                }
                let tunnel = try await Gateway.dial(
                    gateway: gateway, serverName: serverName,
                    token: liveToken, host: host, port: port, resid: resid)
                SDPDialerLog.log("sdp tunnel ok \(host):\(port) resid=\(resid)")
                let stream = SDPTunnelStream(tunnel: tunnel, queue: queue)
                queue.async { completion(.success(stream)) }
            } catch {
                SDPDialerLog.log("sdp fail \(host):\(port) err=\(error)")
                queue.async { completion(.failure(DialerError.transport("sdp: \(error)"))) }
            }
        }
    }
}

enum SDPDialerLog {
    static func log(_ s: String) { Diag.log("sdp", s) }
}

/// 把 Gateway.dial 得到的 Tunnel 适配成 ProxyStream。
final class SDPTunnelStream: ProxyStream, @unchecked Sendable {
    private let tunnel: Tunnel
    private let queue: DispatchQueue
    var onFailure: ((Error) -> Void)?

    init(tunnel: Tunnel, queue: DispatchQueue) {
        self.tunnel = tunnel
        self.queue = queue
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        nonisolated(unsafe) let cb = completion
        let tunnel = self.tunnel
        let queue = self.queue
        Task {
            do {
                try await tunnel.send(data)
                queue.async { cb(nil) }
            } catch {
                queue.async { cb(error) }
            }
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        nonisolated(unsafe) let cb = completion
        let tunnel = self.tunnel
        let queue = self.queue
        Task {
            do {
                let data = try await tunnel.receive(max: maximumLength)
                queue.async { cb(data, data == nil, nil) }
            } catch {
                queue.async { cb(nil, true, error) }
            }
        }
    }

    func finishSend() {
        nonisolated(unsafe) let conn = tunnel.conn
        conn.send(content: Data(), isComplete: true,
                  completion: .contentProcessed { _ in })
    }

    func cancel() {
        tunnel.cancel()
    }
}

