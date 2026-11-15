import Foundation
import Tsbridge
import Network

/// SDP 原生拨号器：直接和 SDP 网关建 TLS + SOCKS5 + auth + CONNECT 流。
///
/// 这是把 SDP 当成普通 stream 节点，而不是再用 hev/L3 的 SDPEngine：
/// 一个进程只能跑一份 hev（lwIP），SDPEngine 和流式引擎同时起会失败。
final class SDPDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["sdp"] }

    private let gateway: String
    private let serverName: String
    private let token: String
    private let store = RuleStore()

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


/// 用 Go 侧统一代理桥（mihomo adapter）承载的协议。
///
/// WG/TS 的节点字段是 App 自己的写法，这里映射成 Clash/mihomo 的字段名，
/// 再交给 `TsbridgeProxyNew`。和原生 dialer 一样注册进 `DialerRegistry`，
/// 因此 `DialerRegistry.probe` 也能直接覆盖它们。
final class GoProxyDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["wireguard", "tailscale"] }

    private let handle: Int32

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        let type = (config["type"] ?? "wireguard").lowercased()
        let mapped = Self.mapping(type: type, config: config)
        let json = StreamProxyEngine.makeJSON(type: type, config: mapped, maps: maps)
        var h: Int32 = -1
        var err: NSError?
        _ = TsbridgeProxyNew(json, &h, &err)
        handle = h
        if h <= 0 {
            Diag.log("proxy", "GoProxy \(name) 创建失败: \(err?.localizedDescription ?? type)")
        }
    }

    static func supports(config: [String: String],
                         maps: [String: [String: String]] = [:]) -> Bool {
        let t = (config["type"] ?? "").lowercased()
        return t == "wireguard" || t == "tailscale"
    }

    func connect(host: String, port: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard handle > 0 else {
            completion(.failure(DialerError.badConfig("go proxy 未创建")))
            return
        }
        let conn = TsbridgeProxyDial(handle, host, Int32(port), 8000)
        guard conn > 0 else {
            completion(.failure(DialerError.transport("dial \(host):\(port) 失败")))
            return
        }
        completion(.success(GoConnStream(handle: conn, queue: queue)))
    }

    deinit {
        if handle > 0 { TsbridgeProxyClose(handle) }
    }

    /// App 字段 → mihomo 字段
    private static func mapping(type: String, config: [String: String]) -> [String: String] {
        var out = config
        out.removeValue(forKey: "type")
        if type == "wireguard" {
            if let v = config["privateKey"] { out["private-key"] = v }
            if let v = config["peerPublicKey"] { out["public-key"] = v }
            if let v = config["allowedIPs"] { out["allowed-ips"] = v }
            if let v = config["address"] { out["ip"] = v }
            if let v = config["keepalive"] { out["persistent-keepalive"] = v }
            if let ep = config["endpoint"], !ep.isEmpty {
                let parts = ep.split(separator: ":")
                if parts.count == 2 {
                    out["server"] = String(parts[0])
                    out["port"] = String(parts[1])
                }
            }
        } else if type == "tailscale" {
            if let v = config["authKey"] { out["auth-key"] = v }
            if let v = config["controlURL"] { out["control-url"] = v }
        }
        return out
    }
}

/// mihomo 连接句柄 → ProxyStream
final class GoConnStream: ProxyStream, @unchecked Sendable {
    private let handle: Int32
    private let queue: DispatchQueue
    var onFailure: ((Error) -> Void)?

    init(handle: Int32, queue: DispatchQueue) {
        self.handle = handle
        self.queue = queue
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        nonisolated(unsafe) let cb = completion
        let h = handle
        let q = queue
        q.async {
            let n = TsbridgeConnWrite(h, data)
            cb(n < 0 ? DialerError.transport("write 失败") : nil)
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        nonisolated(unsafe) let cb = completion
        let h = handle
        let q = queue
        q.async {
            guard let d = TsbridgeConnRead(h, Int32(maximumLength)) else {
                cb(nil, true, nil)
                return
            }
            cb(d, false, nil)
        }
    }

    func finishSend() {}

    func cancel() {
        TsbridgeConnClose(handle)
    }
}
