import Foundation
import Network

/// HTTP / HTTPS 代理（RFC 7231 CONNECT 方法）。
///
/// `http` 是明文 HTTP 代理，`https` 是「TLS 到代理」再 CONNECT——Clash 里
/// 由 `tls: true` 区分，界面上是两个独立类型。
///
/// 认证：Basic（RFC 7617）。与 mihomo 一致，用户名与密码**都填了**才发；
/// 只填一个不发认证头（发了也过不了，不如让代理明确回 407）。
///
/// 自定义请求头：节点顶层 `headers`（mihomo `HttpOption.Headers`），
/// 覆盖同名的默认头（Host / User-Agent / Proxy-Connection）。默认头与
/// mihomo 的出站完全一致：`Host`、`User-Agent: Go-http-client/1.1`、
/// `Proxy-Connection: Keep-Alive`。
///
/// 为什么只有 CONNECT、没有「绝对 URI 明文转发」：mihomo v1.19.34 的
/// HTTP 出站同样只发 CONNECT（`adapter/outbound/http.go` 的
/// `shakeHandContext`），没有改写应用层请求行的路径。本项目在这一层
/// 与 mihomo 对齐；「代理连接本身是否是明文 HTTP」由 `type: http`
/// 与 `type: https` 区分。
///
/// TLS 修饰器：`https` 代理上支持 mTLS（`certificate`/`private-key`）、
/// 证书 pinning（`fingerprint`）、`name-cert-verify` 与 ECH（`ech-opts`），
/// 走 BoringTLSStream；明文 `http` 代理上配这些是配置错误，明确拒绝。
/// REALITY/ShadowTLS/Restls/JLS/TLSMirror、`mux` 仍未实现，同样明确拒绝：
/// 静默忽略会让节点按系统 TLS 连接，握手与用户配置不符。
final class HTTPProxyDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["http", "https"] }

    private let name: String
    private let server: String
    private let port: UInt16
    private let username: String
    private let password: String
    private let config: [String: String]
    private let maps: [String: [String: String]]
    /// 自定义 CONNECT 头，按 key 排序——线上字节稳定，E2E 可逐字节断言。
    private let headers: [(key: String, value: String)]

    /// 当前实现没覆盖的能力。字段一旦出现，节点就不是「纯 CONNECT HTTP 代理」，
    /// 必须拒绝，不能静默退回系统 TLS。
    static func unsupportedFeature(config: [String: String],
                                   maps: [String: [String: String]]) -> String? {
        let mapKeys = ["reality-opts", "shadow-tls-opts", "restls-opts",
                       "jls-opts", "tlsmirror-opts"]
        for key in mapKeys where !(maps[key] ?? [:]).isEmpty { return key }
        if config.bool("reality") || config.bool("shadow-tls")
            || config.bool("restls") || config.bool("jls")
            || config.bool("tlsmirror") {
            return "TLS 修饰器"
        }
        if config.bool("mux") || !(maps["mux"] ?? [:]).isEmpty { return "mux" }
        // 通用 TLS 修饰器：https 上由 BoringTLSStream 实现；明文 http 上
        // 没有 TLS 可修饰，配了就是配置错误，明确拒绝而不是悄悄忽略。
        let tls = ProxyTLS.from(config: config, server: config["server"] ?? "",
                                maps: maps)
        if tls.configError != nil { return tls.configError }
        let useTLS = config["type"] == "https" || config.bool("tls")
        if tls.needsBoringTLS && !useTLS { return "TLS 修饰器（明文 http 代理没有 TLS）" }
        return nil
    }

    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool {
        unsupportedFeature(config: config, maps: maps) == nil
    }

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        self.name = name
        self.config = config
        self.maps = maps
        self.server = config["server"] ?? ""
        self.port = UInt16(config["port"] ?? "") ?? 0
        self.username = config["username"] ?? ""
        self.password = config["password"] ?? ""
        self.headers = (maps["headers"] ?? [:])
            .map { (key: $0.key, value: $0.value) }
            .sorted { $0.key < $1.key }
    }

    func connect(host: String, port targetPort: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard !server.isEmpty, port > 0 else {
            completion(.failure(DialerError.badConfig("http 代理需要 server 与 port")))
            return
        }
        let useTLS = config["type"] == "https" || config.bool("tls")
        let tls = useTLS ? ProxyTLS.from(config: config, server: server,
                                         maps: maps) : nil
        ProxyTransport.connectStream(server: server, port: port, tls: tls,
                                     queue: queue) { result in
            switch result {
            case .failure(let e):
                completion(.failure(e))
            case .success(let stream):
                self.connectOver(base: stream, host: host,
                                 port: targetPort, queue: queue, completion: completion)
            }
        }
    }

    var upstreamServer: (host: String, port: UInt16)? { (server, port) }

    /// 只有明文 http 代理能在已有流上直接 CONNECT；https 变体还需要先对
    /// 流做一次 TLS 才能发 CONNECT，当前 connectOver 没做，必须明确拒绝。
    var supportsChaining: Bool {
        !(config["type"] == "https" || config.bool("tls"))
    }

    func connectOver(base: ProxyStream, host: String, port targetPort: UInt16,
                     queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        let authority = Self.authority(host: host, port: targetPort)
        let request = Self.connectRequest(authority: authority,
                                          username: username, password: password,
                                          headers: headers)
        Diag.log("chain", "HTTP connectOver target=\(authority) type=\(config["type"] ?? "http")")
        base.send(request) { err in
            guard let err else {
                ProxyStreamIO.readUntil(base, marker: Data("\r\n\r\n".utf8),
                                        limit: 32 * 1024) { result in
                    switch result {
                    case .failure(let e):
                        completion(.failure(e))
                    case .success(let (head, leftover)):
                        guard let status = Self.statusCode(of: head) else {
                            completion(.failure(DialerError.transport("不是 HTTP 响应")))
                            return
                        }
                        guard (200...299).contains(status) else {
                            Diag.log("chain", "HTTP CONNECT status \(status)")
                            if status == 407 {
                                completion(.failure(DialerError.rejected("代理要求认证（407）")))
                            } else {
                                completion(.failure(DialerError.rejected("CONNECT 返回 \(status)")))
                            }
                            return
                        }
                        Diag.log("chain", "HTTP connectOver ok")
                        // CONNECT 成功后目标端可能已经发了数据（服务端先说话），
                        // 这些字节要原样交给上层，不能丢。
                        if leftover.isEmpty {
                            completion(.success(base))
                        } else {
                            completion(.success(PrefixedProxyStream(base: base,
                                                                    prefix: leftover)))
                        }
                    }
                }
                return
            }
            Diag.log("chain", "HTTP send request error \(err)")
            completion(.failure(err))
        }
    }

    /// CONNECT 请求的线上字节。
    ///
    /// 默认头与 mihomo 一致；`headers` 里同名的头覆盖默认值（大小写不敏感，
    /// 避免出现两个 Host）。Basic 认证最后加，且不允许被 `headers` 覆盖——
    /// 认证头由 username/password 唯一决定。
    static func connectRequest(authority: String, username: String, password: String,
                               headers: [(key: String, value: String)]) -> Data {
        var ordered: [(key: String, value: String)] = [
            (key: "Host", value: authority),
            (key: "User-Agent", value: "Go-http-client/1.1"),
            (key: "Proxy-Connection", value: "Keep-Alive"),
        ]
        for header in headers {
            if let i = ordered.firstIndex(where: {
                $0.key.caseInsensitiveCompare(header.key) == .orderedSame
            }) {
                ordered[i] = header
            } else {
                ordered.append(header)
            }
        }
        if !username.isEmpty && !password.isEmpty {
            let token = Data("\(username):\(password)".utf8).base64EncodedString()
            ordered.append((key: "Proxy-Authorization", value: "Basic \(token)"))
        }
        var request = "CONNECT \(authority) HTTP/1.1\r\n"
        for header in ordered {
            request += "\(header.key): \(header.value)\r\n"
        }
        request += "\r\n"
        return Data(request.utf8)
    }

    /// IPv6 目标必须加方括号，否则 authority 解析会错。
    static func authority(host: String, port: UInt16) -> String {
        host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
    }

    /// 从状态行 `HTTP/1.1 200 Connection established` 里取状态码。
    static func statusCode(of head: Data) -> Int? {
        guard let text = String(data: head, encoding: .isoLatin1) else { return nil }
        guard let line = text.components(separatedBy: "\r\n").first else { return nil }
        let parts = line.split(separator: " ")
        guard parts.count >= 2, parts[0].hasPrefix("HTTP/"), let code = Int(parts[1]) else {
            return nil
        }
        return code
    }
}
