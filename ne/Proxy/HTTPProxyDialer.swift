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
    /// 节点级 mihomo 网络选项（interface-name / ip-version）；空 = 现行为。
    private let net: NetOptions
    /// 网络选项解析失败的明确原因；有值时建连必须直接失败。
    private let netError: String?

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
        if let netError = NetOptions.parse(config: config).error { return netError }
        if tls.configError != nil { return tls.configError }
        let useTLS = config["type"] == "https" || config.bool("tls")
        if tls.needsBoringTLS && !useTLS { return "TLS 修饰器（明文 http 代理没有 TLS）" }
        if UnsupportedSmux.isEnabled(maps: maps) { return "smux" }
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
        let parsed = NetOptions.parse(config: config)
        self.net = parsed.options
        self.netError = parsed.error
    }

    func connect(host: String, port targetPort: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        if let smuxErr = UnsupportedSmux.error(maps: maps,
                                               protocolName: config["type"] ?? "http") {
            completion(.failure(DialerError.badConfig(smuxErr)))
            return
        }
        guard !server.isEmpty, port > 0 else {
            completion(.failure(DialerError.badConfig("http 代理需要 server 与 port")))
            return
        }
        if let netError {
            completion(.failure(DialerError.badConfig("http 代理网络选项无效：\(netError)")))
            return
        }
        let useTLS = config["type"] == "https" || config.bool("tls")
        let tls = useTLS ? ProxyTLS.from(config: config, server: server,
                                         maps: maps) : nil
        ProxyTransport.connectStream(server: server, port: port, tls: tls,
                                     net: net, queue: queue) { result in
            switch result {
            case .failure(let e):
                completion(.failure(e))
            case .success(let stream):
                // 这是本节点自己的底层连接，网络选项已经在上面的
                // connectStream 里生效；不能在流上重复走 connectOver 的
                // 「链式拨号不支持网络选项」检查。
                self.performConnect(base: stream, host: host,
                                    port: targetPort, completion: completion)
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
        if let netError {
            base.cancel()
            completion(.failure(DialerError.badConfig("http 代理网络选项无效：\(netError)")))
            return
        }
        if net.hasOptions {
            base.cancel()
            completion(.failure(DialerError.badConfig(
                "http 代理链式拨号无法应用网络选项（interface-name/ip-version）："
                + "底层连接由链式前置拨号器建立，明确拒绝而不是静默忽略")))
            return
        }
        performConnect(base: base, host: host, port: targetPort,
                       completion: completion)
    }

    /// 在已有字节流上发 CONNECT 并读响应。`connect` 与 `connectOver` 共用：
    /// 前者用的是本节点自己刚建好（网络选项已生效）的流，后者是链式前置的流。
    private func performConnect(base: ProxyStream, host: String, port targetPort: UInt16,
                                completion: @escaping @Sendable
                                (Result<ProxyStream, Error>) -> Void) {
        guard Self.isValidTargetHost(host) else {
            base.cancel()
            completion(.failure(DialerError.badConfig("HTTP CONNECT 目标主机名非法")))
            return
        }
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
                        base.cancel()
                        completion(.failure(e))
                    case .success(let (head, leftover)):
                        guard let status = Self.statusCode(of: head) else {
                            base.cancel()
                            completion(.failure(DialerError.transport("不是 HTTP 响应")))
                            return
                        }
                        guard (200...299).contains(status) else {
                            Diag.log("chain", "HTTP CONNECT status \(status)")
                            base.cancel()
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
            base.cancel()
            completion(.failure(err))
        }
    }

    /// CONNECT 请求的线上字节。
    ///
    /// 默认头与 mihomo 一致；`headers` 里同名的头覆盖默认值（大小写不敏感，
    /// 避免出现两个 Host）。Basic 认证最后加，且覆盖 `headers` 中已有的
    /// `Proxy-Authorization`（大小写不敏感）——认证头由 username/password 唯一决定。
    static func connectRequest(authority: String, username: String, password: String,
                               headers: [(key: String, value: String)]) -> Data {
        var ordered: [(key: String, value: String)] = [
            (key: "Host", value: authority),
            (key: "User-Agent", value: "Go-http-client/1.1"),
            (key: "Proxy-Connection", value: "Keep-Alive"),
        ]
        for header in headers {
            guard isValidHeaderField(key: header.key, value: header.value) else { continue }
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
            let authHeader = (key: "Proxy-Authorization", value: "Basic \(token)")
            if let i = ordered.firstIndex(where: {
                $0.key.caseInsensitiveCompare("Proxy-Authorization") == .orderedSame
            }) {
                ordered[i] = authHeader
            } else {
                ordered.append(authHeader)
            }
        }
        var request = "CONNECT \(authority) HTTP/1.1\r\n"
        for header in ordered {
            request += "\(header.key): \(header.value)\r\n"
        }
        request += "\r\n"
        return Data(request.utf8)
    }

    static func isValidTargetHost(_ host: String) -> Bool {
        !host.isEmpty && !host.utf8.contains(where: { $0 < 0x21 || $0 == 0x7f })
    }

    static func isValidHeaderField(key: String, value: String) -> Bool {
        !key.isEmpty
            && !key.utf8.contains(where: { $0 <= 0x20 || $0 == 0x7f || $0 == 0x3a })
            && !value.utf8.contains(where: { $0 == 0x0d || $0 == 0x0a || $0 == 0x00 })
    }

    /// IPv6 目标必须加方括号，否则 authority 解析会错。
    static func authority(host: String, port: UInt16) -> String {
        let clean = (host.hasPrefix("[") && host.hasSuffix("]"))
            ? String(host.dropFirst().dropLast())
            : host
        return clean.contains(":") ? "[\(clean)]:\(port)" : "\(clean):\(port)"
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
