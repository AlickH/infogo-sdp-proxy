import Foundation

public struct ResourceEntry: Codable, Sendable {
    public var domain: String
    public var resid: String
    public var ports: String?

    public init(domain: String, resid: String, ports: String? = nil) {
        self.domain = domain
        self.resid = resid
        self.ports = ports
    }
}

public struct SDPConfig: Codable, Sendable {
    public var gateway: String
    public var serverName: String
    public var serverBase: String
    public var deviceID: String
    public var token: String?
    public var tokenTimestamp: Int64?
    public var listen: String
    public var httpListen: String
    public var uiListen: String
    public var resources: [ResourceEntry]?
    public var learnedResources: [String: String]?
    public var directDomains: [String]?

    public init(
        gateway: String,
        serverName: String,
        serverBase: String,
        deviceID: String,
        token: String? = nil,
        tokenTimestamp: Int64? = nil,
        listen: String,
        httpListen: String,
        uiListen: String,
        resources: [ResourceEntry]? = nil,
        learnedResources: [String: String]? = nil,
        directDomains: [String]? = nil
    ) {
        self.gateway = gateway
        self.serverName = serverName
        self.serverBase = serverBase
        self.deviceID = deviceID
        self.token = token
        self.tokenTimestamp = tokenTimestamp
        self.listen = listen
        self.httpListen = httpListen
        self.uiListen = uiListen
        self.resources = resources
        self.learnedResources = learnedResources
        self.directDomains = directDomains
    }

    public enum CodingKeys: String, CodingKey {
        case gateway
        case serverName = "server_name"
        case serverBase = "server_base"
        case deviceID = "device_id"
        case token
        case tokenTimestamp = "token_timestamp"
        case listen
        case httpListen = "http_listen"
        case uiListen = "ui_listen"
        case resources
        case learnedResources = "learned_resources"
        case directDomains = "direct_domains"
    }

    /// 配置文件位于 App Group 容器内（沙箱下唯一可写位置）
    public static var defaultPath: String { SharedStore.configPath }

    public static func load(path: String = SDPConfig.defaultPath) throws -> SDPConfig {
        let data = try Data(contentsOf: URL(fileURLWithPath: path))
        return try JSONDecoder().decode(SDPConfig.self, from: data)
    }

    public func save(path: String = SDPConfig.defaultPath) throws {
        let enc = JSONEncoder()
        enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        try enc.encode(self).write(to: URL(fileURLWithPath: path), options: .atomic)
    }

    /// 解析 listen 形式 "127.0.0.1:11095"
    public static func splitHostPort(_ s: String) -> (String, UInt16) {
        let parts = s.split(separator: ":")
        if parts.count == 2, let p = UInt16(parts[1]) {
            return (String(parts[0]), p)
        }
        return ("127.0.0.1", 0)
    }
}
