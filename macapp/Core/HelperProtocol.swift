import Foundation

/// UI 与后台 helper 之间的通信协议（Unix domain socket + 单行 JSON）。
///
/// 为什么要拆 helper：Apple 的 NE 配置归属于「创建它的 App」，且 UI 进程
/// 每次重新附着配置都会让 neagent 重建扩展会话。把会话交给常驻 helper 后，
/// UI 反复启停只是换客户端，隧道完全不动。
enum HelperProtocol {
    static let label = "com.alick.sdp-proxy.helper"

    /// socket 放共享目录：App Group 容器是沙箱专属路径，
    /// 非沙箱的 helper 写进去会拿到 EPERM（实测 errno=1）。
    static let socketPath = "/Users/Shared/SDPProxy/helper.sock"

    struct Request: Codable {
        enum Command: String, Codable { case status, connect, disconnect, applyFeatures, ping, purge }
        var command: Command
        var payload: [String: AnyCodable]?

        init(command: Command, payload: [String: Any]? = nil) {
            self.command = command
            self.payload = payload?.mapValues(AnyCodable.init)
        }
    }

    struct Response: Codable {
        var ok: Bool
        var error: String?
        var connected: Bool?
        var statusText: String?
        var rawStatus: Int?
        var detail: String?
    }

    static func encode<T: Encodable>(_ value: T) -> Data? {
        guard var data = try? JSONEncoder().encode(value) else { return nil }
        data.append(0x0A)   // 按行分帧
        return data
    }
    static func decodeRequest(_ data: Data) -> Request? {
        try? JSONDecoder().decode(Request.self, from: data)
    }
    static func decodeResponse(_ data: Data) -> Response? {
        try? JSONDecoder().decode(Response.self, from: data)
    }
}

/// 让异构字典参与 Codable（providerConfiguration 是多类型嵌套）
struct AnyCodable: Codable {
    let value: Any
    init(_ value: Any) { self.value = value }

    init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if let v = try? c.decode(Bool.self) { value = v }
        else if let v = try? c.decode(Int.self) { value = v }
        else if let v = try? c.decode(Double.self) { value = v }
        else if let v = try? c.decode(String.self) { value = v }
        else if let v = try? c.decode([AnyCodable].self) { value = v.map(\.value) }
        else if let v = try? c.decode([String: AnyCodable].self) { value = v.mapValues(\.value) }
        else { value = NSNull() }
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        switch value {
        case let v as Bool: try c.encode(v)
        case let v as Int: try c.encode(v)
        case let v as Double: try c.encode(v)
        case let v as String: try c.encode(v)
        case let v as [Any]: try c.encode(v.map(AnyCodable.init))
        case let v as [String: Any]: try c.encode(v.mapValues(AnyCodable.init))
        default: try c.encodeNil()
        }
    }
}

extension Notification.Name {
    static let mergedVPNStatusChanged = Notification.Name("sdp.mergedVPNStatusChanged")
}
