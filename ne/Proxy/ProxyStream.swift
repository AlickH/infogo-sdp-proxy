import Foundation
import Network

/// 拨号得到的字节流。
///
/// 简单协议（socks5 / http / trojan）就是一条 NWConnection；多路复用协议
/// （anytls，将来 vmess / vless）要在连接里做帧封装，对转发层暴露的仍然是
/// 「按字节收发 + 半关闭」。
///
/// 约定：
/// - `send` 由调用方串行调用，帧必须按调用顺序发出（NWConnection 本身保序）。
/// - 同时只有一个 `receive` 在途。
/// - `receive` 的 isDone 表示对端不会再发数据（半关闭），不是「整条连接已废」。
protocol ProxyStream: AnyObject {
    func send(_ data: Data, completion: @escaping (Error?) -> Void)
    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void)
    /// 关闭写侧（对端收到 EOF），读侧仍然可用。
    func finishSend()
    func cancel()
    /// 连接层自己的失败（没有 pending receive 时也能通知到转发层）。
    var onFailure: ((Error) -> Void)? { get set }
}

/// 原生代理拨号器。
///
/// 与 Go 侧（mihomo adapter）并存：策略名查到有原生实现就走这里，没有就走 Go。
/// 每个协议一个文件，新增协议不需要改调用方。
///
/// **为什么是 NWConnection 而不是裸 socket**：TLS 类的协议（trojan/anytls）
/// 必须用系统的 TLS 实现，而 `Network.framework` 的 TLS 只能挂在 NWConnection 上。
/// 纯 TCP 的协议（socks5/http）用它也没有额外成本。
protocol ProxyDialer: AnyObject {
    /// 该实现负责的 Clash 类型名（小写）
    static var types: [String] { get }

    /// 原生实现是否覆盖这个节点的配置。
    ///
    /// 返回 false 时该节点继续走 Go——这不是兜底，而是「这个变体还没迁移」
    /// （例如 trojan 的 network: ws）。用不支持的配置去拨号只会失败得更晚。
    /// maps 放嵌套选项（reality-opts / ws-opts / grpc-opts）。
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool

    init(name: String, config: [String: String], maps: [String: [String: String]])

    /// 通过代理连接到 host:port。回调在传入的 queue 上。
    ///
    /// host 优先传域名而不是 IP：交给代理去解析，才能拿到就近节点，
    /// 也让代理端能按域名做策略（与 Go 侧的处理一致）。
    func connect(host: String, port: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void)

    /// 可选：为 UDP flow 提供 transport（Trojan 的 UDP associate 等）。
    /// 默认没有；有 UDP 的协议在自己的文件里实现。
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport?
}

extension ProxyDialer {
    static func supports(config: [String: String],
                          maps: [String: [String: String]]) -> Bool { true }

    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? { nil }
}

enum DialerError: LocalizedError {
    case badConfig(String)
    case transport(String)
    case rejected(String)

    var errorDescription: String? {
        switch self {
        case .badConfig(let s): return "配置无效：\(s)"
        case .transport(let s): return "连接失败：\(s)"
        case .rejected(let s): return "代理拒绝：\(s)"
        }
    }
}

extension Dictionary where Key == String, Value == String {
    /// 配置里的布尔值。界面的开关只写 "true" 或留空（见 ProxyEditSheet）。
    func bool(_ key: String) -> Bool {
        ["true", "1", "yes"].contains((self[key] ?? "").lowercased())
    }
}
