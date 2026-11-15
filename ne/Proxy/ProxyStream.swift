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
///
/// 实现都是 `@unchecked Sendable`（内部用队列串行），所以协议本身也标 Sendable：
/// 传输封装（ws/grpc）会把它带进 `@Sendable` 回调里。
protocol ProxyStream: AnyObject, Sendable {
    func send(_ data: Data, completion: @escaping (Error?) -> Void)
    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void)
    /// 关闭写侧（对端收到 EOF），读侧仍然可用。
    func finishSend()
    func cancel()
    /// 连接层自己的失败（没有 pending receive 时也能通知到转发层）。
    var onFailure: ((Error) -> Void)? { get set }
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

/// 只让第一次调用生效（跨线程）
final class OnceFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var fired = false
    func fire() -> Bool {
        lock.lock(); defer { lock.unlock() }
        if fired { return false }
        fired = true
        return true
    }
}
