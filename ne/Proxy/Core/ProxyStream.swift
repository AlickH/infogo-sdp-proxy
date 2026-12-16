import Foundation
import Network

/// `NWConnection` 的生命周期持有者。
///
/// 失败、超时、取消、重连替换等所有终态都收口到 `close()`：摘掉状态回调后
/// 取消底层连接；`deinit` 兜底，避免异常分支丢弃引用时把连接留在 `CLOSE_WAIT`。
/// `ownsConnection == false` 用于共享底层连接的包装（例如 QUIC 服务端由监听器
/// 持有的路径）：`close()`/`deinit` 只标记本包装关闭，不清状态回调，也不 cancel
/// 底层连接，底层连接由真正的所有者回收。
/// 调用方的状态回调必须弱引用本对象，否则强捕获会让 `deinit` 兜底失效。
final class ManagedNWConnection: @unchecked Sendable {
    let raw: NWConnection
    let ownsConnection: Bool
    private let lock = NSLock()
    private var closed = false

    init(_ raw: NWConnection, ownsConnection: Bool = true) {
        self.raw = raw
        self.ownsConnection = ownsConnection
    }

    convenience init(host: NWEndpoint.Host, port: NWEndpoint.Port, using parameters: NWParameters) {
        self.init(NWConnection(host: host, port: port, using: parameters))
    }

    convenience init(to endpoint: NWEndpoint, using parameters: NWParameters) {
        self.init(NWConnection(to: endpoint, using: parameters))
    }

    convenience init?(from group: NWConnectionGroup) {
        guard let raw = NWConnection(from: group) else { return nil }
        self.init(raw)
    }

    var endpoint: NWEndpoint { raw.endpoint }

    var state: NWConnection.State { raw.state }

    var stateUpdateHandler: (@Sendable (NWConnection.State) -> Void)? {
        get { raw.stateUpdateHandler }
        set {
            lock.lock(); defer { lock.unlock() }
            // close() 已摘掉回调；迟到的设置不得把回调装回已取消的连接。
            if closed { return }
            raw.stateUpdateHandler = newValue
        }
    }

    var isClosed: Bool {
        lock.lock(); defer { lock.unlock() }
        return closed
    }

    func start(queue: DispatchQueue) {
        lock.lock()
        let isClosed = closed
        lock.unlock()
        guard !isClosed else { return }
        raw.start(queue: queue)
    }

    func send(content: Data?,
              contentContext: NWConnection.ContentContext = .defaultMessage,
              isComplete: Bool = true,
              completion: NWConnection.SendCompletion) {
        lock.lock(); let isClosed = closed; lock.unlock()
        if isClosed {
            // 本包装已关闭：不再向底层连接转发（ownsConnection == false 时底层仍存活，
            // 转发会把字节发到所有者已不再期望的路径上），直接以取消错误完成。
            if case .contentProcessed(let callback) = completion {
                callback(.posix(.ECANCELED))
            }
            return
        }
        raw.send(content: content, contentContext: contentContext,
                 isComplete: isComplete, completion: completion)
    }

    func receive(minimumIncompleteLength: Int, maximumLength: Int,
                 completion: @escaping (Data?, NWConnection.ContentContext?, Bool, NWError?) -> Void) {
        lock.lock(); let isClosed = closed; lock.unlock()
        if isClosed {
            completion(nil, nil, true, .posix(.ECANCELED))
            return
        }
        raw.receive(minimumIncompleteLength: minimumIncompleteLength,
                    maximumLength: maximumLength, completion: completion)
    }

    func receiveMessage(completion: @escaping (Data?, NWConnection.ContentContext?, Bool, NWError?) -> Void) {
        lock.lock(); let isClosed = closed; lock.unlock()
        if isClosed {
            completion(nil, nil, true, .posix(.ECANCELED))
            return
        }
        raw.receiveMessage(completion: completion)
    }

    func metadata(definition: NWProtocolDefinition) -> NWProtocolMetadata? {
        raw.metadata(definition: definition)
    }

    func close() {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        if ownsConnection { raw.stateUpdateHandler = nil }
        lock.unlock()
        guard ownsConnection else { return }
        raw.cancel()
    }

    deinit { close() }
}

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

/// 完成回调的「已在目标队列」快速路径。
///
/// 用户态协议栈（Network.framework、TLS 记录层、lwIP 桥、直连 socket）的完成
/// 回调经常已经跑在中继自己的串行队列上；这时再 `queue.async` 只是把工作排到
/// 本队列尾部，顺序不变，却多一次调度。`run` 在目标队列上直接执行，否则才异步投递。
///
/// 所有实例共用一个静态 key，值用队列身份区分；共享队列上重复 setSpecific
/// 是幂等的，不会像每实例一个 key 那样在长生命周期队列上累积键表。
final class CallbackDispatcher: @unchecked Sendable {
    /// 同一个队列会被多条连接共用；如果每条连接各建一个 DispatchSpecificKey
    /// 并在共享队列上 setSpecific，key 会被队列一直持有，连接多了就是持续增长
    /// 的键表。这里所有 dispatcher 共用一个 key，值用队列身份区分。
    private static let queueKey = DispatchSpecificKey<ObjectIdentifier>()
    private let queue: DispatchQueue

    init(queue: DispatchQueue) {
        self.queue = queue
        queue.setSpecific(key: Self.queueKey, value: ObjectIdentifier(queue))
    }

    func run(_ body: @escaping () -> Void) {
        if DispatchQueue.getSpecific(key: Self.queueKey) == ObjectIdentifier(queue) {
            body()
        } else {
            queue.async(execute: body)
        }
    }
}

/// 把「握手阶段多读到的字节」塞回流头的包装。
///
/// 为什么需要：CONNECT / SOCKS5 这类握手是「发请求 → 读到响应头」，
/// 但读响应头时可能一次读到响应头 + 目标端已经发来的数据（SMTP/FTP 这类
/// 服务端先说话的协议尤其常见）。`ProxyStream` 没有 push-back，直接丢掉
/// 这些字节会让上层少读一段、协议解析错位。这里先在本地缓存，`receive`
/// 时优先交出，再落到真实流上。
final class PrefixedProxyStream: ProxyStream, @unchecked Sendable {
    private let base: ProxyStream
    private let lock = NSLock()
    private var prefix: Data
    private var prefixOffset = 0

    init(base: ProxyStream, prefix: Data) {
        self.base = base
        self.prefix = prefix
        base.onFailure = { [weak self] error in
            self?.onFailure?(error)
        }
    }

    var onFailure: ((Error) -> Void)?
    var upstream: ProxyStream { base }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        base.send(data, completion: completion)
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        lock.lock()
        let avail = prefix.count - prefixOffset
        if avail > 0 {
            let maxLen = max(1, maximumLength)
            let chunk: Data
            if prefixOffset == 0 && avail <= maxLen {
                chunk = prefix
                prefix = Data()
            } else {
                let n = min(maxLen, avail)
                let start = prefix.startIndex + prefixOffset
                chunk = Data(prefix[start..<(start + n)])
                prefixOffset += n
                if prefixOffset == prefix.count {
                    prefix = Data()
                    prefixOffset = 0
                }
            }
            lock.unlock()
            completion(chunk, false, nil)
            return
        }
        lock.unlock()
        base.receive(maximumLength: maximumLength, completion: completion)
    }

    func finishSend() { base.finishSend() }
    func cancel() { base.cancel() }
}

/// 非 VLESS 协议尚未接入 SingMux：配置了 `smux.enabled: true` 时在 `supports()` / `connect()`
/// 阶段明确拒绝（遵循 C-6），未配置或 `enabled: false` 放行。
enum UnsupportedSmux {
    static func isEnabled(maps: [String: [String: String]]) -> Bool {
        guard let smux = maps["smux"], !smux.isEmpty else { return false }
        let enabled = (smux["enabled"] ?? "")
            .trimmingCharacters(in: .whitespaces).lowercased()
        return ["true", "1", "yes"].contains(enabled)
    }

    static func error(maps: [String: [String: String]], protocolName: String) -> String? {
        guard isEnabled(maps: maps) else { return nil }
        return "\(protocolName) 尚未支持 smux"
    }
}
