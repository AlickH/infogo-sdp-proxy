import Foundation

/// 通用「先建一条已完成 TLS 握手的 ProxyStream，再把它当 HTTP/2 的字节流」。
///
/// `open` 由拨号器提供：ECH 走 `ProxyTransport.connectStream(tls:)`
/// （BoringTLS + ECH/mTLS/pinning），chrome 走 `RealityTLSStream` 通用
/// ClientHello 引擎 + `RealityTLSProxyStream`。拨号器在 open 回调里判断
/// 实际协商结果（例如 ECH 是否被接受）并写诊断日志；本类只负责线程语义：
/// 所有回调投递到 HTTP/2 客户端的串行队列。
final class H2ProxyStreamTLSBridge: H2TLSBridge, @unchecked Sendable {
    private static let handshakeTimeout: TimeInterval = 20

    private let queue: DispatchQueue
    private let alpnProvider: (() -> String?)?
    private let open: @Sendable (@escaping @Sendable (Result<ProxyStream, Error>) -> Void) -> Void

    private var stream: ProxyStream?
    private var started = false
    private var closed = false
    private var handshakeDone = false
    private var startedAt = 0.0
    private var measured = 0.0
    private(set) var negotiatedALPN: String?
    private var timeoutItem: DispatchWorkItem?
    private let finishOnce = OnceFlag()

    var handshakeHandler: ((Error?) -> Void)?
    var dataHandler: ((Data) -> Void)?
    var failureHandler: ((Error) -> Void)?

    init(queue: DispatchQueue,
         negotiatedALPN: (() -> String?)? = nil,
         open: @escaping @Sendable (@escaping @Sendable (Result<ProxyStream, Error>) -> Void) -> Void) {
        self.queue = queue
        self.alpnProvider = negotiatedALPN
        self.open = open
    }

    var handshakeMilliseconds: Double { measured }

    func start() {
        guard !started else { return }
        started = true
        startedAt = ProcessInfo.processInfo.systemUptime
        let item = DispatchWorkItem { [weak self] in
            self?.fail(DialerError.transport(
                "TLS 握手超时（\(Int(Self.handshakeTimeout))s）"))
        }
        timeoutItem = item
        queue.asyncAfter(deadline: .now() + Self.handshakeTimeout, execute: item)
        open { [weak self] result in
            guard let self else { return }
            self.queue.async {
                guard !self.closed else { return }
                switch result {
                case .failure(let error):
                    self.fail(error)
                case .success(let stream):
                    self.timeoutItem?.cancel()
                    self.timeoutItem = nil
                    self.measured = (ProcessInfo.processInfo.systemUptime
                                     - self.startedAt) * 1000
                    let alpn = self.alpnProvider?()
                        ?? (stream as? BoringTLSStream)?.negotiatedALPN
                    self.negotiatedALPN = alpn?.isEmpty == false ? alpn : nil
                    self.stream = stream
                    stream.onFailure = { [weak self] error in
                        self?.queue.async { self?.fail(error) }
                    }
                    self.handshakeDone = true
                    self.handshakeHandler?(nil)
                    self.readMore()
                }
            }
        }
    }

    /// 读循环：TLS 明文交给 HTTP/2 帧层；EOF 与错误都按连接级失败上报
    /// （HTTP/2 连接没有「半关闭后继续用」的语义）。
    private func readMore() {
        guard !closed else { return }
        stream?.receive(maximumLength: 256 * 1024) { [weak self] data, isDone, error in
            guard let self else { return }
            self.queue.async {
                guard !self.closed else { return }
                if let error {
                    self.fail(error)
                    return
                }
                if let data, !data.isEmpty {
                    self.dataHandler?(data)
                }
                if isDone {
                    self.fail(DialerError.transport("TLS 对端关闭连接"))
                    return
                }
                self.readMore()
            }
        }
    }

    private func fail(_ error: Error) {
        guard !closed else { return }
        closed = true
        timeoutItem?.cancel()
        timeoutItem = nil
        stream?.cancel()
        if handshakeDone {
            failureHandler?(error)
        } else if finishOnce.fire() {
            handshakeHandler?(error)
        }
    }

    func write(_ data: Data, completion: @escaping (Error?) -> Void) {
        guard !closed, let stream else {
            completion(DialerError.transport("TLS 连接已关闭"))
            return
        }
        stream.send(data) { [queue] error in
            queue.async { completion(error) }
        }
    }

    func close() {
        guard !closed else { return }
        closed = true
        timeoutItem?.cancel()
        timeoutItem = nil
        stream?.cancel()
    }
}
