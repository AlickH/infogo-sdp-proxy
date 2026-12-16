import Foundation
import Network

/// 一条 kcptun UDP/KCP 会话：UDP 包加密 + `ETKCP` 的 ARQ + 收发循环。
///
/// 只负责「把字节流可靠地送到对端 kcptun 服务端」；smux 分帧与 snappy 压缩
/// 在 `KCPTunStream` 里。所有状态都在 `queue` 上串行访问。
final class KCPTunSession: @unchecked Sendable {
    private let options: KCPTunOptions
    private let queue: DispatchQueue
    private let crypt: KCPTunBlockCrypt
    private let kcp: ETKCP

    private var connection: ManagedNWConnection?
    private var timer: DispatchSourceTimer?
    private var pendingDatagrams: [Data] = []
    private var ready = false
    private var started = false
    private var stopped = false
    private var handshakeFinished = false
    private var handshake: ((Error?) -> Void)?
    private var failure: Error?

    /// KCP 解出的字节流（还没有解 snappy）。
    var onPayload: (([UInt8]) -> Void)?
    var onFailure: ((Error) -> Void)?

    /// 首次收到对端合法 KCP 包（即 ACK）就视为连通。
    static let handshakeTimeout: TimeInterval = 6

    init(options: KCPTunOptions, queue: DispatchQueue) {
        self.options = options
        self.queue = queue
        self.crypt = KCPTunCryptFactory.make(cipher: options.cipher, key: options.key)

        var config = ETKCPConfig(conv: Self.randomConv())
        // kcp-go 的 SetMtu(mtu) 会先扣掉 crypt 包头，剩下的才是 KCP 的 mtu。
        config.mtu = options.mtu - crypt.headerSize
        config.sndWnd = options.sendWindow
        config.rcvWnd = options.receiveWindow
        config.nodelay = options.mode.nodelay
        config.interval = options.mode.interval
        config.resend = options.mode.resend
        config.noCongestionWindow = options.mode.congestionControlOff
        config.stream = true
        self.kcp = ETKCP(config: config)
        self.kcp.output = { [weak self] data in
            self?.sendDatagram(data)
        }
    }

    private static func randomConv() -> UInt32 {
        var conv = UInt32.random(in: 1...UInt32.max)
        if conv == 0 { conv = 1 }
        return conv
    }

    /// 开始 UDP 收发。连接可用后由 `sendRaw` 真正发出数据；callback 在
    /// 收到对端首个合法包（错误 key / 非 kcptun 对端会超时）时回调。
    func start(completion: @escaping (Error?) -> Void) {
        guard !started else { return }
        started = true
        handshake = completion

        guard let port = NWEndpoint.Port(rawValue: options.port) else {
            finishHandshake(DialerError.badConfig("kcptun 端口非法"))
            return
        }
        let params = NWParameters.udp
        ProxyTransport.applyDefaultPhysicalInterface(to: params, host: options.host)
        let conn = ManagedNWConnection(host: NWEndpoint.Host(options.host), port: port,
                                       using: params)
        connection = conn
        conn.stateUpdateHandler = { [weak self, weak conn] state in
            guard let self, let conn else { return }
            _ = conn
            switch state {
            case .ready:
                self.queue.async { self.activate() }
            case .failed(let error):
                self.queue.async {
                    self.fail(DialerError.transport("kcptun UDP \(error)"))
                }
            case .cancelled:
                self.queue.async {
                    if !self.stopped {
                        self.fail(DialerError.transport("kcptun UDP 连接被取消"))
                    }
                }
            default:
                break
            }
        }
        conn.start(queue: queue)

        queue.asyncAfter(deadline: .now() + Self.handshakeTimeout) { [weak self] in
            guard let self, !self.handshakeFinished, !self.stopped else { return }
            self.fail(DialerError.transport(
                "kcptun 对端无响应（检查 key/crypt、对端是否为 kcptun 服务端；"
                    + "原生实现要求服务端关闭 FEC：--datashard 0 --parityshard 0、"
                    + "smuxver=2）"))
        }
    }

    private func activate() {
        guard !ready, !stopped else { return }
        ready = true
        let source = DispatchSource.makeTimerSource(queue: queue)
        source.schedule(deadline: .now(), repeating: .milliseconds(5),
                        leeway: .milliseconds(1))
        source.setEventHandler { [weak self] in self?.tick() }
        source.resume()
        timer = source

        let backlog = pendingDatagrams
        pendingDatagrams.removeAll()
        for datagram in backlog { sendNow(datagram) }
        receiveLoop()
    }

    private func tick() {
        guard !stopped else { return }
        kcp.update()
        if kcp.state == UInt32.max {
            fail(DialerError.transport("kcptun KCP 会话重传超限（链路不可达）"))
        }
    }

    /// 把上层字节流交给 KCP（stream 模式，顺序保持）。
    func sendRaw(_ bytes: [UInt8]) {
        guard !stopped, !bytes.isEmpty else { return }
        let sent = kcp.send(bytes)
        guard sent >= 0 else {
            fail(DialerError.transport("kcptun 发送队列已满"))
            return
        }
        kcp.update()
        kcp.flush()
    }

    func stop() {
        guard !stopped else { return }
        stopped = true
        timer?.cancel()
        timer = nil
        connection?.close()
        connection = nil
        if !handshakeFinished {
            let callback = handshake
            handshake = nil
            handshakeFinished = true
            callback?(DialerError.transport("kcptun 连接已关闭"))
        }
    }

    // MARK: - 收

    private func receiveLoop() {
        guard let connection, !stopped else { return }
        // receiveMessage 的回调就在 connection 的 queue（即 self.queue）上。
        connection.receiveMessage { [weak self] data, _, _, error in
            guard let self, !self.stopped else { return }
            if let error {
                self.fail(DialerError.transport("kcptun 收包失败：\(error)"))
                return
            }
            if let data, !data.isEmpty {
                self.handleDatagram([UInt8](data))
            }
            self.receiveLoop()
        }
    }

    private func handleDatagram(_ packet: [UInt8]) {
        // 错误 key / 被破坏的包在这里被 CRC 挡掉，与 kcp-go 的丢包行为一致。
        guard let kcpBytes = crypt.open(packet) else { return }
        guard kcp.input(kcpBytes) else { return }
        if !handshakeFinished {
            handshakeFinished = true
            let callback = handshake
            handshake = nil
            callback?(nil)
        }
        while let message = kcp.recv() {
            onPayload?(message)
        }
    }

    // MARK: - 发

    private func sendDatagram(_ data: Data) {
        guard !stopped else { return }
        sendDatagram(crypt.seal([UInt8](data)))
    }

    private func sendDatagram(_ packet: [UInt8]) {
        let datagram = Data(packet)
        guard ready else {
            pendingDatagrams.append(datagram)
            return
        }
        sendNow(datagram)
    }

    private func sendNow(_ datagram: Data) {
        guard let connection, !stopped else { return }
        connection.send(content: datagram, completion: .contentProcessed { [weak self] error in
            guard let self, let error else { return }
            self.queue.async {
                self.fail(DialerError.transport("kcptun 发包失败：\(error)"))
            }
        })
    }

    // MARK: - 失败

    private func finishHandshake(_ error: Error?) {
        handshakeFinished = true
        let callback = handshake
        handshake = nil
        callback?(error)
    }

    private func fail(_ error: Error) {
        guard failure == nil, !stopped else { return }
        failure = error
        if !handshakeFinished { finishHandshake(error) }
        stop()
        onFailure?(error)
    }
}
