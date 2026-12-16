import Foundation
import Network

/// UDP 传输：一个监听端口 + 同端口上的任意收发。
///
/// 承载三件事：
/// 1. mesh 帧（hello/会话/路由/数据）；
/// 2. STUN 探测（NAT 类型必须测的就是这个端口的映射行为）；
/// 3. 打洞探测包（必须从同一个端口发出，对端才能把映射和它对上）。
///
/// 底层是 `UDPSocket`（POSIX）。`NWListener` 做不到「同一端口向任意远端发」。
final class UDPTransport: Transport, @unchecked Sendable {
    let inboundFrames: AsyncStream<TransportInboundFrame>

    private let socket: UDPSocket
    private let queue = DispatchQueue(label: "spotier.udp.transport")
    private var continuation: AsyncStream<TransportInboundFrame>.Continuation?
    private var handlerToken: UUID?
    private var closed = false

    var localPort: UInt16 { socket.localPort }

    init(port: UInt16, reusePort: Bool = false, family: Int32 = AF_INET) throws {
        let socket = try UDPSocket(port: port, reusePort: reusePort, family: family)
        self.socket = socket
        let stream = AsyncStream<TransportInboundFrame>.makeStream(
            bufferingPolicy: .bufferingNewest(2048)
        )
        inboundFrames = stream.stream
        continuation = stream.continuation
        handlerToken = socket.addHandler { [weak self] datagram in
            self?.handle(datagram)
        }
    }

    func start() async throws {}

    func stop() async {
        if closed { return }
        closed = true
        if let handlerToken {
            socket.removeHandler(handlerToken)
            self.handlerToken = nil
        }
        continuation?.finish()
        continuation = nil
        socket.closeSocket()
    }

    func send(_ frame: CoreFrame, to endpoint: TransportEndpoint) async throws {
        let data = try FrameCodec.encode(frame)
        try socket.send(data, to: endpoint)
    }

    /// 发原始 datagram（STUN 请求 / 打洞探测包）。
    func sendRaw(_ data: Data, to endpoint: TransportEndpoint) throws {
        try socket.send(data, to: endpoint)
    }

    /// NAT 探测直接复用这个 socket。
    var natSocket: UDPSocket { socket }

    private func handle(_ datagram: UDPSocket.Datagram) {
        // 非 mesh 帧（STUN 响应等）由 STUN 分发器处理，这里直接跳过。
        guard datagram.data.count >= CoreFrame.headerLength,
              let frame = try? FrameCodec.decode(datagram.data) else {
            return
        }
        continuation?.yield(TransportInboundFrame(
            frame: frame,
            remoteEndpoint: datagram.source
        ))
    }
}
