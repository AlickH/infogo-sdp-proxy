import Darwin
import Foundation

/// 官方 UDP 隧道（`easytier/src/tunnel/udp.rs`）在共享 `UDPSocket` 上的实现。
///
/// `ETUDPSocket.swift` 里那套是拨号/监听各持有一个 fd；打洞必须**复用收到
/// 打洞包的那个端口**去建隧道（NAT 映射才有效），所以这里把帧解复用建在
/// `UDPSocket` 的回调上：同一端口既能收 STUN、打洞包，也能被 accept/connect。
///
/// 8 字节 tunnel header（小端）：`conn_id u32 | msg_type u8 | padding u8 | len u16`；
/// 之后是 ZCPacket。类型：Syn=1、Sack=2、Data=3、HolePunch=5、V4HolePunch=6。
enum ETUDPFrameType: UInt8 {
    case syn = 1
    case sack = 2
    case data = 3
    case holePunch = 5
    case v4HolePunch = 6
}

enum ETUDPFrame {
    static let headerSize = 8
    static let maxPacketSize = 2000
    /// 官方 `HOLE_PUNCH_PACKET_BODY_LEN`。
    static let holePunchBodyLength: UInt16 = 16

    static func make(connID: UInt32, type: ETUDPFrameType, body: Data) -> Data {
        var data = Data()
        data.etAppendLE32(connID)
        data.append(type.rawValue)
        data.append(0)
        data.etAppendLE16(UInt16(body.count))
        data.append(body)
        return data
    }

    static func makeHolePunch(transactionID: UInt32) -> Data {
        var body = Data(count: Int(holePunchBodyLength))
        for index in 0..<body.count {
            body[index] = UInt8.random(in: 0...255)
        }
        return make(connID: transactionID, type: .holePunch, body: body)
    }
}

/// 打洞监听端口上收到打洞包时回调（transaction id + 对端来源地址）。
typealias ETUDPHolePunchHandler = (UInt32, TransportEndpoint) -> Void

/// 单端口上的 UDP 隧道多路复用器。
///
/// - 拨号：`connect(remote:)` 发 Syn、等 Sack；
/// - 监听：收到的 Syn 建会话并进入 accept 队列；
/// - 顺带处理 `HolePunch`（回调给打洞逻辑）与 `V4HolePunch`
///   （来自 loopback、要求本端口向指定地址发一个打洞包，官方直连连接器用）。
final class ETUDPTransport: @unchecked Sendable {
    let socket: UDPSocket
    var onHolePunch: ETUDPHolePunchHandler?

    private let lock = NSLock()
    private var sessions: [String: ETUDPTunnelSession] = [:]
    private let acceptCondition = NSCondition()
    private var pendingAccept: [ETUDPTunnelSession] = []
    private var token: UUID?
    private var stopped = false

    init(socket: UDPSocket) {
        self.socket = socket
    }

    func start() {
        lock.lock()
        if token != nil || stopped {
            lock.unlock()
            return
        }
        token = socket.addHandler { [weak self] datagram in
            self?.handle(datagram)
        }
        lock.unlock()
    }

    /// 关闭多路复用器；不关闭 `socket`（调用方可能还要复用端口）。
    func stop() {
        lock.lock()
        if stopped {
            lock.unlock()
            return
        }
        stopped = true
        let token = self.token
        self.token = nil
        // 断开 onHolePunch 闭包对 self/socket 的强引用环（punchCone 路径
        // 的闭包同时捕获三者，不在 stop 时清掉会整套泄漏）。
        onHolePunch = nil
        let current = Array(sessions.values)
        sessions.removeAll()
        lock.unlock()
        if let token { socket.removeHandler(token) }
        acceptCondition.lock()
        acceptCondition.broadcast()
        acceptCondition.unlock()
        for session in current { session.close() }
    }

    /// 拨号：在已绑定的端口上向 `remote` 建隧道。
    func connect(remote: TransportEndpoint, timeout: TimeInterval = 3) throws -> ETUDPTunnelSession {
        if isStopped {
            throw ETWireError.connectionClosed
        }
        start()
        let magic = UInt64.random(in: 1...UInt64.max)
        let session = ETUDPTunnelSession(
            transport: self,
            socket: socket,
            connID: UInt32.random(in: 1...UInt32.max),
            remote: remote,
            isClient: true,
            expectedMagic: magic
        )
        let key = Self.key(remote: remote, connID: session.connID)
        lock.lock()
        sessions[key] = session
        lock.unlock()

        var syn = Data()
        syn.append(contentsOf: withUnsafeBytes(of: magic.littleEndian) { Array($0) })
        let synFrame = ETUDPFrame.make(connID: session.connID, type: .syn, body: syn)
        let deadline = Date().addingTimeInterval(timeout)
        var consecutiveSendFailures = 0
        while true {
            do {
                try socket.send(synFrame, to: remote)
                consecutiveSendFailures = 0
            } catch {
                consecutiveSendFailures += 1
                if consecutiveSendFailures >= 3 {
                    remove(session)
                    throw ETWireError.socketFailure(
                        "UDP Syn 连续发送失败：\(error.localizedDescription)")
                }
            }
            if session.isClosed {
                remove(session)
                throw ETWireError.connectionClosed
            }
            let remaining = deadline.timeIntervalSinceNow
            if remaining <= 0 { break }
            if session.waitEstablished(timeout: min(0.25, remaining)) {
                return session
            }
        }
        remove(session)
        throw ETWireError.timeout
    }

    /// 等待监听侧接受的隧道。
    func accept() throws -> ETUDPTunnelSession {
        acceptCondition.lock()
        while pendingAccept.isEmpty && !isStopped {
            acceptCondition.wait()
        }
        if !pendingAccept.isEmpty {
            let session = pendingAccept.removeFirst()
            acceptCondition.unlock()
            return session
        }
        acceptCondition.unlock()
        throw ETWireError.connectionClosed
    }

    func remove(_ session: ETUDPTunnelSession) {
        lock.lock()
        let key = Self.key(remote: session.remote, connID: session.connID)
        if sessions[key] === session {
            sessions.removeValue(forKey: key)
        }
        lock.unlock()
    }

    private var isStopped: Bool {
        lock.lock()
        defer { lock.unlock() }
        return stopped
    }

    private static func key(remote: TransportEndpoint, connID: UInt32) -> String {
        "\(remote.host):\(remote.port)#\(connID)"
    }

    private func handle(_ datagram: UDPSocket.Datagram) {
        let data = datagram.data
        guard data.count >= ETUDPFrame.headerSize else { return }
        let connID = data.etReadLE32(at: 0)
        guard let type = ETUDPFrameType(rawValue: data[data.startIndex + 4]) else { return }
        let declaredLength = Int(data.etReadLE16(at: 6))
        let body = data.subdata(in: (data.startIndex + ETUDPFrame.headerSize)..<data.endIndex)
        guard body.count == declaredLength else { return }
        let key = Self.key(remote: datagram.source, connID: connID)

        switch type {
        case .syn:
            guard body.count == 8 else { return }
            lock.lock()
            let existing = sessions[key]
            lock.unlock()
            if existing != nil {
                // 重复 Syn（客户端重传）：上次的 Sack 可能已丢，重新回 Sack，
                // 但不新建会话、也不重复投递 accept。
                try? socket.send(
                    ETUDPFrame.make(connID: connID, type: .sack, body: body),
                    to: datagram.source
                )
                return
            }
            let session = ETUDPTunnelSession(
                transport: self,
                socket: socket,
                connID: connID,
                remote: datagram.source,
                isClient: false
            )
            lock.lock()
            sessions[key] = session
            lock.unlock()
            try? socket.send(
                ETUDPFrame.make(connID: connID, type: .sack, body: body),
                to: datagram.source
            )
            acceptCondition.lock()
            pendingAccept.append(session)
            acceptCondition.broadcast()
            acceptCondition.unlock()

        case .sack:
            guard body.count == 8 else { return }
            lock.lock()
            let session = sessions[key]
            lock.unlock()
            session?.handleSack(magic: body.etReadLE64(at: 0))

        case .data:
            guard body.count <= ETUDPFrame.maxPacketSize else { return }
            lock.lock()
            let session = sessions[key]
            lock.unlock()
            session?.enqueue(body)

        case .holePunch:
            onHolePunch?(connID, datagram.source)

        case .v4HolePunch:
            guard datagram.source.host == "127.0.0.1", body.count == 6 else { return }
            let address = ETIPv4.string(body.etReadBE32(at: 0))
            let port = body.etReadLE16(at: 4)
            let target = TransportEndpoint(scheme: "udp", host: address, port: port)
            try? socket.send(ETUDPFrame.makeHolePunch(transactionID: 1), to: target)
        }
    }
}

/// 一条 UDP 隧道连接。读写语义与 `ETUDPConnection` 一致。
final class ETUDPTunnelSession: ETWireTunnel, @unchecked Sendable {
    let connID: UInt32
    let remote: TransportEndpoint
    let isClient: Bool
    var tunnelType: String { "udp" }
    var remoteDescription: String { "udp://\(remote.host):\(remote.port)" }

    private let transport: ETUDPTransport
    private let socket: UDPSocket
    private let queue = ETUDPDatagramQueue()
    private let stateLock = NSLock()
    private let establishedCondition = NSCondition()
    private var established = false
    private var closed = false
    private let expectedMagic: UInt64?

    init(
        transport: ETUDPTransport,
        socket: UDPSocket,
        connID: UInt32,
        remote: TransportEndpoint,
        isClient: Bool,
        expectedMagic: UInt64? = nil
    ) {
        self.transport = transport
        self.socket = socket
        self.connID = connID
        self.remote = remote
        self.isClient = isClient
        self.expectedMagic = expectedMagic
        if !isClient { established = true }
    }

    fileprivate func handleSack(magic: UInt64) {
        if let expectedMagic, expectedMagic != magic { return }
        establishedCondition.lock()
        if !established {
            established = true
            establishedCondition.broadcast()
        }
        establishedCondition.unlock()
    }

    fileprivate func waitEstablished(timeout: TimeInterval) -> Bool {
        establishedCondition.lock()
        let deadline = Date().addingTimeInterval(timeout)
        while !established, !isClosed {
            if !establishedCondition.wait(until: deadline) { break }
        }
        let result = established
        establishedCondition.unlock()
        return result
    }

    fileprivate func enqueue(_ payload: Data) {
        queue.push(payload)
    }

    func readPacket() throws -> ETPacket {
        let payload = try queue.pop()
        return try ETPacket.decode(payload)
    }

    func writePacket(_ packet: ETPacket) throws {
        let body = packet.encode()
        guard body.count <= ETUDPFrame.maxPacketSize else {
            throw ETWireError.malformedPacket("UDP 包 \(body.count) 超过官方 2000 字节上限")
        }
        guard !isClosed else { throw ETWireError.connectionClosed }
        try socket.send(
            ETUDPFrame.make(connID: connID, type: .data, body: body),
            to: remote
        )
    }

    fileprivate var isClosed: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return closed
    }

    func close() {
        stateLock.lock()
        if closed {
            stateLock.unlock()
            return
        }
        closed = true
        stateLock.unlock()
        establishedCondition.lock()
        establishedCondition.broadcast()
        establishedCondition.unlock()
        queue.close()
        transport.remove(self)
    }
}

/// 与 `ETUDPPacketQueue` 相同的阻塞队列（上限 128、满时丢新包并计数），
/// 但用下标窗口消费避免 `removeFirst()` 的 O(n) 搬移。
private final class ETUDPDatagramQueue: @unchecked Sendable {
    static let capacity = 128

    private let condition = NSCondition()
    private var items: [Data] = []
    private var head = 0
    private var droppedCount = 0
    private var closed = false

    private var pendingCount: Int { items.count - head }

    func push(_ item: Data) {
        condition.lock()
        if closed || pendingCount >= Self.capacity {
            droppedCount += 1
            condition.unlock()
            return
        }
        items.append(item)
        condition.broadcast()
        condition.unlock()
    }

    func pop() throws -> Data {
        condition.lock()
        while pendingCount == 0 && !closed {
            condition.wait()
        }
        guard pendingCount > 0 else {
            condition.unlock()
            throw ETWireError.connectionClosed
        }
        let item = items[head]
        head += 1
        if head == items.count {
            items.removeAll(keepingCapacity: true)
            head = 0
        } else if head >= 64 {
            items.removeFirst(head)
            head = 0
        }
        condition.unlock()
        return item
    }

    func close() {
        condition.lock()
        closed = true
        condition.broadcast()
        condition.unlock()
    }
}
