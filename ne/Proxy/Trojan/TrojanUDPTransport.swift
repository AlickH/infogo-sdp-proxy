import Foundation
import Network

/// 把一条 Trojan UDP-associate 字节流包装成 UDPFlowTransport。
final class TrojanUDPTransport: UDPFlowTransport, @unchecked Sendable {
    private static let readBatchSize = 262_144
    private static let compactThreshold = 65_536

    private let stream: ProxyStream
    private let lock = NSLock()
    private let semaphore = DispatchSemaphore(value: 0)
    private var replies: [(Data, String)] = []
    private var repliesHead: Int = 0
    private var buffer = Data()
    private var bufferOffset: Int = 0
    private var closed = false
    private var pushQueue: DispatchQueue?
    private var pushHandler: (@Sendable ((payload: Data, address: String)?) -> Void)?

    var isEndpointIndependent: Bool { true }

    init(stream: ProxyStream, queue: DispatchQueue) {
        self.stream = stream
        stream.onFailure = { [weak self] _ in self?.close() }
        readNext()
    }

    func send(_ payload: Data, host: String, port: UInt16) -> Error? {
        if isClosed { return nil }
        guard let packed = TrojanUDPFrame.encode(host: host, port: port, payload: payload) else {
            return DialerError.badConfig("Trojan UDP 目标地址过长")
        }
        stream.send(packed) { [weak self] error in
            if error != nil { self?.close() }
        }
        return nil
    }

    func receive() -> (payload: Data, address: String)? {
        semaphore.wait()
        lock.lock(); defer { lock.unlock() }
        guard repliesHead < replies.count else { return nil }
        let item = replies[repliesHead]
        repliesHead += 1
        if repliesHead == replies.count {
            replies.removeAll(keepingCapacity: true)
            repliesHead = 0
        } else if repliesHead >= 64 && repliesHead * 2 >= replies.count {
            replies.removeFirst(repliesHead)
            repliesHead = 0
        }
        return item
    }

    func startReceiving(
        on queue: DispatchQueue,
        handler: @escaping @Sendable ((payload: Data, address: String)?) -> Void
    ) -> Bool {
        lock.lock()
        guard pushHandler == nil else { lock.unlock(); return false }
        let pending = Array(replies[repliesHead...])
        replies.removeAll(keepingCapacity: false)
        repliesHead = 0
        if closed {
            lock.unlock()
            queue.async {
                for item in pending { handler(item) }
                handler(nil)
            }
            return true
        }
        pushQueue = queue
        pushHandler = handler
        lock.unlock()
        if !pending.isEmpty {
            queue.async {
                for item in pending { handler(item) }
            }
        }
        return true
    }

    func close() {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        let q = pushQueue
        let h = pushHandler
        pushQueue = nil
        pushHandler = nil
        lock.unlock()
        stream.cancel()
        semaphore.signal()
        if let q, let h {
            q.async { h(nil) }
        }
    }

    private var isClosed: Bool {
        lock.lock(); defer { lock.unlock() }
        return closed
    }

    private func readNext() {
        if isClosed { return }
        stream.receive(maximumLength: Self.readBatchSize) { [weak self] data, isDone, error in
            guard let self else { return }
            var malformed = false
            var produced = 0
            if let data, !data.isEmpty {
                var malformed = false
                var pushed: [(payload: Data, address: String)] = []
                var pushTarget: (DispatchQueue, @Sendable ((payload: Data, address: String)?) -> Void)?
                self.lock.lock()
                if self.bufferOffset == self.buffer.count {
                    self.buffer = data
                    self.bufferOffset = 0
                } else {
                    self.buffer.append(data)
                }
                loop: while true {
                    switch TrojanUDPFrame.parseResult(self.buffer, offset: &self.bufferOffset) {
                    case .frame(let host, let port, let payload):
                        let address = host.contains(":") ? "[\(host)]:\(port)"
                                                         : "\(host):\(port)"
                        if let q = self.pushQueue, let h = self.pushHandler {
                            pushTarget = (q, h)
                            pushed.append((payload, address))
                        } else {
                            self.replies.append((payload, address))
                            produced += 1
                        }
                    case .needMore:
                        break loop
                    case .malformed:
                        malformed = true
                        break loop
                    }
                }
                if self.bufferOffset == self.buffer.count {
                    self.buffer.removeAll(keepingCapacity: true)
                    self.bufferOffset = 0
                } else if self.bufferOffset >= Self.compactThreshold
                            && self.bufferOffset * 2 >= self.buffer.count {
                    self.buffer.removeFirst(self.bufferOffset)
                    self.bufferOffset = 0
                }
                self.lock.unlock()
                if let (q, h) = pushTarget, !pushed.isEmpty {
                    q.async {
                        for pkt in pushed { h(pkt) }
                    }
                } else if produced > 0 {
                    for _ in 0..<produced {
                        self.semaphore.signal()
                    }
                }
                if malformed {
                    self.close()
                    return
                }
            }
            if error != nil || isDone {
                self.close()
                return
            }
            self.readNext()
        }
    }
}
