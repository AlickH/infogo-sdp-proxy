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

    func close() {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        lock.unlock()
        stream.cancel()
        semaphore.signal()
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
                        self.replies.append((payload, address))
                        produced += 1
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
                if produced > 0 {
                    for _ in 0..<produced {
                        self.semaphore.signal()
                    }
                }
            }
            if malformed || error != nil || isDone {
                self.close()
                return
            }
            self.readNext()
        }
    }
}
