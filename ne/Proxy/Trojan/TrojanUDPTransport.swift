import Foundation
import Network

import Foundation
import Network

/// 把一条 Trojan UDP-associate 字节流包装成 UDPFlowTransport。
final class TrojanUDPTransport: UDPFlowTransport, @unchecked Sendable {
    private let stream: ProxyStream
    private let lock = NSLock()
    private let semaphore = DispatchSemaphore(value: 0)
    private var replies: [(Data, String)] = []
    private var buffer = Data()
    private var closed = false

    init(stream: ProxyStream, queue: DispatchQueue) {
        self.stream = stream
        stream.onFailure = { [weak self] _ in self?.close() }
        readNext()
    }

    func send(_ payload: Data, host: String, port: UInt16) -> Error? {
        if isClosed { return nil }
        guard let frame = TrojanUDPFrame.encode(host: host, port: port, payload: payload) else {
            return DialerError.badConfig("Trojan UDP 目标地址过长")
        }
        stream.send(frame) { [weak self] error in
            if error != nil { self?.close() }
        }
        return nil
    }

    func receive() -> (payload: Data, address: String)? {
        semaphore.wait()
        lock.lock(); defer { lock.unlock() }
        guard !replies.isEmpty else { return nil }
        return replies.removeFirst()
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
        stream.receive(maximumLength: 16 * 1024) { [weak self] data, isDone, error in
            guard let self else { return }
            if error != nil || isDone {
                self.close()
                return
            }
            if let data, !data.isEmpty {
                self.lock.lock()
                self.buffer.append(data)
                while let frame = TrojanUDPFrame.parse(&self.buffer) {
                    let address = frame.host.contains(":") ? "[\(frame.host)]:\(frame.port)"
                                                            : "\(frame.host):\(frame.port)"
                    self.replies.append((frame.payload, address))
                    self.semaphore.signal()
                }
                self.lock.unlock()
            }
            self.readNext()
        }
    }
}
