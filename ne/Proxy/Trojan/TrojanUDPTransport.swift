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
        guard let frames = TrojanUDPFrame.encodeFrames(host: host, port: port, payload: payload) else {
            return DialerError.badConfig("Trojan UDP 目标地址过长")
        }
        for frame in frames {
            stream.send(frame) { [weak self] error in
                if error != nil { self?.close() }
            }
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
            var malformed = false
            if let data, !data.isEmpty {
                self.lock.lock()
                self.buffer.append(data)
                loop: while true {
                    switch TrojanUDPFrame.parseResult(&self.buffer) {
                    case .frame(let host, let port, let payload):
                        let address = host.contains(":") ? "[\(host)]:\(port)"
                                                         : "\(host):\(port)"
                        self.replies.append((payload, address))
                        self.semaphore.signal()
                    case .needMore:
                        break loop
                    case .malformed:
                        malformed = true
                        break loop
                    }
                }
                self.lock.unlock()
            }
            if malformed || error != nil || isDone {
                self.close()
                return
            }
            self.readNext()
        }
    }
}
