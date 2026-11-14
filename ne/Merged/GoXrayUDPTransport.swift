import Foundation
import Tsbridge

/// VLESS REALITY 的 UDP：Xray 的 core.Dial(Network_UDP) 已绑定目标，
/// 连接上的 Read/Write 就是载荷本身。这里用阻塞读配合 UDPFlow 的 readQueue。
final class GoXrayUDPTransport: UDPFlowTransport, @unchecked Sendable {
    private let conn: Int32
    private let lock = NSLock()
    private var closed = false

    init?(proxyHandle: Int32, targetHost: String, targetPort: UInt16) {
        let handle = TsbridgeXrayUDPDial(proxyHandle, targetHost, Int32(targetPort), 5000)
        guard handle > 0 else { return nil }
        self.conn = handle
    }

    func send(_ payload: Data, host: String, port: UInt16) -> Error? {
        if isClosed { return nil }
        guard TsbridgeConnWrite(conn, payload) > 0 else {
            return NSError(domain: "xray", code: -1,
                           userInfo: [NSLocalizedDescriptionKey: "UDP 写入失败"])
        }
        return nil
    }

    func receive() -> (payload: Data, address: String)? {
        guard let data = TsbridgeConnRead(conn, 65535), !data.isEmpty else { return nil }
        return (data, "")
    }

    func close() {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        lock.unlock()
        TsbridgeConnClose(conn)
    }

    private var isClosed: Bool {
        lock.lock(); defer { lock.unlock() }
        return closed
    }
}
