import Foundation
import Tsbridge

/// 生产用的 HY2 UDP transport：包在 Go 桥的 HyUDPConn 上。
/// 读返回 JSON（base64 payload + addr），与 `Hy2UDPRead` 对应。
final class GoHy2UDPTransport: UDPFlowTransport, @unchecked Sendable {
    private let udp: Int32

    init?(proxyHandle: Int32) {
        var handle: Int32 = -1
        var error: NSError?
        guard TsbridgeHy2UDPNew(proxyHandle, &handle, &error), handle > 0 else {
            return nil
        }
        self.udp = handle
    }

    func send(_ payload: Data, host: String, port: UInt16) -> Error? {
        var error: NSError?
        guard TsbridgeHy2UDPSend(udp, host, Int32(port), payload, &error) else {
            return error ?? NSError(domain: "hy2", code: -1,
                                    userInfo: [NSLocalizedDescriptionKey: "UDP 发送失败"])
        }
        return nil
    }

    func receive() -> (payload: Data, address: String)? {
        var error: NSError?
        let json = TsbridgeHy2UDPRead(udp, &error)
        guard error == nil,
              let data = json.data(using: .utf8),
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: String],
              let base64 = object["data"],
              let payload = Data(base64Encoded: base64) else { return nil }
        return (payload, object["addr"] ?? "")
    }

    func close() {
        TsbridgeHy2UDPClose(udp)
    }
}

/// Hysteria v1 的 UDP transport：包在 Go 桥的 HyUDPConn 上。
/// 与 HY2 的会话 API 一一对应（读到的同样是 base64 + addr 的 JSON）。
final class GoHy1UDPTransport: UDPFlowTransport, @unchecked Sendable {
    private let udp: Int32

    init?(proxyHandle: Int32) {
        var handle: Int32 = -1
        var error: NSError?
        guard TsbridgeHy1UDPNew(proxyHandle, &handle, &error), handle > 0 else {
            return nil
        }
        self.udp = handle
    }

    func send(_ payload: Data, host: String, port: UInt16) -> Error? {
        var error: NSError?
        guard TsbridgeHy1UDPSend(udp, host, Int32(port), payload, &error) else {
            return error ?? NSError(domain: "hy1", code: -1,
                                    userInfo: [NSLocalizedDescriptionKey: "UDP 发送失败"])
        }
        return nil
    }

    func receive() -> (payload: Data, address: String)? {
        var error: NSError?
        let json = TsbridgeHy1UDPRead(udp, &error)
        guard error == nil,
              let data = json.data(using: .utf8),
              let object = try? JSONSerialization.jsonObject(with: data) as? [String: String],
              let base64 = object["data"],
              let payload = Data(base64Encoded: base64) else { return nil }
        return (payload, object["addr"] ?? "")
    }

    func close() {
        TsbridgeHy1UDPClose(udp)
    }
}
