import Foundation

/// mieru 的 UDP 承载：在一条 SOCKS5 UDP ASSOCIATE 会话里用 packet-over-stream
/// 帧保持数据报边界（与 mieru `apis/common.PacketOverStreamTunnel` 一致）：
///
///     0x00 | u16be(len) | RSV(2) FRAG(0) | SOCKS5 目标地址 | payload | 0xff
///
/// 服务端默认 `UDPAssociateModePacketOverStream`，所以 TCP 传输也能承载 UDP。
final class MieruUDPTransport: UDPFlowTransport, @unchecked Sendable {
    private let session: any MieruAppSession
    private let sendLock = NSLock()
    private let state = NSLock()
    private var closed = false

    private init(session: any MieruAppSession) {
        self.session = session
    }

    static func make(config: MieruClientConfig, targetHost: String, targetPort: UInt16,
                     timeout: TimeInterval = 10) -> MieruUDPTransport? {
        do {
            let session = try MieruClient.connectUDP(config, targetHost: targetHost,
                                                     targetPort: targetPort,
                                                     timeout: timeout)
            return MieruUDPTransport(session: session)
        } catch {
            SDPDialerLog.log("mieru udp 会话失败：\(error)")
            return nil
        }
    }

    func send(_ payload: Data, host: String, port: UInt16) -> Error? {
        if isClosed { return nil }
        let address: Data
        do {
            address = try MieruClient.socks5Address(host: host, port: port)
        } catch {
            return error
        }
        let bodyLen = 3 + address.count + payload.count
        guard bodyLen <= 65535 else {
            return DialerError.badConfig("mieru UDP 载荷过大（\(payload.count)B）")
        }
        var body = Data([0, 0, 0])
        body.append(address)
        body.append(payload)
        var frame = Data([0x00])
        frame.append(UInt8((bodyLen >> 8) & 0xFF))
        frame.append(UInt8(bodyLen & 0xFF))
        frame.append(body)
        frame.append(0xFF)

        sendLock.lock()
        defer { sendLock.unlock() }
        do {
            try session.writeApp(frame)
            return nil
        } catch {
            fail(error)
            return error
        }
    }

    func receive() -> (payload: Data, address: String)? {
        guard !isClosed else { return nil }
        do {
            let prefix = try readFull(1)
            guard prefix.first == 0x00 else {
                throw MieruError.message("UDP 帧前缀不是 0x00")
            }
            let lengthBytes = try readFull(2)
            let length = Int(lengthBytes[lengthBytes.startIndex]) << 8
                | Int(lengthBytes[lengthBytes.startIndex + 1])
            let body = try readFull(length)
            let suffix = try readFull(1)
            guard suffix.first == 0xFF else {
                throw MieruError.message("UDP 帧后缀不是 0xff")
            }
            let bytes = [UInt8](body)
            guard bytes.count >= 4, bytes[0] == 0, bytes[1] == 0, bytes[2] == 0 else {
                throw MieruError.message("非法 SOCKS5 UDP 头")
            }
            var offset = 4
            let host: String
            switch bytes[3] {
            case 1:
                guard bytes.count >= offset + 4 else { throw MieruError.message("UDP 地址截断") }
                host = bytes[offset..<(offset + 4)].map(String.init).joined(separator: ".")
                offset += 4
            case 4:
                guard bytes.count >= offset + 16 else { throw MieruError.message("UDP 地址截断") }
                var addr = in6_addr()
                withUnsafeMutableBytes(of: &addr) { raw in
                    for i in 0..<16 { raw[i] = bytes[offset + i] }
                }
                var text = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                guard inet_ntop(AF_INET6, &addr, &text, socklen_t(INET6_ADDRSTRLEN)) != nil else {
                    throw MieruError.message("UDP IPv6 地址解析失败")
                }
                host = String(cString: text)
                offset += 16
            case 3:
                guard bytes.count > offset else { throw MieruError.message("UDP 地址截断") }
                let n = Int(bytes[offset])
                offset += 1
                guard bytes.count >= offset + n else { throw MieruError.message("UDP 地址截断") }
                host = String(decoding: bytes[offset..<(offset + n)], as: UTF8.self)
                offset += n
            default:
                throw MieruError.message("未知 UDP 地址类型 \(bytes[3])")
            }
            guard bytes.count >= offset + 2 else { throw MieruError.message("UDP 端口截断") }
            let port = UInt16(bytes[offset]) << 8 | UInt16(bytes[offset + 1])
            offset += 2
            let addrText = host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
            return (Data(bytes[offset...]), addrText)
        } catch MieruError.eof {
            close()
            return nil
        } catch {
            fail(error)
            return nil
        }
    }

    private func readFull(_ n: Int) throws -> Data {
        guard n > 0 else { return Data() }
        var out = Data()
        while out.count < n {
            guard let part = try session.readApp(max: n - out.count) else {
                throw MieruError.eof
            }
            out.append(part)
        }
        return out
    }

    func close() {
        state.lock()
        if closed {
            state.unlock()
            return
        }
        closed = true
        state.unlock()
        session.cancel()
    }

    private var isClosed: Bool {
        state.lock(); defer { state.unlock() }
        return closed
    }

    private func fail(_ error: Error) {
        state.lock()
        let already = closed
        closed = true
        state.unlock()
        if !already {
            session.cancel()
        }
        SDPDialerLog.log("mieru udp 失败：\(error)")
    }
}
