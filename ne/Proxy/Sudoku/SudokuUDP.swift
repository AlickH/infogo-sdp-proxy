import Foundation

/// Sudoku UoT（UDP over Sudoku tunnel）客户端承载。
///
/// 协商方式与 mihomo `transport/sudoku` 一致：KIP 握手完成后先发
/// `StartUoT(0x12)`，服务端（`listener/sudoku/server.go` 的
/// `handleUoTSession`）随后把这条可靠流当成数据报管道。每个数据报是一帧：
///
///     u16be(addrLen) | u16be(payloadLen) | SOCKS5 地址 | payload
///
/// 长度前缀保证数据报边界；帧内地址是该数据报的目标（上行）/来源
/// （下行）。一帧必须整体交给 `SudokuSession.writeApp`，让它封进同一条
/// record，否则服务端的 `UoTReader` 会读错边界。
final class SudokuUDPTransport: UDPFlowTransport, @unchecked Sendable {
    /// UDP 载荷上限（IPv4：65535 - 20 - 8）；协议本身允许 u16 长度。
    static let maxPayload = 65_507
    /// SOCKS5 地址最长 1 + 1 + 255 + 2。
    static let maxAddressLength = 259

    private let session: SudokuSession
    private let writeLock = NSLock()
    private let readLock = NSLock()
    private let state = NSLock()
    private var closed = false

    private init(session: SudokuSession) {
        self.session = session
    }

    /// 建立一条 UoT 会话。失败返回 nil 并记录原因；不会退化成 TCP。
    static func make(config: SudokuClientConfig, targetHost: String, targetPort: UInt16,
                     timeout: TimeInterval = 10) -> SudokuUDPTransport? {
        guard encodeAddress(host: targetHost, port: targetPort) != nil else {
            SDPDialerLog.log("sudoku udp 目标地址非法：\(targetHost):\(targetPort)")
            return nil
        }
        do {
            let session = try SudokuClient.connectUDP(config, timeout: timeout)
            return SudokuUDPTransport(session: session)
        } catch {
            SDPDialerLog.log("sudoku udp 会话失败：\(error)")
            return nil
        }
    }

    func send(_ payload: Data, host: String, port: UInt16) -> Error? {
        guard !isClosed else {
            return DialerError.transport("sudoku: UDP 会话已关闭")
        }
        guard payload.count <= Self.maxPayload else {
            return DialerError.badConfig("sudoku UDP 载荷过大（\(payload.count)B）")
        }
        guard let address = Self.encodeAddress(host: host, port: port) else {
            return DialerError.badConfig("sudoku UDP 目标地址非法：\(host):\(port)")
        }
        var frame = Data(capacity: 4 + address.count + payload.count)
        frame.append(UInt8((address.count >> 8) & 0xff))
        frame.append(UInt8(address.count & 0xff))
        frame.append(UInt8((payload.count >> 8) & 0xff))
        frame.append(UInt8(payload.count & 0xff))
        frame.append(address)
        frame.append(payload)

        writeLock.lock()
        defer { writeLock.unlock() }
        do {
            try session.writeApp([UInt8](frame))
            return nil
        } catch {
            fail(error)
            return error
        }
    }

    func receive() -> (payload: Data, address: String)? {
        guard !isClosed else { return nil }
        readLock.lock()
        defer { readLock.unlock() }
        do {
            let header = try readFull(4)
            let bytes = [UInt8](header)
            let addressLength = Int(bytes[0]) << 8 | Int(bytes[1])
            let payloadLength = Int(bytes[2]) << 8 | Int(bytes[3])
            guard addressLength >= 1, addressLength <= Self.maxAddressLength else {
                throw SudokuCoreError.message("UoT 地址长度非法 \(addressLength)")
            }
            guard payloadLength <= Self.maxPayload else {
                throw SudokuCoreError.message("UoT 载荷长度非法 \(payloadLength)")
            }
            let addressBytes = try readFull(addressLength)
            guard let address = Self.decodeAddress([UInt8](addressBytes)) else {
                throw SudokuCoreError.message("UoT 地址无法解析")
            }
            let payload = try readFull(payloadLength)
            return (payload, address)
        } catch SudokuCoreError.eof {
            close()
            return nil
        } catch {
            fail(error)
            return nil
        }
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
        let alreadyClosed = closed
        closed = true
        state.unlock()
        if !alreadyClosed {
            SDPDialerLog.log("sudoku udp 失败：\(error)")
        }
        session.cancel()
    }

    private func readFull(_ n: Int) throws -> Data {
        var out = Data(capacity: n)
        while out.count < n {
            let part = try session.readApp(max: n - out.count)
            if part.isEmpty { throw SudokuCoreError.eof }
            out.append(contentsOf: part)
        }
        return out
    }

    // MARK: - SOCKS5 地址编解码

    /// "host:port" 的 SOCKS5 编码：IPv4 / IPv6 字面量按族编码，其余按域名
    /// （长度上限 255）。与 mihomo `AppendAddress` 的行为一致。
    static func encodeAddress(host: String, port: UInt16) -> Data? {
        guard port > 0, !host.isEmpty else { return nil }
        var out = Data()
        var v4 = in_addr()
        if host.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 {
            out.append(0x01)
            withUnsafeBytes(of: &v4) { out.append(contentsOf: $0) }
        } else {
            var v6 = in6_addr()
            if host.withCString({ inet_pton(AF_INET6, $0, &v6) }) == 1 {
                out.append(0x04)
                withUnsafeBytes(of: &v6) { out.append(contentsOf: $0) }
            } else {
                let name = Array(host.utf8)
                guard !name.isEmpty, name.count <= 255 else { return nil }
                out.append(0x03)
                out.append(UInt8(name.count))
                out.append(contentsOf: name)
            }
        }
        out.append(UInt8(port >> 8))
        out.append(UInt8(port & 0xff))
        return out
    }

    /// SOCKS5 地址 → "host:port"（IPv6 加方括号）。地址里多出的填充字节
    /// （服务端允许 addrLen 大于真实地址长度）会被忽略。
    static func decodeAddress(_ bytes: [UInt8]) -> String? {
        guard let type = bytes.first else { return nil }
        var offset = 1
        let host: String
        switch type {
        case 0x01:
            guard bytes.count >= offset + 4 else { return nil }
            host = bytes[offset..<(offset + 4)].map(String.init).joined(separator: ".")
            offset += 4
        case 0x04:
            guard bytes.count >= offset + 16 else { return nil }
            var addr = in6_addr()
            withUnsafeMutableBytes(of: &addr) { raw in
                for i in 0..<16 { raw[i] = bytes[offset + i] }
            }
            var text = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            guard inet_ntop(AF_INET6, &addr, &text, socklen_t(INET6_ADDRSTRLEN)) != nil else {
                return nil
            }
            host = String(cString: text)
            offset += 16
        case 0x03:
            guard bytes.count >= offset + 1 else { return nil }
            let length = Int(bytes[offset])
            offset += 1
            guard length >= 1, bytes.count >= offset + length else { return nil }
            host = String(decoding: bytes[offset..<(offset + length)], as: UTF8.self)
            offset += length
        default:
            return nil
        }
        guard bytes.count >= offset + 2 else { return nil }
        let port = UInt16(bytes[offset]) << 8 | UInt16(bytes[offset + 1])
        if type == 0x04 {
            return "[\(host)]:\(port)"
        }
        return "\(host):\(port)"
    }
}
