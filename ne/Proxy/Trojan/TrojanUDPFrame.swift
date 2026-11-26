import Darwin
import Foundation
import Network

/// Trojan UDP 的帧格式：[ATYP+ADDR+PORT][length(2)][CRLF][payload]。
enum TrojanUDPFrame {
    static let maxChunkSize = 8192

    enum ParseResult: Equatable {
        case frame(host: String, port: UInt16, payload: Data)
        case needMore
        case malformed(String)
    }

    static func encodeFrames(host: String, port: UInt16, payload: Data) -> [Data]? {
        guard let address = SOCKS5Address.encode(host: host, port: port) else { return nil }
        if payload.isEmpty {
            var out = Data(capacity: address.count + 4)
            out.append(contentsOf: address)
            out.append(contentsOf: [0x00, 0x00, 0x0D, 0x0A])
            return [out]
        }
        let chunkCount = (payload.count + maxChunkSize - 1) / maxChunkSize
        var frames: [Data] = []
        frames.reserveCapacity(chunkCount)
        let addrCount = address.count
        payload.withUnsafeBytes { rawPayload in
            let pBase = rawPayload.bindMemory(to: UInt8.self).baseAddress
            var pos = 0
            while pos < payload.count {
                let count = min(maxChunkSize, payload.count - pos)
                var out = Data(count: addrCount + 4 + count)
                out.withUnsafeMutableBytes { rawOut in
                    guard let dst = rawOut.bindMemory(to: UInt8.self).baseAddress else { return }
                    address.withUnsafeBufferPointer { addrBuf in
                        if let aBase = addrBuf.baseAddress {
                            memcpy(dst, aBase, addrCount)
                        }
                    }
                    dst[addrCount] = UInt8(count >> 8)
                    dst[addrCount + 1] = UInt8(count & 0xff)
                    dst[addrCount + 2] = 0x0D
                    dst[addrCount + 3] = 0x0A
                    if let pBase, count > 0 {
                        memcpy(dst.advanced(by: addrCount + 4), pBase.advanced(by: pos), count)
                    }
                }
                frames.append(out)
                pos += count
            }
        }
        return frames
    }

    /// 单次分配打包一个或多个 Trojan UDP 帧（超 8192B 自动按 maxChunkSize 切分并连续写入同一 Data）。
    static func encode(host: String, port: UInt16, payload: Data) -> Data? {
        guard let address = SOCKS5Address.encode(host: host, port: port) else { return nil }
        let addrCount = address.count
        let headerLen = addrCount + 4
        if payload.isEmpty {
            var out = Data(count: headerLen)
            out.withUnsafeMutableBytes { rawOut in
                guard let dst = rawOut.bindMemory(to: UInt8.self).baseAddress else { return }
                address.withUnsafeBufferPointer { addrBuf in
                    if let aBase = addrBuf.baseAddress {
                        memcpy(dst, aBase, addrCount)
                    }
                }
                dst[addrCount] = 0x00
                dst[addrCount + 1] = 0x00
                dst[addrCount + 2] = 0x0D
                dst[addrCount + 3] = 0x0A
            }
            return out
        }
        let chunkCount = (payload.count + maxChunkSize - 1) / maxChunkSize
        let totalLen = chunkCount * headerLen + payload.count
        var out = Data(count: totalLen)
        out.withUnsafeMutableBytes { rawOut in
            guard let dst = rawOut.bindMemory(to: UInt8.self).baseAddress else { return }
            address.withUnsafeBufferPointer { addrBuf in
                let aBase = addrBuf.baseAddress
                payload.withUnsafeBytes { rawPayload in
                    let pBase = rawPayload.bindMemory(to: UInt8.self).baseAddress
                    var srcPos = 0
                    var dstPos = 0
                    while srcPos < payload.count {
                        let count = min(maxChunkSize, payload.count - srcPos)
                        if let aBase {
                            memcpy(dst.advanced(by: dstPos), aBase, addrCount)
                        }
                        dst[dstPos + addrCount] = UInt8(count >> 8)
                        dst[dstPos + addrCount + 1] = UInt8(count & 0xff)
                        dst[dstPos + addrCount + 2] = 0x0D
                        dst[dstPos + addrCount + 3] = 0x0A
                        if let pBase, count > 0 {
                            memcpy(dst.advanced(by: dstPos + headerLen), pBase.advanced(by: srcPos), count)
                        }
                        dstPos += headerLen + count
                        srcPos += count
                    }
                }
            }
        }
        return out
    }

    /// 零拷贝游标解析：直接从 `buffer` 的 `offset` 位置解析下一帧，不复制整个缓冲到 `[UInt8]`。
    static func parseResult(_ buffer: Data, offset: inout Int) -> ParseResult {
        let total = buffer.count
        guard offset < total else { return .needMore }
        let remaining = total - offset
        return buffer.withUnsafeBytes { rawBuf -> ParseResult in
            guard let rawBase = rawBuf.bindMemory(to: UInt8.self).baseAddress else {
                return .needMore
            }
            let base = rawBase.advanced(by: offset)
            let first = base[0]
            var cur = 1
            let host: String
            switch first {
            case 0x01:
                guard remaining >= 1 + 4 + 2 + 2 + 2 else { return .needMore }
                host = "\(base[1]).\(base[2]).\(base[3]).\(base[4])"
                cur = 5
            case 0x03:
                guard remaining >= 2 else { return .needMore }
                let length = Int(base[1])
                guard remaining >= 2 + length + 2 + 2 + 2 else { return .needMore }
                host = String(decoding: UnsafeBufferPointer(start: base.advanced(by: 2), count: length),
                              as: UTF8.self)
                cur = 2 + length
            case 0x04:
                guard remaining >= 1 + 16 + 2 + 2 + 2 else { return .needMore }
                var addr = in6_addr()
                withUnsafeMutableBytes(of: &addr) { dst in
                    if let dstBase = dst.baseAddress {
                        memcpy(dstBase, base.advanced(by: 1), 16)
                    }
                }
                var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN))
                host = String(cString: buf)
                cur = 17
            default:
                return .malformed("未知 ATYP \(first)")
            }
            guard remaining >= cur + 2 + 2 + 2 else { return .needMore }
            let port = UInt16(base[cur]) << 8 | UInt16(base[cur + 1])
            cur += 2
            let length = Int(base[cur]) << 8 | Int(base[cur + 1])
            cur += 2
            guard base[cur] == 0x0D, base[cur + 1] == 0x0A else {
                return .malformed("Trojan UDP 帧缺少 CRLF")
            }
            cur += 2
            guard remaining >= cur + length else { return .needMore }
            let payload = length > 0 ? Data(bytes: base.advanced(by: cur), count: length) : Data()
            offset += cur + length
            return .frame(host: host, port: port, payload: payload)
        }
    }

    static func parseResult(_ buffer: inout Data) -> ParseResult {
        var offset = 0
        let result = parseResult(buffer, offset: &offset)
        if offset > 0 {
            buffer.removeFirst(offset)
        }
        return result
    }

    static func parse(_ buffer: inout Data) -> (host: String, port: UInt16, payload: Data)? {
        switch parseResult(&buffer) {
        case .frame(let host, let port, let payload):
            return (host, port, payload)
        case .needMore, .malformed:
            return nil
        }
    }
}
