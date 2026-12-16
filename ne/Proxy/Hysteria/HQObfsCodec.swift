import CryptoKit
import Foundation
import Security

/// 包连接层混淆（QUIC 无感知），纯 Swift 实现，替代原 `HysteriaQUICC.mm`。
///
/// 支持 Hysteria2 的 salamander / gecko 与 Hysteria v1 的 xplus / wechat：
///   - salamander：out = salt(8) || (payload XOR BLAKE2b256(PSK || salt))
///   - gecko：在 salamander 之上把 QUIC 长头包（首字节 bit7=1）拆成 2..8 片，
///     每片加 5 字节头 + 随机 padding，使线上包落在 [minPacket, maxPacket]
///   - xplus（v1）：out = salt(16) || (payload XOR SHA256(PSK || salt))
///   - wechat（v1）：13 字节视频通话头（a1 08 | u32 sn | 00 10 11 18 30 22 30），
///     配 PSK 时头之后再做 XPlus。
final class HQObfsCodec: @unchecked Sendable {
    private enum Kind {
        case salamander
        case gecko
        case xplus
        case wechat
    }

    private struct GeoEntry {
        var chunks: [[UInt8]]
        var received: [Bool]
        var count: Int = 0
        var total: UInt8
        var deadlineNs: UInt64
        var byteCount: Int = 0
    }

    private static let maxGeoReassembledBytes = 64 * 1024

    private let kind: Kind
    private let psk: [UInt8]
    private let minPacket: Int
    private let maxPacket: Int
    private let stateLock = NSLock()
    private var nextMessageID: UInt8 = 0
    private var wechatSN: UInt32 = 0
    private var geoEntries: [UInt8: GeoEntry] = [:]
    private var geoOrder: [UInt8] = []

    init?(type: String, password: String, minPacket: Int, maxPacket: Int) {
        let resolvedKind: Kind
        switch type {
        case "salamander":
            resolvedKind = .salamander
        case "gecko":
            resolvedKind = .gecko
        case "xplus":
            resolvedKind = .xplus
        case "wechat":
            resolvedKind = .wechat
        default:
            return nil
        }
        if (resolvedKind == .salamander || resolvedKind == .xplus) && password.isEmpty {
            return nil
        }
        let resolvedMin = minPacket > 0 ? minPacket : 512
        let resolvedMax = min(maxPacket > 0 ? maxPacket : 1200, 65535)
        guard resolvedMin <= resolvedMax else { return nil }
        self.kind = resolvedKind
        self.psk = Array(password.utf8)
        self.minPacket = resolvedMin
        self.maxPacket = resolvedMax
        if resolvedKind == .gecko {
            self.nextMessageID = UInt8(truncatingIfNeeded: Self.randomUInt32())
        } else if resolvedKind == .wechat {
            self.wechatSN = Self.randomUInt32() & 0xFFFF
        }
    }

    func wrapOutgoing(_ packet: Data) -> [Data] {
        let bytes = Array(packet)
        if bytes.isEmpty {
            return [packet]
        }
        switch kind {
        case .xplus:
            return [Data(xplusWrap(bytes))]
        case .wechat:
            return [Data(wechatWrap(bytes))]
        case .salamander:
            return [Data(salamanderWrap(bytes))]
        case .gecko:
            if (bytes[0] & 0x80) == 0 {
                return [Data(salamanderWrap(bytes))]
            }
            let chunks = 2 + Int(Self.randomUInt32() % 7)
            let chunkSize = bytes.count / chunks
            stateLock.lock()
            let msgID = nextMessageID
            nextMessageID &+= 1
            stateLock.unlock()
            var result: [Data] = []
            result.reserveCapacity(chunks)
            for i in 0..<chunks {
                let start = min(i * chunkSize, bytes.count)
                let end = (i == chunks - 1) ? bytes.count : min(start + chunkSize, bytes.count)
                let chunkLen = max(0, end - start)
                let base = 8 + 5 + chunkLen
                var padLen: UInt16 = 0
                if base <= maxPacket {
                    let lo = max(minPacket, base)
                    if lo <= maxPacket {
                        let span = UInt32(maxPacket - lo + 1)
                        padLen = UInt16((lo - base) + Int(Self.randomUInt32() % span))
                    }
                }
                var frame = [UInt8](repeating: 0, count: 5 + Int(padLen) + chunkLen)
                frame[0] = 0x80
                frame[1] = msgID
                frame[2] = UInt8((i << 4) | (chunks & 0x0f))
                frame[3] = UInt8(padLen >> 8)
                frame[4] = UInt8(padLen & 0xff)
                if padLen > 0 {
                    Self.fillRandom(&frame, offset: 5, count: Int(padLen))
                }
                if chunkLen > 0 {
                    frame.replaceSubrange(
                        (5 + Int(padLen))..<(5 + Int(padLen) + chunkLen),
                        with: bytes[start..<end]
                    )
                }
                result.append(Data(salamanderWrap(frame)))
            }
            return result
        }
    }

    func unwrapIncoming(_ packet: Data) -> Data? {
        let bytes = Array(packet)
        switch kind {
        case .xplus:
            guard let out = xplusUnwrap(bytes), !out.isEmpty else { return nil }
            return Data(out)
        case .wechat:
            guard let out = wechatUnwrap(bytes), !out.isEmpty else { return nil }
            return Data(out)
        case .salamander:
            guard let out = salamanderUnwrap(bytes), !out.isEmpty else { return nil }
            return Data(out)
        case .gecko:
            guard let plain = salamanderUnwrap(bytes), !plain.isEmpty else { return nil }
            if (plain[0] & 0x80) == 0 {
                return Data(plain)
            }
            guard plain.count >= 5 else { return nil }
            let msgID = plain[1]
            let chunkIdx = Int(plain[2] >> 4)
            let total = plain[2] & 0x0f
            let padLen = (Int(plain[3]) << 8) | Int(plain[4])
            guard total >= 2, total <= 8, chunkIdx < Int(total) else { return nil }
            guard 5 + padLen <= plain.count else { return nil }
            let payload = Array(plain[(5 + padLen)..<plain.count])

            let now = Self.nowNs()
            stateLock.lock()
            defer { stateLock.unlock() }
            for key in Array(geoEntries.keys) {
                if let e = geoEntries[key], e.deadlineNs < now {
                    geoEntries.removeValue(forKey: key)
                    geoOrder.removeAll { $0 == key }
                }
            }
            if var existing = geoEntries[msgID] {
                guard existing.total == total else { return nil }
                guard !existing.received[chunkIdx] else { return nil }
                guard existing.byteCount <= Self.maxGeoReassembledBytes - payload.count else {
                    return nil
                }
                existing.chunks[chunkIdx] = payload
                existing.received[chunkIdx] = true
                existing.count += 1
                existing.byteCount += payload.count
                if existing.count < Int(existing.total) {
                    geoEntries[msgID] = existing
                    return nil
                }
                var out: [UInt8] = []
                out.reserveCapacity(existing.byteCount)
                for c in existing.chunks { out.append(contentsOf: c) }
                geoEntries.removeValue(forKey: msgID)
                geoOrder.removeAll { $0 == msgID }
                return out.isEmpty ? nil : Data(out)
            } else {
                guard payload.count <= Self.maxGeoReassembledBytes else { return nil }
                if geoEntries.count >= 64, let oldest = geoOrder.first {
                    geoEntries.removeValue(forKey: oldest)
                    geoOrder.removeFirst()
                }
                var entry = GeoEntry(
                    chunks: Array(repeating: [], count: Int(total)),
                    received: Array(repeating: false, count: Int(total)),
                    count: 1,
                    total: total,
                    deadlineNs: now &+ 8_000_000_000,
                    byteCount: payload.count
                )
                entry.chunks[chunkIdx] = payload
                entry.received[chunkIdx] = true
                geoEntries[msgID] = entry
                geoOrder.append(msgID)
                return nil
            }
        }
    }

    // MARK: - Private helpers

    private func xplusWrap(_ data: [UInt8]) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: data.count + 16)
        Self.fillRandom(&out, offset: 0, count: 16)
        var keyInput = psk
        keyInput.append(contentsOf: out[0..<16])
        let key = Array(SHA256.hash(data: keyInput))
        for i in 0..<data.count {
            out[16 + i] = data[i] ^ key[i % 32]
        }
        return out
    }

    private func xplusUnwrap(_ data: [UInt8]) -> [UInt8]? {
        guard data.count > 16 else { return nil }
        var keyInput = psk
        keyInput.append(contentsOf: data[0..<16])
        let key = Array(SHA256.hash(data: keyInput))
        var out = [UInt8](repeating: 0, count: data.count - 16)
        for i in 16..<data.count {
            out[i - 16] = data[i] ^ key[(i - 16) % 32]
        }
        return out
    }

    private func wechatWrap(_ data: [UInt8]) -> [UInt8] {
        stateLock.lock()
        let sn = wechatSN
        wechatSN &+= 1
        stateLock.unlock()
        var out: [UInt8] = [
            0xa1, 0x08,
            UInt8(truncatingIfNeeded: sn >> 24),
            UInt8(truncatingIfNeeded: sn >> 16),
            UInt8(truncatingIfNeeded: sn >> 8),
            UInt8(truncatingIfNeeded: sn),
            0x00, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30,
        ]
        if psk.isEmpty {
            out.append(contentsOf: data)
        } else {
            out.append(contentsOf: xplusWrap(data))
        }
        return out
    }

    private func wechatUnwrap(_ data: [UInt8]) -> [UInt8]? {
        guard data.count > 13 else { return nil }
        let body = Array(data[13...])
        if psk.isEmpty { return body }
        return xplusUnwrap(body)
    }

    private func salamanderWrap(_ data: [UInt8]) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: data.count + 8)
        Self.fillRandom(&out, offset: 0, count: 8)
        var keyInput = psk
        keyInput.append(contentsOf: out[0..<8])
        let key = SnellBlake2b.hash(keyInput, digestLength: 32)
        for i in 0..<data.count {
            out[8 + i] = data[i] ^ key[i % 32]
        }
        return out
    }

    private func salamanderUnwrap(_ data: [UInt8]) -> [UInt8]? {
        guard data.count > 8 else { return nil }
        var keyInput = psk
        keyInput.append(contentsOf: data[0..<8])
        let key = SnellBlake2b.hash(keyInput, digestLength: 32)
        var out = [UInt8](repeating: 0, count: data.count - 8)
        for i in 8..<data.count {
            out[i - 8] = data[i] ^ key[(i - 8) % 32]
        }
        return out
    }

    private static func fillRandom(_ buf: inout [UInt8], offset: Int, count: Int) {
        guard count > 0 else { return }
        let status = buf.withUnsafeMutableBytes { raw -> OSStatus in
            let ptr = raw.baseAddress!.advanced(by: offset)
            return SecRandomCopyBytes(kSecRandomDefault, count, ptr)
        }
        guard status != errSecSuccess else { return }
        var rng = SystemRandomNumberGenerator()
        buf.withUnsafeMutableBytes { raw in
            let bytes = raw.bindMemory(to: UInt8.self)
            let ptr = bytes.baseAddress!.advanced(by: offset)
            for i in 0..<count {
                ptr[i] = UInt8(truncatingIfNeeded: rng.next())
            }
        }
    }

    private static func randomUInt32() -> UInt32 {
        var value: UInt32 = 0
        let status = SecRandomCopyBytes(kSecRandomDefault, MemoryLayout<UInt32>.size, &value)
        if status != errSecSuccess {
            var rng = SystemRandomNumberGenerator()
            value = UInt32(truncatingIfNeeded: rng.next())
        }
        return value
    }

    private static func nowNs() -> UInt64 {
        var ts = timespec()
        clock_gettime(CLOCK_MONOTONIC, &ts)
        return UInt64(ts.tv_sec) &* 1_000_000_000 &+ UInt64(ts.tv_nsec)
    }
}
