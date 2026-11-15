import Foundation

/// 全内核共用的大端二进制读写。
///
/// 只放真正复用的部分：`Data` 上散落的同名扩展会互相冲突（Swift 里
/// private extension 的成员仍参与类型成员重名检查）。
extension Data {
    mutating func appendUInt16(_ value: UInt16) {
        append(UInt8((value >> 8) & 0xFF))
        append(UInt8(value & 0xFF))
    }

    mutating func appendUInt32(_ value: UInt32) {
        append(UInt8((value >> 24) & 0xFF))
        append(UInt8((value >> 16) & 0xFF))
        append(UInt8((value >> 8) & 0xFF))
        append(UInt8(value & 0xFF))
    }

    mutating func appendUInt64(_ value: UInt64) {
        append(UInt8((value >> 56) & 0xFF))
        append(UInt8((value >> 48) & 0xFF))
        append(UInt8((value >> 40) & 0xFF))
        append(UInt8((value >> 32) & 0xFF))
        append(UInt8((value >> 24) & 0xFF))
        append(UInt8((value >> 16) & 0xFF))
        append(UInt8((value >> 8) & 0xFF))
        append(UInt8(value & 0xFF))
    }

    // `Data` 的切片（SubSequence 也是 Data）startIndex 可能不是 0，
    // 所以偏移一律相对 startIndex 计算——否则对切片调用会直接越界崩溃。
    func readUInt16(at offset: Int) -> UInt16 {
        let index = startIndex + offset
        return (UInt16(self[index]) << 8) | UInt16(self[index + 1])
    }

    func readUInt32(at offset: Int) -> UInt32 {
        let index = startIndex + offset
        return (UInt32(self[index]) << 24)
            | (UInt32(self[index + 1]) << 16)
            | (UInt32(self[index + 2]) << 8)
            | UInt32(self[index + 3])
    }

    func readUInt64(at offset: Int) -> UInt64 {
        let index = startIndex + offset
        return (UInt64(self[index]) << 56)
            | (UInt64(self[index + 1]) << 48)
            | (UInt64(self[index + 2]) << 40)
            | (UInt64(self[index + 3]) << 32)
            | (UInt64(self[index + 4]) << 24)
            | (UInt64(self[index + 5]) << 16)
            | (UInt64(self[index + 6]) << 8)
            | UInt64(self[index + 7])
    }

    mutating func appendString(_ value: String) throws {
        let bytes = Data(value.utf8)
        guard bytes.count <= Int(UInt16.max) else {
            throw FrameCodecError.malformedPayload
        }
        appendUInt16(UInt16(bytes.count))
        append(bytes)
    }

    mutating func appendOptionalString(_ value: String?) throws {
        guard let value else {
            append(0)
            return
        }
        append(1)
        try appendString(value)
    }

    mutating func appendDataField(_ value: Data) {
        appendUInt32(UInt32(value.count))
        append(value)
    }

    func ipv4String(at offset: Int) -> String {
        let index = startIndex + offset
        return "\(self[index]).\(self[index + 1]).\(self[index + 2]).\(self[index + 3])"
    }
}

extension Data {
    /// 点分/冒号形式的地址文本，用于路由与日志。
    func ipv6String(at offset: Int) -> String {
        var groups: [String] = []
        let base = startIndex + offset
        for index in stride(from: base, to: base + 16, by: 2) {
            let value = (UInt16(self[index]) << 8) | UInt16(self[index + 1])
            groups.append(String(value, radix: 16))
        }
        return groups.joined(separator: ":")
    }
}
