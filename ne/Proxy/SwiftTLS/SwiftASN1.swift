//
// SwiftASN1.swift
// 纯 Swift ASN.1 DER/BER 编解码、常用 OID 表与 PEM 编解码。
// 零 BoringSSL / C++ 依赖，兼容 Swift 6 strict concurrency。
//

import Foundation

// MARK: - 错误定义

public enum SwiftASN1Error: Error, LocalizedError, Sendable {
    case unexpectedEOF
    case invalidTag(UInt8)
    case invalidLength
    case indefiniteLengthNotAllowed
    case trailingData(Int)
    case invalidOID(String)
    case invalidEncoding(String)
    case typeMismatch(expected: String, actual: UInt8)

    public var errorDescription: String? {
        switch self {
        case .unexpectedEOF:
            return "ASN.1 数据意外截断"
        case .invalidTag(let tag):
            return String(format: "ASN.1 非法标签 0x%02x", tag)
        case .invalidLength:
            return "ASN.1 非法长度字段"
        case .indefiniteLengthNotAllowed:
            return "DER 不允许不定长编码"
        case .trailingData(let count):
            return "ASN.1 存在 \(count) 字节尾部多余数据"
        case .invalidOID(let oid):
            return "非法 OID：\(oid)"
        case .invalidEncoding(let detail):
            return "ASN.1 编码错误：\(detail)"
        case .typeMismatch(let expected, let actual):
            return String(format: "ASN.1 类型不匹配：期望 %@，实际 0x%02x", expected, actual)
        }
    }
}

// MARK: - 常用 OID 常量

public enum ASN1OID {
    // 签名算法
    public static let rsaEncryption = "1.2.840.113549.1.1.1"
    public static let sha1WithRSAEncryption = "1.2.840.113549.1.1.5"
    public static let rsaPSS = "1.2.840.113549.1.1.10"
    public static let sha256WithRSAEncryption = "1.2.840.113549.1.1.11"
    public static let sha384WithRSAEncryption = "1.2.840.113549.1.1.12"
    public static let sha512WithRSAEncryption = "1.2.840.113549.1.1.13"

    public static let ecPublicKey = "1.2.840.10045.2.1"
    public static let ecdsaWithSHA256 = "1.2.840.10045.4.3.2"
    public static let ecdsaWithSHA384 = "1.2.840.10045.4.3.3"
    public static let ecdsaWithSHA512 = "1.2.840.10045.4.3.4"

    public static let prime256v1 = "1.2.840.10045.3.1.7"
    public static let secp384r1 = "1.3.132.0.34"
    public static let secp521r1 = "1.3.132.0.35"

    public static let ed25519 = "1.3.101.112"
    public static let ed448 = "1.3.101.113"

    // 摘要算法
    public static let sha1 = "1.3.14.3.2.26"
    public static let sha256 = "2.16.840.1.101.3.4.2.1"
    public static let sha384 = "2.16.840.1.101.3.4.2.2"
    public static let sha512 = "2.16.840.1.101.3.4.2.3"

    // X.500 DN 属性
    public static let commonName = "2.5.4.3"
    public static let surname = "2.5.4.4"
    public static let serialNumber = "2.5.4.5"
    public static let countryName = "2.5.4.6"
    public static let localityName = "2.5.4.7"
    public static let stateOrProvinceName = "2.5.4.8"
    public static let streetAddress = "2.5.4.9"
    public static let organizationName = "2.5.4.10"
    public static let organizationalUnitName = "2.5.4.11"
    public static let title = "2.5.4.12"
    public static let givenName = "2.5.4.42"
    public static let emailAddress = "1.2.840.113549.1.9.1"
    public static let domainComponent = "0.9.2342.19200300.100.1.25"
    public static let userId = "0.9.2342.19200300.100.1.1"

    // X.509 v3 扩展
    public static let subjectKeyIdentifier = "2.5.29.14"
    public static let keyUsage = "2.5.29.15"
    public static let subjectAltName = "2.5.29.17"
    public static let basicConstraints = "2.5.29.19"
    public static let authorityKeyIdentifier = "2.5.29.35"
    public static let extKeyUsage = "2.5.29.37"

    // EKU
    public static let ekuServerAuth = "1.3.6.1.5.5.7.3.1"
    public static let ekuClientAuth = "1.3.6.1.5.5.7.3.2"
    public static let ekuCodeSigning = "1.3.6.1.5.5.7.3.3"
    public static let ekuEmailProtection = "1.3.6.1.5.5.7.3.4"
    public static let ekuTimeStamping = "1.3.6.1.5.5.7.3.8"
    public static let ekuOCSPSigning = "1.3.6.1.5.5.7.3.9"

    // PKCS#7 / PKCS#9 / PKCS#12 / PKCS#5
    public static let pkcs7Data = "1.2.840.113549.1.7.1"
    public static let pkcs7EncryptedData = "1.2.840.113549.1.7.6"

    public static let pkcs9FriendlyName = "1.2.840.113549.1.9.20"
    public static let pkcs9LocalKeyId = "1.2.840.113549.1.9.21"
    public static let pkcs9CertTypesX509 = "1.2.840.113549.1.9.22.1"

    public static let pkcs12KeyBag = "1.2.840.113549.1.12.10.1.1"
    public static let pkcs12ShroudedKeyBag = "1.2.840.113549.1.12.10.1.2"
    public static let pkcs12CertBag = "1.2.840.113549.1.12.10.1.3"
    public static let pkcs12SafeContentsBag = "1.2.840.113549.1.12.10.1.6"

    // PBE / PBES2 / PBKDF2 / HMAC / Cipher
    public static let pbes2 = "1.2.840.113549.1.5.13"
    public static let pbkdf2 = "1.2.840.113549.1.5.12"
    public static let hmacWithSHA1 = "1.2.840.113549.2.7"
    public static let hmacWithSHA256 = "1.2.840.113549.2.9"
    public static let hmacWithSHA384 = "1.2.840.113549.2.10"
    public static let hmacWithSHA512 = "1.2.840.113549.2.11"

    public static let aes128CBC = "2.16.840.1.101.3.4.1.2"
    public static let aes192CBC = "2.16.840.1.101.3.4.1.22"
    public static let aes256CBC = "2.16.840.1.101.3.4.1.42"
    public static let desEDE3CBC = "1.2.840.113549.3.7"

    // 传统 PKCS#12 PBE
    public static let pbeWithSHAAnd3KeyTripleDESCBC = "1.2.840.113549.1.12.1.3"
    public static let pbeWithSHAAnd2KeyTripleDESCBC = "1.2.840.113549.1.12.1.4"
    public static let pbeWithSHAAnd128BitRC2CBC = "1.2.840.113549.1.12.1.5"
    public static let pbeWithSHAAnd40BitRC2CBC = "1.2.840.113549.1.12.1.6"

    /// OpenSSL short name 映射（与 XN_FLAG_FN_SN 一致）。
    public static let dnShortNames: [String: String] = [
        commonName: "CN",
        surname: "SN",
        serialNumber: "serialNumber",
        countryName: "C",
        localityName: "L",
        stateOrProvinceName: "ST",
        streetAddress: "street",
        organizationName: "O",
        organizationalUnitName: "OU",
        title: "title",
        givenName: "GN",
        emailAddress: "emailAddress",
        domainComponent: "DC",
        userId: "UID",
    ]
}

// MARK: - ASN.1 节点与解析器（支持 DER 与 BER 不定长）

public struct ASN1Node: Sendable {
    public let tag: UInt8
    public let isConstructed: Bool
    /// 内容字节（不含 tag/length；对于不定长构造节点不含结尾 00 00）。
    public let value: Data
    /// 完整原始 TLV 字节。
    public let encoded: Data
    /// 若为构造类型，包含子节点；原始类型为空数组。
    public let children: [ASN1Node]

    public var tagClass: UInt8 { (tag & 0xC0) >> 6 }
    public var tagNumber: UInt8 { tag & 0x1F }

    public var isContextSpecific: Bool { tagClass == 2 }

    public func expectTag(_ expected: UInt8, name: String) throws -> ASN1Node {
        guard tag == expected else {
            throw SwiftASN1Error.typeMismatch(expected: name, actual: tag)
        }
        return self
    }

    public func asBoolean() throws -> Bool {
        guard tag == 0x01, value.count == 1 else {
            throw SwiftASN1Error.typeMismatch(expected: "BOOLEAN", actual: tag)
        }
        return value[value.startIndex] != 0
    }

    public func asIntegerBytes() throws -> Data {
        guard tag == 0x02, !value.isEmpty else {
            throw SwiftASN1Error.typeMismatch(expected: "INTEGER", actual: tag)
        }
        return value
    }

    public func asPositiveBigIntBytes() throws -> Data {
        let raw = try asIntegerBytes()
        if raw.count > 1 && raw[raw.startIndex] == 0x00 {
            return Data(raw.dropFirst())
        }
        return raw
    }

    public func asInt() throws -> Int {
        let raw = try asIntegerBytes()
        guard raw.count <= MemoryLayout<Int>.size else {
            throw SwiftASN1Error.invalidEncoding("INTEGER 溢出 Int")
        }
        var result: Int = (raw[raw.startIndex] & 0x80) != 0 ? -1 : 0
        for b in raw {
            result = (result << 8) | Int(b)
        }
        return result
    }

    public func asBitString() throws -> (unusedBits: UInt8, bytes: Data) {
        guard tag == 0x03, !value.isEmpty else {
            throw SwiftASN1Error.typeMismatch(expected: "BIT STRING", actual: tag)
        }
        let unused = value[value.startIndex]
        guard unused <= 7 else {
            throw SwiftASN1Error.invalidEncoding("BIT STRING unusedBits 超界: \(unused)")
        }
        return (unused, Data(value.dropFirst()))
    }

    /// 解析 OCTET STRING（兼容 BER 构造分段 OCTET STRING）。
    public func asOctetString() throws -> Data {
        guard (tag & 0xDF) == 0x04 else {
            throw SwiftASN1Error.typeMismatch(expected: "OCTET STRING", actual: tag)
        }
        if !isConstructed {
            return value
        }
        var combined = Data()
        for child in children {
            combined.append(try child.asOctetString())
        }
        return combined
    }

    public func asOID() throws -> String {
        guard tag == 0x06, !value.isEmpty else {
            throw SwiftASN1Error.typeMismatch(expected: "OBJECT IDENTIFIER", actual: tag)
        }
        let bytes = [UInt8](value)
        let first = Int(bytes[0])
        var arcs: [UInt64] = []
        if first < 40 {
            arcs.append(0)
            arcs.append(UInt64(first))
        } else if first < 80 {
            arcs.append(1)
            arcs.append(UInt64(first - 40))
        } else {
            arcs.append(2)
            arcs.append(UInt64(first - 80))
        }
        var i = 1
        while i < bytes.count {
            var arc: UInt64 = 0
            var more = true
            var len = 0
            while more {
                guard i < bytes.count else {
                    throw SwiftASN1Error.invalidEncoding("OID 截断")
                }
                let b = bytes[i]
                i += 1
                len += 1
                if len > 9 {
                    throw SwiftASN1Error.invalidEncoding("OID 分量过大")
                }
                arc = (arc << 7) | UInt64(b & 0x7F)
                more = (b & 0x80) != 0
            }
            arcs.append(arc)
        }
        return arcs.map(String.init).joined(separator: ".")
    }

    public func asString() throws -> String {
        switch tag {
        case 0x0C, 0x13, 0x16, 0x1A: // UTF8String, PrintableString, IA5String, VisibleString
            if let s = String(data: value, encoding: .utf8) {
                return s
            }
            return String(decoding: value, as: UTF8.self)
        case 0x14: // TeletexString / T61String
            return String(data: value, encoding: .isoLatin1) ?? String(decoding: value, as: UTF8.self)
        case 0x1E: // BMPString (UTF-16BE)
            guard let s = String(data: value, encoding: .utf16BigEndian) else {
                throw SwiftASN1Error.invalidEncoding("BMPString 解码失败")
            }
            return s
        case 0x1C: // UniversalString (UTF-32BE)
            guard let s = String(data: value, encoding: .utf32BigEndian) else {
                throw SwiftASN1Error.invalidEncoding("UniversalString 解码失败")
            }
            return s
        default:
            throw SwiftASN1Error.typeMismatch(expected: "String", actual: tag)
        }
    }

    public func asDate() throws -> Date {
        guard let str = String(data: value, encoding: .ascii) else {
            throw SwiftASN1Error.invalidEncoding("时间字符串非 ASCII")
        }
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        if tag == 0x17 { // UTCTime: YYMMDDHHMMSSZ
            formatter.dateFormat = str.count == 13 ? "yyMMddHHmmss'Z'" : "yyMMddHHmm'Z'"
            // RFC 5280 §4.1.2.5.1: 00..49 -> 2000..2049, 50..99 -> 1950..1999
            formatter.twoDigitStartDate = Date(timeIntervalSince1970: -631152000) // 1950-01-01T00:00:00Z
            guard let date = formatter.date(from: str) else {
                throw SwiftASN1Error.invalidEncoding("UTCTime 解析失败: \(str)")
            }
            return date
        } else if tag == 0x18 { // GeneralizedTime: YYYYMMDDHHMMSSZ
            formatter.dateFormat = "yyyyMMddHHmmss'Z'"
            if let date = formatter.date(from: str) {
                return date
            }
            formatter.dateFormat = "yyyyMMddHHmmss.SSS'Z'"
            if let date = formatter.date(from: str) {
                return date
            }
            throw SwiftASN1Error.invalidEncoding("GeneralizedTime 解析失败: \(str)")
        }
        throw SwiftASN1Error.typeMismatch(expected: "UTCTime/GeneralizedTime", actual: tag)
    }
}

public enum ASN1Parser {
    /// 解析单个完整 ASN.1 节点（不允许尾部多余字节）。
    public static func parse(_ data: Data, allowBER: Bool = false) throws -> ASN1Node {
        let bytes = [UInt8](data)
        var offset = 0
        let node = try parseNode(bytes: bytes, offset: &offset, allowBER: allowBER, depth: 0)
        if offset != bytes.count {
            throw SwiftASN1Error.trailingData(bytes.count - offset)
        }
        return node
    }

    /// 解析单个 ASN.1 节点并返回消耗的字节数（允许后续数据）。
    public static func parsePrefix(_ data: Data, allowBER: Bool = false) throws -> (ASN1Node, Int) {
        let bytes = [UInt8](data)
        var offset = 0
        let node = try parseNode(bytes: bytes, offset: &offset, allowBER: allowBER, depth: 0)
        return (node, offset)
    }

    /// 解析某个容器内的所有子节点。
    public static func parseChildren(_ data: Data, allowBER: Bool = false) throws -> [ASN1Node] {
        let bytes = [UInt8](data)
        var offset = 0
        var nodes: [ASN1Node] = []
        while offset < bytes.count {
            nodes.append(try parseNode(bytes: bytes, offset: &offset, allowBER: allowBER, depth: 0))
        }
        return nodes
    }

    private static let maxDepth = 64

    private static func parseNode(
        bytes: [UInt8],
        offset: inout Int,
        allowBER: Bool,
        depth: Int
    ) throws -> ASN1Node {
        guard depth <= maxDepth else {
            throw SwiftASN1Error.invalidEncoding("ASN.1 嵌套层数超过上限")
        }
        let start = offset
        guard offset < bytes.count else { throw SwiftASN1Error.unexpectedEOF }
        let tag = bytes[offset]
        offset += 1
        if (tag & 0x1F) == 0x1F {
            // 高标签号：跳过后续标签字节
            var count = 0
            while true {
                guard offset < bytes.count else { throw SwiftASN1Error.unexpectedEOF }
                let b = bytes[offset]
                offset += 1
                count += 1
                if count > 4 { throw SwiftASN1Error.invalidTag(tag) }
                if (b & 0x80) == 0 { break }
            }
        }
        let isConstructed = (tag & 0x20) != 0

        guard offset < bytes.count else { throw SwiftASN1Error.unexpectedEOF }
        let lenByte = bytes[offset]
        offset += 1

        if lenByte == 0x80 {
            // BER 不定长编码：仅允许构造类型
            guard allowBER && isConstructed else {
                throw SwiftASN1Error.indefiniteLengthNotAllowed
            }
            let contentStart = offset
            var children: [ASN1Node] = []
            while true {
                guard offset + 1 < bytes.count else { throw SwiftASN1Error.unexpectedEOF }
                if bytes[offset] == 0x00 && bytes[offset + 1] == 0x00 {
                    let contentEnd = offset
                    offset += 2
                    let value = Data(bytes[contentStart..<contentEnd])
                    let encoded = Data(bytes[start..<offset])
                    return ASN1Node(
                        tag: tag,
                        isConstructed: true,
                        value: value,
                        encoded: encoded,
                        children: children
                    )
                }
                let child = try parseNode(bytes: bytes, offset: &offset, allowBER: allowBER, depth: depth + 1)
                children.append(child)
            }
        }

        let length: Int
        if (lenByte & 0x80) == 0 {
            length = Int(lenByte)
        } else {
            let numLenBytes = Int(lenByte & 0x7F)
            guard numLenBytes > 0 && numLenBytes <= 4 else {
                throw SwiftASN1Error.invalidLength
            }
            guard offset + numLenBytes <= bytes.count else {
                throw SwiftASN1Error.unexpectedEOF
            }
            var l = 0
            for _ in 0..<numLenBytes {
                l = (l << 8) | Int(bytes[offset])
                offset += 1
            }
            length = l
        }

        guard length >= 0 && offset + length <= bytes.count else {
            throw SwiftASN1Error.unexpectedEOF
        }
        let contentStart = offset
        let contentEnd = offset + length
        offset = contentEnd

        let value = Data(bytes[contentStart..<contentEnd])
        let encoded = Data(bytes[start..<contentEnd])

        var children: [ASN1Node] = []
        if isConstructed {
            var childOffset = contentStart
            while childOffset < contentEnd {
                let child = try parseNode(
                    bytes: bytes,
                    offset: &childOffset,
                    allowBER: allowBER,
                    depth: depth + 1
                )
                children.append(child)
            }
            if childOffset != contentEnd {
                throw SwiftASN1Error.invalidLength
            }
        }
        return ASN1Node(
            tag: tag,
            isConstructed: isConstructed,
            value: value,
            encoded: encoded,
            children: children
        )
    }
}

// MARK: - DER 编码器

public enum ASN1DER {
    public static func lengthBytes(_ length: Int) -> Data {
        if length < 0x80 {
            return Data([UInt8(length)])
        } else if length <= 0xFF {
            return Data([0x81, UInt8(length)])
        } else if length <= 0xFFFF {
            return Data([0x82, UInt8((length >> 8) & 0xFF), UInt8(length & 0xFF)])
        } else if length <= 0xFF_FFFF {
            return Data([
                0x83,
                UInt8((length >> 16) & 0xFF),
                UInt8((length >> 8) & 0xFF),
                UInt8(length & 0xFF),
            ])
        } else {
            return Data([
                0x84,
                UInt8((length >> 24) & 0xFF),
                UInt8((length >> 16) & 0xFF),
                UInt8((length >> 8) & 0xFF),
                UInt8(length & 0xFF),
            ])
        }
    }

    public static func tlv(tag: UInt8, content: Data) -> Data {
        var out = Data()
        out.reserveCapacity(1 + 5 + content.count)
        out.append(tag)
        out.append(lengthBytes(content.count))
        out.append(content)
        return out
    }

    public static func sequence(_ elements: [Data]) -> Data {
        var body = Data()
        for el in elements { body.append(el) }
        return tlv(tag: 0x30, content: body)
    }

    public static func set(_ elements: [Data]) -> Data {
        // DER 要求 SET 元素按编码字节字典序排列。
        let sorted = elements.sorted { a, b in
            a.lexicographicallyPrecedes(b)
        }
        var body = Data()
        for el in sorted { body.append(el) }
        return tlv(tag: 0x31, content: body)
    }

    public static func boolean(_ value: Bool) -> Data {
        Data([0x01, 0x01, value ? 0xFF : 0x00])
    }

    public static func null() -> Data {
        Data([0x05, 0x00])
    }

    public static func integer(_ value: Int64) -> Data {
        if value == 0 {
            return Data([0x02, 0x01, 0x00])
        }
        var v = value
        var bytes: [UInt8] = []
        if value > 0 {
            while v > 0 {
                bytes.append(UInt8(v & 0xFF))
                v >>= 8
            }
            bytes.reverse()
            if (bytes[0] & 0x80) != 0 {
                bytes.insert(0x00, at: 0)
            }
        } else {
            while v != -1 {
                bytes.append(UInt8(v & 0xFF))
                v >>= 8
            }
            bytes.reverse()
            if bytes.isEmpty || (bytes[0] & 0x80) == 0 {
                bytes.insert(0xFF, at: 0)
            }
        }
        return tlv(tag: 0x02, content: Data(bytes))
    }

    /// 编码非负大整数（大端字节序）：自动剥离多余前导 0，并在最高位为 1 时补前导 0x00。
    public static func integer(positiveBigEndianBytes raw: Data) -> Data {
        var bytes = [UInt8](raw)
        while bytes.count > 1 && bytes[0] == 0x00 {
            bytes.removeFirst()
        }
        if bytes.isEmpty {
            bytes = [0x00]
        } else if (bytes[0] & 0x80) != 0 {
            bytes.insert(0x00, at: 0)
        }
        return tlv(tag: 0x02, content: Data(bytes))
    }

    public static func octetString(_ data: Data) -> Data {
        tlv(tag: 0x04, content: data)
    }

    public static func bitString(_ data: Data, unusedBits: UInt8 = 0) -> Data {
        var body = Data([unusedBits])
        body.append(data)
        return tlv(tag: 0x03, content: body)
    }

    public static func oid(_ dotted: String) throws -> Data {
        let parts = dotted.split(separator: ".").compactMap { UInt64($0) }
        guard parts.count >= 2, parts[0] <= 2, (parts[0] < 2 ? parts[1] < 40 : true) else {
            throw SwiftASN1Error.invalidOID(dotted)
        }
        var out = Data()
        let first = parts[0] * 40 + parts[1]
        out.append(contentsOf: encodeBase128(first))
        for arc in parts.dropFirst(2) {
            out.append(contentsOf: encodeBase128(arc))
        }
        return tlv(tag: 0x06, content: out)
    }

    private static func encodeBase128(_ value: UInt64) -> [UInt8] {
        if value == 0 { return [0] }
        var v = value
        var bytes: [UInt8] = []
        bytes.append(UInt8(v & 0x7F))
        v >>= 7
        while v > 0 {
            bytes.append(UInt8((v & 0x7F) | 0x80))
            v >>= 7
        }
        return bytes.reversed()
    }

    public static func utf8String(_ string: String) -> Data {
        tlv(tag: 0x0C, content: Data(string.utf8))
    }

    public static func printableString(_ string: String) -> Data {
        tlv(tag: 0x13, content: Data(string.utf8))
    }

    public static func ia5String(_ string: String) -> Data {
        tlv(tag: 0x16, content: Data(string.utf8))
    }

    public static func bmpString(_ string: String) -> Data {
        let utf16 = string.data(using: .utf16BigEndian) ?? Data()
        return tlv(tag: 0x1E, content: utf16)
    }

    public static func x509Time(_ date: Date) -> Data {
        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = TimeZone(secondsFromGMT: 0)!
        let year = cal.component(.year, from: date)
        let formatter = DateFormatter()
        formatter.calendar = cal
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        if year >= 1950 && year <= 2049 {
            formatter.dateFormat = "yyMMddHHmmss'Z'"
            return tlv(tag: 0x17, content: Data(formatter.string(from: date).utf8))
        } else {
            formatter.dateFormat = "yyyyMMddHHmmss'Z'"
            return tlv(tag: 0x18, content: Data(formatter.string(from: date).utf8))
        }
    }

    public static func contextSpecific(_ number: UInt8, constructed: Bool, content: Data) -> Data {
        let tag: UInt8 = 0x80 | (constructed ? 0x20 : 0x00) | (number & 0x1F)
        return tlv(tag: tag, content: content)
    }

    public static func algorithmIdentifier(oid dotted: String, parameters: Data? = nil) throws -> Data {
        var items = [try oid(dotted)]
        if let parameters {
            items.append(parameters)
        }
        return sequence(items)
    }
}

// MARK: - PEM 编解码

public struct SwiftPEMBlock: Sendable {
    public let label: String
    public let data: Data
    public let headers: [(String, String)]
}

public enum SwiftPEM {
    /// 识别加密 PEM 私钥（与 BoringSSLHelpers.h 的 BSSLIsEncryptedPrivateKeyPEM 完全对齐）。
    public static func isEncryptedPrivateKeyPEM(_ pem: String) -> Bool {
        guard !pem.isEmpty else { return false }
        if pem.contains("BEGIN ENCRYPTED PRIVATE KEY") { return true }
        if pem.contains("Proc-Type: 4,ENCRYPTED") { return true }
        if pem.contains("DEK-Info:") { return true }
        return false
    }

    public static func isEncryptedPrivateKeyPEM(_ data: Data) -> Bool {
        guard let str = String(data: data, encoding: .utf8) ?? String(data: data, encoding: .ascii) else {
            return false
        }
        return isEncryptedPrivateKeyPEM(str)
    }

    public static func decodeAll(_ pem: String) -> [SwiftPEMBlock] {
        var blocks: [SwiftPEMBlock] = []
        let lines = pem.replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\r", with: "\n")
            .components(separatedBy: "\n")

        var currentLabel: String?
        var currentHeaders: [(String, String)] = []
        var base64Lines: [String] = []
        var inHeaders = false

        for rawLine in lines {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if currentLabel == nil {
                if line.hasPrefix("-----BEGIN ") && line.hasSuffix("-----") {
                    let start = line.index(line.startIndex, offsetBy: 11)
                    let end = line.index(line.endIndex, offsetBy: -5)
                    if start < end {
                        currentLabel = String(line[start..<end])
                        currentHeaders = []
                        base64Lines = []
                        inHeaders = true
                    }
                }
            } else if let label = currentLabel {
                let endMarker = "-----END \(label)-----"
                if line == endMarker {
                    let b64 = base64Lines.joined()
                    if let decoded = Data(base64Encoded: b64, options: .ignoreUnknownCharacters) {
                        blocks.append(SwiftPEMBlock(label: label, data: decoded, headers: currentHeaders))
                    }
                    currentLabel = nil
                    currentHeaders = []
                    base64Lines = []
                    inHeaders = false
                } else if inHeaders && line.contains(":") {
                    let parts = line.split(separator: ":", maxSplits: 1)
                    let key = String(parts[0]).trimmingCharacters(in: .whitespaces)
                    let val = parts.count > 1 ? String(parts[1]).trimmingCharacters(in: .whitespaces) : ""
                    currentHeaders.append((key, val))
                } else if line.isEmpty {
                    inHeaders = false
                } else {
                    inHeaders = false
                    base64Lines.append(line)
                }
            }
        }
        return blocks
    }

    public static func decodeAll(_ data: Data) -> [SwiftPEMBlock] {
        guard let str = String(data: data, encoding: .utf8) ?? String(data: data, encoding: .ascii) else {
            return []
        }
        return decodeAll(str)
    }

    public static func encode(label: String, data: Data) -> String {
        let b64 = data.base64EncodedString()
        var lines: [String] = ["-----BEGIN \(label)-----"]
        var idx = b64.startIndex
        while idx < b64.endIndex {
            let next = b64.index(idx, offsetBy: 64, limitedBy: b64.endIndex) ?? b64.endIndex
            lines.append(String(b64[idx..<next]))
            idx = next
        }
        lines.append("-----END \(label)-----")
        return lines.joined(separator: "\n") + "\n"
    }

    public static func encodeData(label: String, data: Data) -> Data {
        Data(encode(label: label, data: data).utf8)
    }
}
