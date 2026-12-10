import Darwin
import Foundation

/// ZeroTier Planet / Moon 世界定义解析（严格对齐 `zerotier-go/world.go`）。
enum ZTWorldType: UInt8, Sendable {
    case null = 0
    case planet = 1
    case moon = 127
}

struct ZTWorldRoot: Sendable {
    let identity: ZTIdentity
    let endpoints: [WGEndpoint]
}

struct ZTWorld: Sendable {
    static let earthID: UInt64 = 149604618
    private static let maxRoots = 4
    private static let maxRootEndpoints = 32

    let type: ZTWorldType
    let id: UInt64
    let timestamp: UInt64
    let updatesMustBeSignedBy: Data // 64 bytes
    let signature: Data             // 96 bytes
    let roots: [ZTWorldRoot]

    /// 官方 Earth Planet 信任锚（与 zerotier-go `default_planet.bin` 逐字节一致，570 字节）。
    private static let defaultEarthPlanetBase64 =
        "AQAAAAAI6skKAAABfulXYM24s4ikaSIUkaqazWbMdkze/VYDnxBnrhXmnG+0LXtVMw4/2qxSnAeS/XNApqohq6ikif2upEo5vy0AZZrJyBjrNgCSdjfvTRQEpE1URoSFE3l1H6p5tMTqhQQBdeoGWGBIJALh6zQgUgAOYpAGGpvgzSk8i1Xxw9JSSAivxUkiCA41Oada3cPO8PatJg1YgpO7d4bnHvpLkFfa2YZ6/hLdBMr+nv65AMze92vHuX3tkE6rxd8JiG2cFRSmEANsuROcwhQAGilYl4787BVxLdOUjG5rOo6JPfAf9JPR+NmAaoYMVCBXG/AAAgRowgiGJwkGJgWYgAIAEgAAMAVxDjQAUScJd4zecZAAP2aBqZ5a0Ylen7oz5iEtRFThaLzscRIQG/AAlW7Y6S5CiSy28uxBCIGoSrGdpQ4Sh7o9kmw6H3VczPKZoSBwVQACBGfDZ0InCQYmBZiABAAAwwJU8ryh9wAZJwli+GWucQDiB2xX3ocOYojX1edARAixVF78o31n93uH6eVBaMJdPvGpq/KQXqXnhcAd/yOIetQjLZXHqP0sJxEacr0VkyLcAAIEMgf8iicJBiABSfDQ2wACAAAAAAAAAAInCcr+BOupAGxqnR3qVcFha/4qK48P+ajKyvcDdPsfOeO++By/6+8XtyKCaKCiop00iMdSVlxslly9ZQbsJDl8yKXZ0VKFqH8AAgRUETWbJwkGKgJuoNQFAAAAAAAAAACZkycJ"

    static func defaultPlanet() throws -> ZTWorld {
        guard let raw = Data(base64Encoded: defaultEarthPlanetBase64) else {
            throw ZTError.invalidWorld
        }
        let world = try parsePlanet(raw)
        guard world.id == earthID else { throw ZTError.invalidWorld }
        return world
    }

    static func parsePlanet(_ data: Data) throws -> ZTWorld {
        let (world, consumed) = try parseWorld(data)
        guard consumed == data.count, world.type == .planet, !world.roots.isEmpty else {
            throw ZTError.invalidWorld
        }
        return world
    }

    static func parseWorld(_ data: Data, offset: Int = 0) throws -> (world: ZTWorld, consumed: Int) {
        let fixedSize = 1 + 8 + 8 + ZTIdentity.publicKeySize + ZTIdentity.signatureSize + 1
        let start = data.startIndex + offset
        guard data.endIndex - start >= fixedSize,
              let type = ZTWorldType(rawValue: data[start]) else {
            throw ZTError.invalidWorld
        }
        var pos = start + 1
        let id = readBE64(data, pos); pos += 8
        let ts = readBE64(data, pos); pos += 8
        let pubKey = Data(data[pos..<(pos + ZTIdentity.publicKeySize)])
        pos += ZTIdentity.publicKeySize
        let sig = Data(data[pos..<(pos + ZTIdentity.signatureSize)])
        pos += ZTIdentity.signatureSize
        let rootCount = Int(data[pos]); pos += 1
        guard rootCount <= maxRoots else { throw ZTError.invalidWorld }

        var roots: [ZTWorldRoot] = []
        roots.reserveCapacity(rootCount)
        for _ in 0..<rootCount {
            let (ident, n) = try ZTIdentity.parseBinary(data, offset: pos - data.startIndex)
            pos += n
            guard pos < data.endIndex else { throw ZTError.invalidWorld }
            let epCount = Int(data[pos]); pos += 1
            guard epCount <= maxRootEndpoints else { throw ZTError.invalidWorld }
            var eps: [WGEndpoint] = []
            for _ in 0..<epCount {
                let (ep, epN) = try parseInetAddress(data, offset: pos - data.startIndex)
                pos += epN
                if let ep { eps.append(ep) }
            }
            roots.append(ZTWorldRoot(identity: ident, endpoints: eps))
        }

        if type == .moon {
            guard data.endIndex - pos >= 2 else { throw ZTError.invalidWorld }
            let dictLen = (Int(data[pos]) << 8) | Int(data[pos + 1])
            pos += 2
            guard data.endIndex - pos >= dictLen else { throw ZTError.invalidWorld }
            pos += dictLen
        }

        return (ZTWorld(type: type, id: id, timestamp: ts,
                        updatesMustBeSignedBy: pubKey, signature: sig, roots: roots),
                pos - start)
    }

    /// 序列化（对齐 `World::serialize` / zerotier-go `World.AppendTo`）。
    /// `forSign=true` 时省略签名字段并加 0x7f…/0xf7… 分隔标记（验签专用）。
    /// Moon 的附带字典上游 serialize 恒写 0 长度，这里同样写 0（解析时跳过的字典内容不保留）。
    func serialize(forSign: Bool = false) -> Data {
        var out = Data()
        if forSign {
            out.append(contentsOf: [0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f])
        }
        out.append(type.rawValue)
        for v in [id, timestamp] {
            for shift in stride(from: 56, through: 0, by: -8) {
                out.append(UInt8((v >> UInt64(shift)) & 0xFF))
            }
        }
        out.append(updatesMustBeSignedBy)
        if !forSign {
            out.append(signature)
        }
        out.append(UInt8(roots.count))
        for root in roots {
            root.identity.appendBinary(to: &out, includePrivate: false)
            out.append(UInt8(root.endpoints.count))
            for ep in root.endpoints {
                ZTWorld.appendInetAddress(ep, to: &out)
            }
        }
        if type == .moon {
            out.append(contentsOf: [0, 0])
        }
        if forSign {
            out.append(contentsOf: [0xf7, 0xf7, 0xf7, 0xf7, 0xf7, 0xf7, 0xf7, 0xf7])
        }
        return out
    }

    /// 根集合合法性（对齐 zerotier-go `validateRoots`，含根身份 PoW 校验）。
    func validateRoots() -> Bool {
        guard id != 0, type == .planet || type == .moon,
              !roots.isEmpty, roots.count <= Self.maxRoots else { return false }
        var seen = Set<ZTAddress>()
        for root in roots {
            guard seen.insert(root.identity.address).inserted,
                  root.endpoints.count <= Self.maxRootEndpoints,
                  (try? root.identity.validate()) != nil else { return false }
            for ep in root.endpoints {
                guard case let .udp(_, port) = ep, port > 0 else { return false }
            }
        }
        return true
    }

    /// 本世界是否应被 `update` 取代（对齐 `World::shouldBeReplacedBy`）：
    /// 同 id、同 type、更新时间戳更新、且由本世界的 `updatesMustBeSignedBy` 验签通过。
    func shouldBeReplacedBy(_ update: ZTWorld) -> Bool {
        if type == .null || id == 0 { return true }
        guard id == update.id, type == update.type, update.timestamp > timestamp else { return false }
        let signer = ZTIdentity(address: ZTAddress(0), publicKey: updatesMustBeSignedBy, privateKey: nil)
        return signer.verify(update.serialize(forSign: true), signature: update.signature)
    }

    /// 解析 ZeroTier 带类型标签的物理端点（0=空, 4=IPv4+Port(7B), 6=IPv6+Port(19B)）。
    static func parseInetAddress(_ data: Data, offset: Int = 0) throws -> (endpoint: WGEndpoint?, consumed: Int) {
        let pos = data.startIndex + offset
        guard pos < data.endIndex else { throw ZTError.invalidWorld }
        switch data[pos] {
        case 0:
            return (nil, 1)
        case 4:
            guard data.endIndex - pos >= 7 else { throw ZTError.invalidWorld }
            let host = "\(data[pos + 1]).\(data[pos + 2]).\(data[pos + 3]).\(data[pos + 4])"
            let port = (UInt16(data[pos + 5]) << 8) | UInt16(data[pos + 6])
            return (.udp(host: host, port: port), 7)
        case 6:
            guard data.endIndex - pos >= 19 else { throw ZTError.invalidWorld }
            var addr6 = in6_addr()
            withUnsafeMutableBytes(of: &addr6) { dst in
                data.copyBytes(to: dst.bindMemory(to: UInt8.self), from: (pos + 1)..<(pos + 17))
            }
            var buf = [UInt8](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            inet_ntop(AF_INET6, &addr6, &buf, socklen_t(INET6_ADDRSTRLEN))
            let host = String(decoding: buf.prefix(while: { $0 != 0 }), as: UTF8.self)
            let port = (UInt16(data[pos + 17]) << 8) | UInt16(data[pos + 18])
            return (.udp(host: host, port: port), 19)
        default:
            throw ZTError.invalidWorld
        }
    }

    static func appendInetAddress(_ ep: WGEndpoint?, to dst: inout Data) {
        guard case let .udp(host, port) = ep else {
            dst.append(0)
            return
        }
        var v4 = in_addr()
        if host.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 {
            dst.append(4)
            withUnsafeBytes(of: &v4.s_addr) { dst.append(contentsOf: $0) }
            dst.append(UInt8(port >> 8)); dst.append(UInt8(port & 0xFF))
            return
        }
        var v6 = in6_addr()
        if host.withCString({ inet_pton(AF_INET6, $0, &v6) }) == 1 {
            dst.append(6)
            withUnsafeBytes(of: &v6) { dst.append(contentsOf: $0) }
            dst.append(UInt8(port >> 8)); dst.append(UInt8(port & 0xFF))
            return
        }
        dst.append(0)
    }

    private static func readBE64(_ d: Data, _ i: Int) -> UInt64 {
        (UInt64(d[i]) << 56) | (UInt64(d[i + 1]) << 48)
        | (UInt64(d[i + 2]) << 40) | (UInt64(d[i + 3]) << 32)
        | (UInt64(d[i + 4]) << 24) | (UInt64(d[i + 5]) << 16)
        | (UInt64(d[i + 6]) << 8)  | UInt64(d[i + 7])
    }
}
