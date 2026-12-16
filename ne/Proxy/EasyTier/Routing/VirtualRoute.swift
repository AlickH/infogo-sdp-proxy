import Foundation

/// 一条到 owner peer 的路由。
///
/// `nextHopPeerID != ownerPeerID` 就是中继路径：包先发给下一跳，由它转发。
struct MeshRoute: Equatable {
    var ownerPeerID: PeerID
    var nextHopPeerID: PeerID
    var cost: Int
    /// owner 宣告的虚拟地址（CIDR 原样保留，供 running_info 展示）。
    var ipv4: String?
    var ipv6: String?
    var proxyCIDRs: [String]
    var updatedAt: Date

    var isDirect: Bool { nextHopPeerID == ownerPeerID }

    var hostIPv4: String? { Self.hostPart(ipv4) }
    var hostIPv6: String? { Self.hostPart(ipv6) }

    static func hostPart(_ cidr: String?) -> String? {
        guard let cidr, !cidr.isEmpty else { return nil }
        return cidr.split(separator: "/", maxSplits: 1).first.map(String.init)
    }
}

/// 路由通告：把自己知道的所有 peer 路由发给邻居。
///
/// `cost` 是**发送方到 owner 的距离**；接收方加一。0 表示发送方自己。
/// 不做增量更新：表规模是 peer 数量级，全量发送比维护增量状态可靠得多。
struct RouteAdvertisement: Equatable {
    struct Entry: Equatable {
        var ownerPeerID: PeerID
        var cost: Int
        /// 用于验证 ownerPeerID 与公钥的绑定，并给远端 peer 建立会话。
        var publicKey: Data
        var hostname: String
        var ipv4: String?
        var ipv6: String?
        var proxyCIDRs: [String]
    }

    var entries: [Entry]

    func wireData() throws -> Data {
        guard entries.count <= Int(UInt16.max) else {
            throw FrameCodecError.malformedPayload
        }
        var data = Data()
        data.append(1) // 版本
        data.appendUInt16(UInt16(entries.count))
        for entry in entries {
            data.appendUInt64(entry.ownerPeerID.rawValue)
            guard (0...255).contains(entry.cost) else {
                throw FrameCodecError.malformedPayload
            }
            data.append(UInt8(entry.cost))
            data.appendDataField(entry.publicKey)
            try data.appendString(entry.hostname)
            try data.appendOptionalString(entry.ipv4)
            try data.appendOptionalString(entry.ipv6)
            guard entry.proxyCIDRs.count <= Int(UInt8.max) else {
                throw FrameCodecError.malformedPayload
            }
            data.append(UInt8(entry.proxyCIDRs.count))
            for cidr in entry.proxyCIDRs {
                try data.appendString(cidr)
            }
        }
        return data
    }

    init(entries: [Entry]) {
        self.entries = entries
    }

    init(wireData: Data) throws {
        var cursor = DataCursor(wireData)
        let version = try cursor.readUInt8()
        guard version == 1 else {
            throw FrameCodecError.malformedPayload
        }
        let count = Int(try cursor.readUInt16())
        var entries: [Entry] = []
        entries.reserveCapacity(count)
        for _ in 0..<count {
            let owner = PeerID(try cursor.readUInt64())
            let cost = Int(try cursor.readUInt8())
            let publicKey = try cursor.readDataField()
            let hostname = try cursor.readString()
            let ipv4 = try cursor.readOptionalString()
            let ipv6 = try cursor.readOptionalString()
            let cidrCount = Int(try cursor.readUInt8())
            var cidrs: [String] = []
            cidrs.reserveCapacity(cidrCount)
            for _ in 0..<cidrCount {
                cidrs.append(try cursor.readString())
            }
            entries.append(Entry(
                ownerPeerID: owner,
                cost: cost,
                publicKey: publicKey,
                hostname: hostname,
                ipv4: ipv4,
                ipv6: ipv6,
                proxyCIDRs: cidrs
            ))
        }
        guard cursor.isAtEnd else {
            throw FrameCodecError.malformedPayload
        }
        self.entries = entries
    }
}
