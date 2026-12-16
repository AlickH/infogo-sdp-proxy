import Darwin
import Foundation

/// MagicDNS：把 mesh 里的 hostname 解析成虚拟地址（反之亦然）。
///
/// 对齐官方 EasyTier `dns_server`：
/// - 自动记录是 `<hostname>.<zone>` 的 A 记录，TTL = 1 秒（路由会变）；
/// - zone 顶点有 SOA；
/// - 不在本 zone 的查询不答复（交给上游 DNS，绝不返回错误）。
///
/// 在官方基础上补齐（任务要求）：AAAA（peer 有虚拟 IPv6 时）与 PTR
/// （IPv4 `in-addr.arpa` / IPv6 `ip6.arpa`）。多个 zone 可以同时服务，
/// 一个引擎一个 zone，多网络就是多个引擎，各答各自的名字。
struct MagicDNSResponder {
    struct Record: Equatable {
        var hostname: String
        var ipv4: String?
        var ipv6: String?

        var isValid: Bool {
            !hostname.isEmpty
                && !hostname.hasPrefix(".")
                && !hostname.hasSuffix(".")
                && !hostname.contains("..")
                && hostname.count <= 63
        }
    }

    static let recordTTL: UInt32 = 1
    static let soaTTL: UInt32 = 60

    var resolverIPv4: String
    var zones: [String]
    var records: [Record]

    init(resolverIPv4: String, zones: [String], records: [Record]) {
        self.resolverIPv4 = resolverIPv4
        self.zones = zones
            .map { $0.trimmingCharacters(in: CharacterSet(charactersIn: ". ")) }
            .filter { !$0.isEmpty }
        self.records = records.filter(\.isValid)
    }

    static func records(
        localIdentity: NodeIdentity?,
        peerStore: PeerStore,
        zones: [String]
    ) -> [Record] {
        var records: [Record] = []
        if let localIdentity {
            records.append(Record(
                hostname: localIdentity.hostname,
                ipv4: localIdentity.virtualIPv4.map { MeshRouteTable.hostPart($0) },
                ipv6: localIdentity.virtualIPv6.map { MeshRouteTable.hostPart($0) }
            ))
        }
        for peer in peerStore.peers {
            records.append(Record(
                hostname: peer.hostname,
                ipv4: peer.virtualIPv4.map { MeshRouteTable.hostPart($0) },
                ipv6: peer.virtualIPv6.map { MeshRouteTable.hostPart($0) }
            ))
        }
        return records
    }

    // MARK: - 隧道内路径（发给 100.100.100.101 的查询直接在这里接住）

    func response(to packet: Data) -> Data? {
        guard packet.count >= 20,
              packet[0] >> 4 == 4,
              packet.ipv4String(at: 16) == resolverIPv4 else {
            return nil
        }

        let headerLength = Int(packet[0] & 0x0F) * 4
        guard headerLength >= 20, packet.count >= headerLength else { return nil }

        if packet[9] == 17 {
            return udpResponse(to: packet, headerLength: headerLength)
        }
        if packet[9] == 1 {
            return icmpEchoResponse(to: packet, headerLength: headerLength)
        }
        return nil
    }

    // MARK: - 查询入口（DNS 接管路径直接调用，不经过隧道）

    /// 解析一个 DNS 查询报文。不属于本 zone 的查询返回 nil。
    func answer(dnsQuery: Data) -> Data? {
        guard let query = DNSQuery(packet: dnsQuery, offset: 0),
              query.classCode == 1 else {
            return nil
        }
        return answerPayload(query: query)
    }

    /// 查询名所在的 zone（最长后缀匹配）。
    func zone(for name: String) -> String? {
        let lowered = name.lowercased()
        return zones
            .filter {
                let zone = $0.lowercased()
                // zone 顶点（`et.net`）本身也要能匹配，SOA 查的就是它。
                return lowered == zone || lowered.hasSuffix("." + zone)
            }
            .max { $0.count < $1.count }
    }

    private func answerPayload(query: DNSQuery) -> Data? {
        switch query.type {
        case 1: // A
            guard let zone = zone(for: query.name) else { return nil }
            guard let hostname = hostname(in: query.name, zone: zone) else {
                return nxdomain(query)
            }
            guard let address = record(named: hostname)?.ipv4 else {
                return nxdomain(query)
            }
            return success(query: query, type: 1, rdata: Data(address.split(separator: ".").compactMap { UInt8($0) }))
        case 28: // AAAA
            guard let zone = zone(for: query.name) else { return nil }
            guard let hostname = hostname(in: query.name, zone: zone) else {
                return nxdomain(query)
            }
            guard let address = record(named: hostname)?.ipv6,
                  let bytes = Self.ipv6Bytes(address) else {
                return nxdomain(query)
            }
            return success(query: query, type: 28, rdata: Data(bytes))
        case 12: // PTR
            guard let hostname = record(forReverseName: query.name)?.hostname else {
                return nil
            }
            let zone = self.zone(for: primaryZoneName(hostname)) ?? zones.first ?? ""
            guard let rdata = Self.dnsName("\(hostname).\(zone)") else { return nil }
            return success(query: query, type: 12, rdata: rdata)
        case 6: // SOA
            guard let zone = zone(for: query.name), isZoneApex(query.name, zone: zone) else {
                return nil
            }
            guard let rdata = soaRData(zone: zone) else { return nil }
            return success(query: query, type: 6, rdata: rdata, answerTTL: Self.soaTTL)
        default:
            return nil
        }
    }

    private func primaryZoneName(_ hostname: String) -> String {
        "\(hostname).\(zones.first ?? "")"
    }

    private func hostname(in name: String, zone: String) -> String? {
        let lowered = name.lowercased()
        let suffix = ".\(zone.lowercased())"
        guard lowered.hasSuffix(suffix) else { return nil }
        let hostname = String(lowered.dropLast(suffix.count))
        return hostname.isEmpty ? nil : hostname
    }

    private func isZoneApex(_ name: String, zone: String) -> Bool {
        name.lowercased() == zone.lowercased()
    }

    private func record(named hostname: String) -> Record? {
        let lowered = hostname.lowercased()
        return records.first { $0.hostname.lowercased() == lowered }
    }

    /// PTR 反查：`4.3.2.1.in-addr.arpa` 或 IPv6 nibble 形式。
    private func record(forReverseName name: String) -> Record? {
        let lowered = name.lowercased()
        if lowered.hasSuffix(".in-addr.arpa") {
            let labels = lowered
                .dropLast(".in-addr.arpa".count)
                .split(separator: ".")
                .map(String.init)
            guard labels.count == 4 else { return nil }
            let address = labels.reversed().joined(separator: ".")
            return records.first { $0.ipv4 == address }
        }
        if lowered.hasSuffix(".ip6.arpa") {
            let nibbles = lowered
                .dropLast(".ip6.arpa".count)
                .split(separator: ".")
                .map(String.init)
            guard nibbles.count == 32 else { return nil }
            let hex = nibbles.reversed().joined()
            guard let bytes = Self.ipv6Bytes(fullForm(hex)) else { return nil }
            return records.first { record in
                guard let ipv6 = record.ipv6,
                      let recordBytes = Self.ipv6Bytes(ipv6) else { return false }
                return recordBytes == bytes
            }
        }
        return nil
    }

    /// 把 32 个十六进制字符变成冒号分隔的地址形式，交给 `inet_pton`。
    private func fullForm(_ hex: String) -> String {
        stride(from: 0, to: hex.count, by: 4).map { offset in
            let start = hex.index(hex.startIndex, offsetBy: offset)
            let end = hex.index(start, offsetBy: 4)
            return String(hex[start..<end])
        }.joined(separator: ":")
    }

    // MARK: - 报文构造

    private func success(
        query: DNSQuery,
        type: UInt16,
        rdata: Data,
        answerTTL: UInt32 = MagicDNSResponder.recordTTL
    ) -> Data? {
        var data = Data()
        data.appendUInt16(query.id)
        data.appendUInt16(0x8180)
        data.appendUInt16(1)
        data.appendUInt16(1)
        data.appendUInt16(0)
        data.appendUInt16(0)
        data.append(query.question)
        data.appendUInt16(0xC00C)
        data.appendUInt16(type)
        data.appendUInt16(1)
        data.appendUInt32(answerTTL)
        data.appendUInt16(UInt16(rdata.count))
        data.append(rdata)
        return data
    }

    private func nxdomain(_ query: DNSQuery) -> Data {
        var data = Data()
        data.appendUInt16(query.id)
        data.appendUInt16(0x8183)
        data.appendUInt16(1)
        data.appendUInt16(0)
        data.appendUInt16(0)
        data.appendUInt16(0)
        data.append(query.question)
        return data
    }

    private func soaRData(zone: String) -> Data? {
        var rdata = Data()
        guard let primary = Self.dnsName("ns.\(zone)"),
              let mailbox = Self.dnsName("hostmaster.\(zone)") else {
            return nil
        }
        rdata.append(primary)
        rdata.append(mailbox)
        rdata.appendUInt32(2023101001)
        rdata.appendUInt32(7200)
        rdata.appendUInt32(3600)
        rdata.appendUInt32(1209600)
        rdata.appendUInt32(86400)
        return rdata
    }

    private static func dnsName(_ name: String) -> Data? {
        var data = Data()
        for label in name.split(separator: ".") {
            let bytes = Array(label.utf8)
            guard (1...63).contains(bytes.count) else { return nil }
            data.append(UInt8(bytes.count))
            data.append(contentsOf: bytes)
        }
        data.append(0)
        return data
    }

    static func ipv6Bytes(_ address: String) -> [UInt8]? {
        var storage = in6_addr()
        guard address.withCString({ inet_pton(AF_INET6, $0, &storage) }) == 1 else {
            return nil
        }
        return withUnsafeBytes(of: storage) { Array($0) }
    }

    // MARK: - 隧道内 UDP / ICMP 应答

    private func udpResponse(to packet: Data, headerLength: Int) -> Data? {
        guard packet.count >= headerLength + 8 else { return nil }

        let sourcePort = packet.readUInt16(at: headerLength)
        let destinationPort = packet.readUInt16(at: headerLength + 2)
        guard destinationPort == 53 else { return nil }

        let dnsOffset = headerLength + 8
        guard let query = DNSQuery(packet: packet, offset: dnsOffset),
              let dnsPayload = answerPayload(query: query) else {
            return nil
        }

        var udpPayload = Data()
        udpPayload.appendUInt16(53)
        udpPayload.appendUInt16(sourcePort)
        udpPayload.appendUInt16(UInt16(8 + dnsPayload.count))
        udpPayload.appendUInt16(0)
        udpPayload.append(dnsPayload)
        let responseSource = resolverIPv4
        let responseDestination = packet.ipv4String(at: 12)
        let udpChecksum = udpIPv4Checksum(
            udpPayload: udpPayload,
            source: responseSource,
            destination: responseDestination
        )
        udpPayload[6] = UInt8(udpChecksum >> 8)
        udpPayload[7] = UInt8(udpChecksum & 0xFF)
        return ipv4Packet(
            request: packet,
            headerLength: headerLength,
            source: responseSource,
            destination: responseDestination,
            protocolNumber: 17,
            payload: udpPayload
        )
    }

    private func icmpEchoResponse(to packet: Data, headerLength: Int) -> Data? {
        guard packet.count >= headerLength + 8,
              packet[headerLength] == 8,
              packet[headerLength + 1] == 0 else {
            return nil
        }

        var icmpPayload = packet.subdata(in: headerLength..<packet.count)
        icmpPayload[0] = 0
        icmpPayload[2] = 0
        icmpPayload[3] = 0
        let checksum = internetChecksum(icmpPayload)
        icmpPayload[2] = UInt8(checksum >> 8)
        icmpPayload[3] = UInt8(checksum & 0xFF)
        return ipv4Packet(
            request: packet,
            headerLength: headerLength,
            source: resolverIPv4,
            destination: packet.ipv4String(at: 12),
            protocolNumber: 1,
            payload: icmpPayload
        )
    }

    private func ipv4Packet(
        request: Data,
        headerLength: Int,
        source: String,
        destination: String,
        protocolNumber: UInt8,
        payload: Data
    ) -> Data {
        let sourceBytes = ipv4Bytes(source)
        let destinationBytes = ipv4Bytes(destination)
        let totalLength = UInt16(headerLength + payload.count)
        var data = request.subdata(in: 0..<headerLength)
        data[2] = UInt8(totalLength >> 8)
        data[3] = UInt8(totalLength & 0xFF)
        data[9] = protocolNumber
        data[10] = 0
        data[11] = 0
        data.replaceSubrange(12..<16, with: sourceBytes)
        data.replaceSubrange(16..<20, with: destinationBytes)
        let checksum = internetChecksum(data)
        data[10] = UInt8(checksum >> 8)
        data[11] = UInt8(checksum & 0xFF)
        data.append(payload)
        return data
    }

    private func internetChecksum(_ data: Data) -> UInt16 {
        var sum: UInt32 = 0
        var offset = 0
        while offset + 1 < data.count {
            sum += UInt32(data.readUInt16(at: offset))
            offset += 2
        }
        if offset < data.count {
            sum += UInt32(data[offset]) << 8
        }
        while sum > 0xFFFF {
            sum = (sum & 0xFFFF) + (sum >> 16)
        }
        return UInt16(~sum & 0xFFFF)
    }

    private func udpIPv4Checksum(udpPayload: Data, source: String, destination: String) -> UInt16 {
        var data = Data()
        data.append(contentsOf: ipv4Bytes(source))
        data.append(contentsOf: ipv4Bytes(destination))
        data.append(0)
        data.append(17)
        data.appendUInt16(UInt16(udpPayload.count))
        data.append(udpPayload)
        return internetChecksum(data)
    }

    private func ipv4Bytes(_ address: String) -> [UInt8] {
        address.split(separator: ".").compactMap { UInt8($0) }
    }
}

/// DNS 查询的最小解析：header + 单个 question。
private struct DNSQuery {
    var id: UInt16
    var name: String
    var type: UInt16
    var classCode: UInt16
    var question: Data

    init?(packet: Data, offset: Int) {
        guard packet.count >= offset + 12,
              packet.readUInt16(at: offset + 4) == 1 else {
            return nil
        }

        id = packet.readUInt16(at: offset)
        var labels: [String] = []
        var cursor = offset + 12
        while cursor < packet.count {
            let length = Int(packet[cursor])
            cursor += 1
            if length == 0 { break }
            guard length <= 63, cursor + length <= packet.count else {
                return nil
            }
            labels.append(String(decoding: packet[cursor..<cursor + length], as: UTF8.self))
            cursor += length
        }
        guard cursor + 4 <= packet.count else { return nil }

        name = labels.joined(separator: ".")
        type = packet.readUInt16(at: cursor)
        classCode = packet.readUInt16(at: cursor + 2)
        question = packet.subdata(in: offset + 12..<cursor + 4)
    }
}
