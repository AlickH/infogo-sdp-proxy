import Darwin
import Foundation

/// EasyTier P2P 验收工具（不启动 SDP 的 VPN/NE）。
///
/// 用法：
///   easytier-p2p-test <network> <secret> <my-ipv4> <relay-url> <listen-url|-> \
///       <target-ipv4> <seconds> [stun-servers]
///
/// 行为：
///   - 用 `ETWireEngine` 加入网络（只主动连 relay；listen-url 为 `-` 表示不监听）
///   - 对发到本机虚拟 IP 的 ICMP Echo Request 回 Reply
///   - 每秒向 target 发 ICMP Echo Request，统计回包
///   - 每 2 秒检查路由：如果到 target 的 next hop 是 target 自己且存在直连
///     peer link，打印 `[p2p] DIRECT peer=<id> tunnel=...`
///   - 环境变量 `P2P_KILL_FLAG` 指定的文件出现时，打印 `[p2p] RELAY_DOWN`
///     并单独统计之后的回包（用于证明断开 relay 后数据仍走直连）
@main
struct EasyTierP2PTest {
    static func ipv4Bytes(_ address: String) -> [UInt8]? {
        let parts = address.split(separator: ".")
        guard parts.count == 4 else { return nil }
        var bytes: [UInt8] = []
        for part in parts {
            guard let value = UInt8(part) else { return nil }
            bytes.append(value)
        }
        return bytes
    }

    static func ipv4String(_ bytes: ArraySlice<UInt8>) -> String {
        bytes.map(String.init).joined(separator: ".")
    }

    static func ipv4String(_ value: Int) -> String {
        let v = UInt32(truncatingIfNeeded: value)
        return "\((v >> 24) & 0xFF).\((v >> 16) & 0xFF).\((v >> 8) & 0xFF).\(v & 0xFF)"
    }

    static func checksum(_ data: [UInt8]) -> UInt16 {
        var sum: UInt32 = 0
        var index = 0
        while index + 1 < data.count {
            sum &+= (UInt32(data[index]) << 8) | UInt32(data[index + 1])
            index += 2
        }
        if index < data.count {
            sum &+= UInt32(data[index]) << 8
        }
        while sum > 0xFFFF {
            sum = (sum & 0xFFFF) + (sum >> 16)
        }
        return UInt16(~sum & 0xFFFF)
    }

    static func makeIPv4(
        source: String,
        destination: String,
        protocolNumber: UInt8,
        payload: [UInt8],
        identifier: UInt16
    ) -> Data? {
        guard let sourceBytes = ipv4Bytes(source),
              let destinationBytes = ipv4Bytes(destination) else { return nil }
        let total = 20 + payload.count
        var header: [UInt8] = [
            0x45, 0x00, UInt8((total >> 8) & 0xFF), UInt8(total & 0xFF),
            UInt8((identifier >> 8) & 0xFF), UInt8(identifier & 0xFF),
            0x00, 0x00, 64, protocolNumber, 0x00, 0x00,
        ]
        header.append(contentsOf: sourceBytes)
        header.append(contentsOf: destinationBytes)
        let csum = checksum(header)
        header[10] = UInt8((csum >> 8) & 0xFF)
        header[11] = UInt8(csum & 0xFF)
        return Data(header + payload)
    }

    static func icmpEchoRequest(
        source: String,
        destination: String,
        identifier: UInt16,
        sequence: UInt16
    ) -> Data? {
        var payload: [UInt8] = [
            8, 0, 0, 0,
            UInt8((identifier >> 8) & 0xFF), UInt8(identifier & 0xFF),
            UInt8((sequence >> 8) & 0xFF), UInt8(sequence & 0xFF),
        ]
        payload.append(contentsOf: Array("spoter-easytier-p2p".utf8))
        let csum = checksum(payload)
        payload[2] = UInt8((csum >> 8) & 0xFF)
        payload[3] = UInt8(csum & 0xFF)
        return makeIPv4(source: source, destination: destination, protocolNumber: 1,
                        payload: payload, identifier: identifier)
    }

    static func icmpEchoReply(to packet: Data) -> Data? {
        let bytes = [UInt8](packet)
        guard bytes.count >= 28, bytes[9] == 1 else { return nil }
        let headerLength = Int(bytes[0] & 0x0F) * 4
        guard bytes.count >= headerLength + 8, bytes[headerLength] == 8 else { return nil }
        let source = ipv4String(bytes[12..<16])
        let destination = ipv4String(bytes[16..<20])
        var payload = Array(bytes[headerLength...])
        payload[0] = 0
        payload[2] = 0
        payload[3] = 0
        let csum = checksum(payload)
        payload[2] = UInt8((csum >> 8) & 0xFF)
        payload[3] = UInt8(csum & 0xFF)
        return makeIPv4(source: destination, destination: source, protocolNumber: 1,
                        payload: payload, identifier: UInt16.random(in: 1...UInt16.max))
    }

    static func isEchoReply(_ packet: Data) -> Bool {
        let bytes = [UInt8](packet)
        guard bytes.count >= 28, bytes[9] == 1 else { return false }
        let headerLength = Int(bytes[0] & 0x0F) * 4
        return bytes[headerLength] == 0
    }

    struct DirectStatus {
        var isDirect: Bool
        var peerID: Int?
        var tunnel: String?
        var cost: Int?
    }

    /// 从 running_info 判断到 `target` 的路由是否已经是直连。
    static func directStatus(engine: ETWireEngine, target: String) -> DirectStatus {
        guard let data = engine.runningInfoData(),
              let root = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            return DirectStatus(isDirect: false, peerID: nil, tunnel: nil, cost: nil)
        }
        let peers = root["peers"] as? [[String: Any]] ?? []
        var peerTunnels: [Int: String] = [:]
        for peer in peers {
            guard let peerID = peer["peer_id"] as? Int else { continue }
            let conns = peer["conns"] as? [[String: Any]] ?? []
            for conn in conns {
                guard let tunnel = conn["tunnel"] as? [String: Any],
                      let type = tunnel["tunnel_type"] as? String else { continue }
                let remote = (tunnel["remote_addr"] as? [String: Any])?["url"] as? String ?? ""
                peerTunnels[peerID] = "\(type) \(remote)"
            }
        }
        let routes = root["routes"] as? [[String: Any]] ?? []
        for route in routes {
            guard let ipv4 = route["ipv4_addr"] as? [String: Any],
                  let address = ipv4["address"] as? [String: Any],
                  let value = address["addr"] as? Int,
                  ipv4String(value) == target,
                  let peerID = route["peer_id"] as? Int,
                  let nextHop = route["next_hop_peer_id"] as? Int else { continue }
            let tunnel = peerTunnels[peerID]
            return DirectStatus(
                isDirect: nextHop == peerID && tunnel != nil,
                peerID: peerID,
                tunnel: tunnel,
                cost: route["cost"] as? Int
            )
        }
        return DirectStatus(isDirect: false, peerID: nil, tunnel: nil, cost: nil)
    }

    static func main() async {
        setvbuf(stdout, nil, _IONBF, 0)
        let arguments = CommandLine.arguments
        guard arguments.count >= 8 else {
            print("usage: easytier-p2p-test <network> <secret> <my-ipv4> <relay> <listen|-> <target> <seconds> [stun-servers]")
            exit(2)
        }
        let network = arguments[1]
        let secret = arguments[2]
        let myIPv4 = arguments[3]
        let relay = arguments[4]
        let listenArgument = arguments[5]
        let target = arguments[6]
        let seconds = Double(arguments[7]) ?? 40
        let stunServers = arguments.count > 8 && !arguments[8].isEmpty
            ? arguments[8].split(separator: ",").map(String.init)
            : []
        let killFlag = ProcessInfo.processInfo.environment["P2P_KILL_FLAG"] ?? ""

        var configuration = MeshEngineConfiguration(
            networkName: network,
            networkSecret: secret,
            instanceName: "p2p-\(myIPv4)",
            virtualIPv4: "\(myIPv4)/24",
            peers: [relay],
            listeners: listenArgument == "-" ? [] : [listenArgument],
            mtu: 1380,
            stunServers: stunServers
        )
        configuration.listeners = listenArgument == "-" ? [] : [listenArgument]

        let engine = ETWireEngine(deviceSeed: Data((0..<32).map { _ in UInt8.random(in: 0...255) }))
        let output = engine.outboundPackets
        let lock = NSLock()
        var replies = 0
        var repliesAfterRelayDown = 0
        var relayDownAt: Date?
        var relayDownObserved = false
        var directReported = false

        let consumer = Task {
            for await packet in output {
                if let reply = icmpEchoReply(to: packet.data) {
                    let origin = ipv4String([UInt8](packet.data)[12..<16])
                    try? await engine.receivePacket(
                        PacketTunnelPacket(data: reply, protocolFamily: AF_INET)
                    )
                    lock.lock()
                    replies += 1
                    if relayDownAt != nil { repliesAfterRelayDown += 1 }
                    let count = replies
                    lock.unlock()
                    print("[p2p] answered ICMP echo request from \(origin) (total replies=\(count))")
                } else if isEchoReply(packet.data) {
                    lock.lock()
                    replies += 1
                    if relayDownAt != nil { repliesAfterRelayDown += 1 }
                    let count = replies
                    lock.unlock()
                    print("[p2p] ICMP echo reply received (total replies=\(count))")
                }
            }
        }

        do {
            try await engine.start(configuration: configuration)
            print("[p2p] started peer=\(engine.localPeerID) ip=\(engine.virtualIPv4 ?? "-")")
        } catch {
            print("[p2p] start failed: \(error.localizedDescription)")
            exit(1)
        }

        let deadline = Date().addingTimeInterval(seconds)
        var sequence: UInt16 = 0
        var iteration = 0
        while Date() < deadline {
            if let request = icmpEchoRequest(
                source: myIPv4,
                destination: target,
                identifier: 0x2345,
                sequence: sequence
            ) {
                sequence &+= 1
                try? await engine.receivePacket(
                    PacketTunnelPacket(data: request, protocolFamily: AF_INET)
                )
            }
            iteration += 1
            if iteration % 2 == 0 {
                let status = directStatus(engine: engine, target: target)
                if status.isDirect {
                    print(
                        "[p2p] DIRECT peer=\(status.peerID ?? -1) tunnel=\(status.tunnel ?? "-") "
                            + "cost=\(status.cost ?? -1)"
                    )
                    directReported = true
                } else {
                    print(
                        "[p2p] route peer=\(status.peerID.map(String.init) ?? "-") "
                            + "not-direct tunnel=\(status.tunnel ?? "-")（中继）"
                    )
                }
            }
            if !relayDownObserved, !killFlag.isEmpty,
               FileManager.default.fileExists(atPath: killFlag) {
                relayDownObserved = true
                lock.lock()
                relayDownAt = Date()
                lock.unlock()
                print("[p2p] RELAY_DOWN observed,继续发送数据（应仍走直连）")
            }
            try? await Task.sleep(nanoseconds: 1_000_000_000)
        }

        await engine.stop()
        consumer.cancel()
        lock.lock()
        let totalReplies = replies
        let afterRelayDown = repliesAfterRelayDown
        lock.unlock()
        print("[p2p] results: replies=\(totalReplies) repliesAfterRelayDown=\(afterRelayDown) direct=\(directReported) reload=\(relayDownObserved)")
        if let data = engine.runningInfoData(), let text = String(data: data, encoding: .utf8) {
            print("[p2p] running_info: \(text)")
        }
        if totalReplies == 0 {
            print("[p2p] FAIL: 没有收到任何 ICMP 回包")
            exit(1)
        }
        if relayDownObserved && afterRelayDown == 0 {
            print("[p2p] FAIL: 断开 relay 后没有回包（仍在依赖中继）")
            exit(1)
        }
        print("[p2p] OK")
    }
}
