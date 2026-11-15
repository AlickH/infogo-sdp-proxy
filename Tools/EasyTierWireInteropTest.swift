import Darwin
import Foundation

/// EasyTier wire 互通验收工具（不启动 SDP 的 VPN/NE）。
///
/// 用法：
///   easytier-wire-interop <network> <secret> <my-ipv4> <peer-endpoint> <listen-port> [target-ip] [seconds]
///
/// 行为：
///   - 用 `ETWireEngine` 加入网络（TCP）
///   - 收到发往自己虚拟 IP 的 ICMP Echo Request 时回 Reply（相当于轻量 TUN）
///   - 给了 target-ip 时每 2 秒发一次 Echo Request，打印往返结果
///   - 结束时打印 running_info（routes/peers）
@main
struct EasyTierWireInteropTest {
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
        guard let sourceBytes = ipv4Bytes(source), let destinationBytes = ipv4Bytes(destination) else {
            return nil
        }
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

    static func icmpEchoRequest(source: String, destination: String, identifier: UInt16, sequence: UInt16) -> Data? {
        var payload: [UInt8] = [
            8, 0, 0, 0,
            UInt8((identifier >> 8) & 0xFF), UInt8(identifier & 0xFF),
            UInt8((sequence >> 8) & 0xFF), UInt8(sequence & 0xFF),
        ]
        payload.append(contentsOf: Array("spoter-easytier-wire".utf8))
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

    static func makeUDPDatagram(
        source: String,
        destination: String,
        sourcePort: UInt16,
        destinationPort: UInt16,
        payload: [UInt8]
    ) -> Data? {
        guard let sourceBytes = ipv4Bytes(source), let destinationBytes = ipv4Bytes(destination) else {
            return nil
        }
        var udp: [UInt8] = [
            UInt8((sourcePort >> 8) & 0xFF), UInt8(sourcePort & 0xFF),
            UInt8((destinationPort >> 8) & 0xFF), UInt8(destinationPort & 0xFF),
            UInt8(((8 + payload.count) >> 8) & 0xFF), UInt8((8 + payload.count) & 0xFF),
            0, 0,
        ]
        udp.append(contentsOf: payload)
        // UDP checksum（含伪首部）；0 表示未计算，这里显式计算。
        var pseudo: [UInt8] = sourceBytes + destinationBytes + [0, 17,
            UInt8(((8 + payload.count) >> 8) & 0xFF), UInt8((8 + payload.count) & 0xFF)]
        pseudo.append(contentsOf: udp)
        var csum = checksum(pseudo)
        if csum == 0 { csum = 0xFFFF }
        udp[6] = UInt8((csum >> 8) & 0xFF)
        udp[7] = UInt8(csum & 0xFF)
        return makeIPv4(source: source, destination: destination, protocolNumber: 17,
                        payload: udp, identifier: UInt16.random(in: 1...UInt16.max))
    }

    static func udpEchoReply(to packet: Data) -> Data? {
        let bytes = [UInt8](packet)
        guard bytes.count >= 28, bytes[9] == 17 else { return nil }
        let headerLength = Int(bytes[0] & 0x0F) * 4
        guard bytes.count >= headerLength + 8 else { return nil }
        let source = ipv4String(bytes[12..<16])
        let destination = ipv4String(bytes[16..<20])
        let sourcePort = UInt16(bytes[headerLength]) << 8 | UInt16(bytes[headerLength + 1])
        let destinationPort = UInt16(bytes[headerLength + 2]) << 8 | UInt16(bytes[headerLength + 3])
        let payload = Array(bytes[(headerLength + 8)...])
        return makeUDPDatagram(
            source: destination,
            destination: source,
            sourcePort: destinationPort,
            destinationPort: sourcePort,
            payload: payload
        )
    }

    static func isUDP(_ packet: Data) -> Bool {
        let bytes = [UInt8](packet)
        return bytes.count >= 28 && bytes[9] == 17
    }

    static func main() async {
        setvbuf(stdout, nil, _IONBF, 0)
        let arguments = CommandLine.arguments
        guard arguments.count >= 6 else {
            print("usage: easytier-wire-interop <network> <secret> <my-ipv4> <peer> <listen-port> [target] [seconds] [secure]")
            exit(2)
        }
        let network = arguments[1]
        let secret = arguments[2]
        let myIPv4 = arguments[3]
        let peer = arguments[4]
        let listenPort = UInt16(arguments[5]) ?? 0
        let target = arguments.count > 6 && !arguments[6].isEmpty ? arguments[6] : nil
        let seconds = arguments.count > 7 ? (Double(arguments[7]) ?? 20) : 20
        let secureMode = arguments.count > 8
            && ["1", "true", "secure"].contains(arguments[8].lowercased())

        let configuration = MeshEngineConfiguration(
            networkName: network,
            networkSecret: secret,
            instanceName: "wire-\(myIPv4)",
            virtualIPv4: "\(myIPv4)/24",
            peers: peer.split(separator: ",").map(String.init),
            listeners: ["tcp://0.0.0.0:\(listenPort)"],
            mtu: 1380,
            secureMode: secureMode
        )

        let engine = ETWireEngine(deviceSeed: Data((0..<32).map { _ in UInt8.random(in: 0...255) }))
        let output = engine.outboundPackets
        let stateLock = NSLock()
        var replies = 0
        var udpReplies = 0
        var sent = 0

        let consumer = Task {
            for await packet in output {
                if isEchoReply(packet.data) {
                    stateLock.lock()
                    replies += 1
                    stateLock.unlock()
                    print("[interop] ICMP echo reply (\(packet.data.count)B)")
                } else if isUDP(packet.data) {
                    let bytes = [UInt8](packet.data)
                    let headerLength = Int(bytes[0] & 0x0F) * 4
                    let destinationPort = UInt16(bytes[headerLength + 2]) << 8 | UInt16(bytes[headerLength + 3])
                    let destination = ipv4String(bytes[16..<20])
                    if destination == myIPv4 && destinationPort == 9999 {
                        if let reply = udpEchoReply(to: packet.data) {
                            try? await engine.receivePacket(PacketTunnelPacket(data: reply, protocolFamily: AF_INET))
                            print("[interop] answered UDP echo service request on \(destinationPort)")
                        }
                    } else {
                        stateLock.lock()
                        udpReplies += 1
                        stateLock.unlock()
                        print("[interop] UDP service reply from \(ipv4String(bytes[12..<16])):\(destinationPort) \(packet.data.count)B")
                    }
                } else if let reply = icmpEchoReply(to: packet.data) {
                    let origin = ipv4String([UInt8](packet.data)[12..<16])
                    try? await engine.receivePacket(PacketTunnelPacket(data: reply, protocolFamily: AF_INET))
                    print("[interop] answered ICMP echo request -> \(origin)")
                }
            }
        }

        do {
            try await engine.start(configuration: configuration)
            print("[interop] started peer=\(engine.localPeerID) ip=\(engine.virtualIPv4 ?? "-")")
        } catch {
            print("[interop] start failed: \(error.localizedDescription)")
            exit(1)
        }

        let deadline = Date().addingTimeInterval(seconds)
        var sequence: UInt16 = 0
        var iterations = 0
        while Date() < deadline {
            if let target, let request = icmpEchoRequest(
                source: myIPv4,
                destination: target,
                identifier: 0x1234,
                sequence: sequence
            ) {
                sequence &+= 1
                sent += 1
                try? await engine.receivePacket(PacketTunnelPacket(data: request, protocolFamily: AF_INET))
                print("[interop] sent ICMP echo \(sequence) -> \(target)")
            }
            iterations += 1
            if let target, iterations % 2 == 0, let datagram = makeUDPDatagram(
                source: myIPv4,
                destination: target,
                sourcePort: 41000,
                destinationPort: 9999,
                payload: Array("spoter-udp-service".utf8)
            ) {
                try? await engine.receivePacket(PacketTunnelPacket(data: datagram, protocolFamily: AF_INET))
                print("[interop] sent UDP datagram -> \(target):9999")
            }
            try? await Task.sleep(nanoseconds: 2_000_000_000)
        }

        await engine.stop()
        consumer.cancel()
        stateLock.lock()
        let receivedReplies = replies
        let receivedUDP = udpReplies
        stateLock.unlock()
        print("[interop] results: sent=\(sent) replies=\(receivedReplies) udpReplies=\(receivedUDP)")
        if let data = engine.runningInfoData(), let text = String(data: data, encoding: .utf8) {
            print("[interop] running_info: \(text)")
        }
        if let target, sent > 0, receivedReplies == 0 {
            print("[interop] FAIL: no echo reply from \(target)")
            exit(1)
        }
        if let target, receivedUDP == 0 {
            print("[interop] FAIL: no UDP service reply from \(target)")
            exit(1)
        }
        print("[interop] OK")
    }
}
