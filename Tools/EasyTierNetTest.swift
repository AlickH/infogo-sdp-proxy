import Foundation
import Network

/// EasyTier 客户端联网自检工具。
///
/// 子命令：
///   node   起一个真实的 MeshEngine（UDP listener），可选把收到的包回显，
///          可选在本机开一个 DNS 端口把 `dig` 的查询喂进内核的 MagicDNS。
///
/// 由 `scripts/run-easytier-net-selftest.sh` 拉起多个进程，验证中继多跳、
/// 打洞直连、advertised-routes、子网代理、出口节点和 MagicDNS。
@main
struct EasyTierNetTest {
    static func main() async {
        setvbuf(stdout, nil, _IONBF, 0)
        let args = Array(CommandLine.arguments.dropFirst())
        guard let role = args.first else {
            print("usage: easytier-net-test node|dns ...")
            exit(2)
        }
        let options = Options(Array(args.dropFirst()))
        switch role {
        case "node":
            await runNode(options)
        default:
            print("unknown role \(role)")
            exit(2)
        }
    }

    // MARK: - 参数

    struct Options {
        private var values: [String: String] = [:]
        private var flags: Set<String> = []

        init(_ args: [String]) {
            var index = 0
            while index < args.count {
                let arg = args[index]
                if arg.hasPrefix("--") {
                    let key = String(arg.dropFirst(2))
                    if index + 1 < args.count, !args[index + 1].hasPrefix("--") {
                        values[key] = args[index + 1]
                        index += 2
                    } else {
                        flags.insert(key)
                        index += 1
                    }
                } else {
                    index += 1
                }
            }
        }

        func value(_ key: String) -> String? { values[key] }
        func flag(_ key: String) -> Bool { flags.contains(key) }
        func list(_ key: String) -> [String] {
            (values[key] ?? "").split(separator: ",").map(String.init)
        }
        func int(_ key: String) -> Int? { values[key].flatMap(Int.init) }
    }

    // MARK: - 节点

    static func runNode(_ options: Options) async {
        let name = options.value("name") ?? "node"
        let listenPort = UInt16(options.int("listen") ?? 0)
        let peerList = options.list("peer")
        let zone = options.value("dns-zone") ?? "et.net"
        let dnsPort = options.int("dns-port")
        let seconds = options.int("seconds") ?? 12
        let resultPath = options.value("result")

        var listeners: [String] = []
        if listenPort != 0 {
            listeners = ["udp://127.0.0.1:\(listenPort)"]
        }
        if let tcpPort = options.int("tcp-listen") {
            listeners.append("tcp://127.0.0.1:\(tcpPort)")
        }
        if let wsPort = options.int("ws-listen") {
            listeners.append("ws://127.0.0.1:\(wsPort)")
        }
        var exitNodes: [String] = []
        if let value = options.value("exit-nodes") {
            exitNodes = value.split(separator: ",").map(String.init)
        }

        let configuration = MeshEngineConfiguration(
            networkName: options.value("network") ?? "net-selftest",
            networkSecret: options.value("secret") ?? "secret",
            instanceName: name,
            virtualIPv4: options.value("ip") ?? "10.20.0.2/24",
            virtualIPv6: options.value("ip6"),
            peers: peerList,
            listeners: listeners,
            advertisedRoutes: options.list("advertise"),
            exitNodes: exitNodes,
            enableExitNode: options.flag("exit-node"),
            mtu: 1380,
            disableP2P: options.flag("no-punch"),
            p2pOnly: options.flag("p2p-only"),
            disableUDPHolePunching: options.flag("no-punch"),
            magicDNS: options.flag("magic-dns"),
            magicDNSZone: zone,
            stunServers: options.flag("no-stun") ? [] : (options.list("stun"))
        )

        let engine = MeshEngine(deviceSeed: Data(repeating: UInt8(truncatingIfNeeded: name.hashValue), count: 32))
        let recorded = Recorder()
        let dnsHarness = dnsPort.map {
            DNSHarness(port: UInt16($0), sourceAddress: configuration.virtualIPv4 ?? "10.20.0.2/24")
        }

        let outboundTask = Task {
            for await packet in engine.outboundPackets {
                await recorded.record(packet.data)
                if let dnsHarness, await dnsHarness.handleOutbound(packet.data) {
                    continue
                }
                if options.flag("echo") {
                    if let echoed = Self.swapAddresses(in: packet.data) {
                        await engine.receivePacket(PacketTunnelPacket(
                            data: echoed,
                            protocolFamily: (echoed.first ?? 0) >> 4 == 6 ? AF_INET6 : AF_INET
                        ))
                    }
                }
            }
        }

        do {
            try await engine.start(configuration: configuration)
        } catch {
            print("[\(name)] start failed: \(error)")
            exit(1)
        }
        dnsHarness?.start(engine: engine)
        print("[\(name)] running ip=\(configuration.virtualIPv4 ?? "?") listen=\(listenPort) zone=\(zone)")

        if options.flag("probe") {
            await Self.probe(engine: engine, options: options, name: name)
        }

        try? await Task.sleep(nanoseconds: UInt64(seconds) * 1_000_000_000)
        if let dnsHarness {
            await dnsHarness.stop()
        }
        let info = engine.runningInfoData()
        let received = await recorded.snapshot()
        await engine.stop()
        outboundTask.cancel()

        var result: [String: Any] = ["name": name, "received": received]
        if let info, let object = try? JSONSerialization.jsonObject(with: info) {
            result["running_info"] = object
        }
        if let resultPath {
            let data = try? JSONSerialization.data(withJSONObject: result, options: [.prettyPrinted])
            try? data?.write(to: URL(fileURLWithPath: resultPath))
        }
        exit(0)
    }

    /// 主动打流：等路由出现后按时序发测试包。
    static func probe(engine: MeshEngine, options: Options, name: String) async {
        guard let target = options.value("target"),
              let seconds = options.int("probe-delay") else {
            return
        }
        try? await Task.sleep(nanoseconds: UInt64(seconds) * 1_000_000_000)
        let source = options.value("probe-source") ?? "10.20.0.1"
        let count = options.int("probe-count") ?? 3
        for index in 0..<count {
            let packet = Self.ipv4UDP(
                source: source,
                destination: target,
                sourcePort: UInt16(40000 + index),
                destinationPort: 5001,
                payload: Data("probe-\(name)-\(index)".utf8)
            )
            await engine.receivePacket(PacketTunnelPacket(data: packet, protocolFamily: AF_INET))
            try? await Task.sleep(nanoseconds: 400_000_000)
        }
    }

    // MARK: - 包工具

    static func ipv4UDP(
        source: String,
        destination: String,
        sourcePort: UInt16,
        destinationPort: UInt16,
        payload: Data
    ) -> Data {
        let sourceBytes = source.split(separator: ".").compactMap { UInt8($0) }
        let destinationBytes = destination.split(separator: ".").compactMap { UInt8($0) }
        var data = Data([0x45, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 64, 17, 0x00, 0x00])
        data.append(contentsOf: sourceBytes)
        data.append(contentsOf: destinationBytes)
        let udpLength = UInt16(8 + payload.count)
        data.appendUInt16(sourcePort)
        data.appendUInt16(destinationPort)
        data.appendUInt16(udpLength)
        data.appendUInt16(0)
        data.append(payload)
        let totalLength = UInt16(data.count)
        data[2] = UInt8(totalLength >> 8)
        data[3] = UInt8(totalLength & 0xFF)
        var sum: UInt32 = 0
        for index in stride(from: 0, to: 20, by: 2) {
            sum += UInt32(data[index]) << 8 | UInt32(data[index + 1])
        }
        while sum >> 16 != 0 { sum = (sum & 0xFFFF) + (sum >> 16) }
        let checksum = UInt16(~sum & 0xFFFF)
        data[10] = UInt8(checksum >> 8)
        data[11] = UInt8(checksum & 0xFF)
        return data
    }

    static func swapAddresses(in packet: Data) -> Data? {
        guard packet.count >= 28, packet[0] >> 4 == 4 else { return nil }
        let headerLength = Int(packet[0] & 0x0F) * 4
        guard packet.count >= headerLength + 8 else { return nil }
        var data = packet
        let source = packet.subdata(in: 12..<16)
        let destination = packet.subdata(in: 16..<20)
        data.replaceSubrange(12..<16, with: destination)
        data.replaceSubrange(16..<20, with: source)
        let sourcePort = packet.subdata(in: headerLength..<(headerLength + 2))
        let destinationPort = packet.subdata(in: (headerLength + 2)..<(headerLength + 4))
        data.replaceSubrange(headerLength..<(headerLength + 2), with: destinationPort)
        data.replaceSubrange((headerLength + 2)..<(headerLength + 4), with: sourcePort)
        data[10] = 0
        data[11] = 0
        var sum: UInt32 = 0
        for index in stride(from: 0, to: headerLength, by: 2) {
            sum += UInt32(data[index]) << 8 | UInt32(data[index + 1])
        }
        while sum >> 16 != 0 { sum = (sum & 0xFFFF) + (sum >> 16) }
        let checksum = UInt16(~sum & 0xFFFF)
        data[10] = UInt8(checksum >> 8)
        data[11] = UInt8(checksum & 0xFF)
        return data
    }
}

// MARK: - 记录收到的包

actor Recorder {
    private var packets: [[String: Any]] = []

    func record(_ packet: Data) {
        guard packets.count < 200 else { return }
        guard packet.count >= 20, packet[0] >> 4 == 4 else {
            packets.append(["raw": packet.base64EncodedString()])
            return
        }
        let headerLength = Int(packet[0] & 0x0F) * 4
        var entry: [String: Any] = [
            "src": packet.ipv4String(at: 12),
            "dst": packet.ipv4String(at: 16),
            "protocol": Int(packet[9])
        ]
        if packet[9] == 17, packet.count >= headerLength + 8 {
            entry["src_port"] = Int(packet.readUInt16(at: headerLength))
            entry["dst_port"] = Int(packet.readUInt16(at: headerLength + 2))
            let payload = packet.subdata(in: (headerLength + 8)..<packet.count)
            entry["payload"] = String(data: payload, encoding: .utf8) ?? payload.base64EncodedString()
        }
        packets.append(entry)
    }

    func snapshot() -> [[String: Any]] { packets }
}

// MARK: - `dig` 适配器

/// 把真实 DNS socket 上的查询包装成发往 100.100.100.101:53 的 IP 包喂给内核，
/// 再把内核产出的响应拆出来发回查询方。这样 `dig` 走的是内核真正的
/// MagicDNS 处理路径（IP/UDP 头、校验和、resolver 地址判断全部覆盖）。
final class DNSHarness: @unchecked Sendable {
    private let port: UInt16
    private let sourceAddress: String
    private let harnessPort: UInt16 = 40000
    private var socket: UDPSocket?
    private let lock = NSLock()
    private var pending: [UInt16: TransportEndpoint] = [:]

    init(port: UInt16, sourceAddress: String) {
        self.port = port
        self.sourceAddress = sourceAddress.split(separator: "/").first.map(String.init)
            ?? "10.20.0.2"
    }

    func start(engine: MeshEngine) {
        guard let socket = try? UDPSocket(port: port, host: "127.0.0.1") else {
            print("[dns] cannot bind \(port)")
            return
        }
        self.socket = socket
        socket.addHandler { [weak self] datagram in
            guard let self, datagram.data.count >= 12 else { return }
            let id = datagram.data.readUInt16(at: 0)
            self.lock.lock()
            self.pending[id] = datagram.source
            self.lock.unlock()
            let packet = EasyTierNetTest.ipv4UDP(
                source: self.sourceAddress,
                destination: "100.100.100.101",
                sourcePort: self.harnessPort,
                destinationPort: 53,
                payload: datagram.data
            )
            Task {
                await engine.receivePacket(PacketTunnelPacket(data: packet, protocolFamily: AF_INET))
            }
        }
    }

    /// 内核吐出包时调用；返回 true 表示这个包是 DNS 响应，已处理。
    func handleOutbound(_ packet: Data) -> Bool {
        guard packet.count >= 28, packet[0] >> 4 == 4, packet[9] == 17 else { return false }
        let headerLength = Int(packet[0] & 0x0F) * 4
        guard packet.count >= headerLength + 8 else { return false }
        let sourcePort = packet.readUInt16(at: headerLength)
        let destinationPort = packet.readUInt16(at: headerLength + 2)
        guard sourcePort == 53, destinationPort == harnessPort,
              packet.ipv4String(at: 12) == "100.100.100.101",
              packet.ipv4String(at: 16) == sourceAddress else {
            return false
        }
        let payload = packet.subdata(in: (headerLength + 8)..<packet.count)
        guard payload.count >= 2 else { return true }
        let id = payload.readUInt16(at: 0)
        lock.lock()
        let target = pending.removeValue(forKey: id)
        lock.unlock()
        if let target, let socket {
            try? socket.send(payload, to: target)
        }
        return true
    }

    func stop() async {
        socket?.closeSocket()
        socket = nil
    }
}
