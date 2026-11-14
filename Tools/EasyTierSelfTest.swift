import Foundation
import Network

/// EasyTier Swift 内核自检：不需要真实网络/签名扩展。
/// 用 in-memory transport 起两个 MeshEngine，验证握手、会话建立、
/// IPv4/IPv6 加密包转发。内核源码在 Vendor/SpotierCore（MIT）。
@main
struct EasyTierSelfTest {
    private static var passed = 0
    private static var failed = 0

    private static func check(_ name: String, _ ok: Bool) {
        if ok { passed += 1; print("  PASS  \(name)") }
        else { failed += 1; print("  FAIL  \(name)") }
    }

    static func main() async {
        setvbuf(stdout, nil, _IONBF, 0)
        print("=== EasyTier Swift 内核自检 ===")

        let transportA = InMemoryTransport(endpoint: TransportEndpoint(host: "node-a", port: 10001))
        let transportB = InMemoryTransport(endpoint: TransportEndpoint(host: "node-b", port: 10002))
        transportA.connect(to: transportB)

        let engineA = MeshEngine(transport: transportA, deviceSeed: Data(repeating: 1, count: 32))
        let engineB = MeshEngine(transport: transportB, deviceSeed: Data(repeating: 2, count: 32))

        do {
            try await engineA.start(configuration: configuration(ipv4: "10.0.0.1/24", ipv6: "fd00:0:0:0:0:0:0:1"))
            try await engineB.start(configuration: configuration(ipv4: "10.0.0.2/24", ipv6: "fd00:0:0:0:0:0:0:2"))
            check("engineA 运行", engineA.status == .running)
            check("engineB 运行", engineB.status == .running)

            try await exchangeHello(from: engineA, transport: transportA,
                                    to: engineB, endpoint: transportB.endpoint)
            try await exchangeHello(from: engineB, transport: transportB,
                                    to: engineA, endpoint: transportA.endpoint)
            try await waitUntil(engineA.sessionEstablished(with: engineB), timeout: .milliseconds(1000))
            try await waitUntil(engineB.sessionEstablished(with: engineA), timeout: .milliseconds(1000))
            check("A → B 会话建立", engineA.sessionEstablished(with: engineB))
            check("B → A 会话建立", engineB.sessionEstablished(with: engineA))

            let ipv4 = ipv4Packet(source: [10, 0, 0, 1], destination: [10, 0, 0, 2])
            var outputB = engineB.outboundPackets.makeAsyncIterator()
            await engineA.receivePacket(PacketTunnelPacket(data: ipv4, protocolFamily: AF_INET))
            let receivedIPv4 = await withTimeout(milliseconds: 1000) { await outputB.next() }
            check("IPv4 加密包 A → B", receivedIPv4 == PacketTunnelPacket(data: ipv4, protocolFamily: AF_INET))

            let ipv6 = ipv6Packet(source: [0xfd00, 0, 0, 0, 0, 0, 0, 2],
                                  destination: [0xfd00, 0, 0, 0, 0, 0, 0, 1])
            var outputA = engineA.outboundPackets.makeAsyncIterator()
            await engineB.receivePacket(PacketTunnelPacket(data: ipv6, protocolFamily: AF_INET6))
            let receivedIPv6 = await withTimeout(milliseconds: 1000) { await outputA.next() }
            check("IPv6 加密包 B → A", receivedIPv6 == PacketTunnelPacket(data: ipv6, protocolFamily: AF_INET6))

            let info = engineA.runningInfoData().flatMap {
                try? JSONSerialization.jsonObject(with: $0) as? [String: Any]
            }
            check("running_info 有 my_node_info", info?["my_node_info"] != nil)
            check("running_info 看到 peer", ((info?["peers"] as? [Any])?.isEmpty == false))
        } catch {
            check("流程异常: \(error)", false)
        }

        await engineA.stop()
        await engineB.stop()

        print("通过 \(passed) 项，失败 \(failed) 项")
        exit(failed == 0 ? 0 : 1)
    }

    // MARK: - 测试替身 / 辅助

    private static func configuration(ipv4: String, ipv6: String) -> MeshEngineConfiguration {
        MeshEngineConfiguration(
            networkName: "easytier",
            networkSecret: "secret",
            virtualIPv4: ipv4,
            virtualIPv6: ipv6,
            mtu: 1380
        )
    }

    private static func exchangeHello(from engine: MeshEngine,
                                      transport: InMemoryTransport,
                                      to remote: MeshEngine,
                                      endpoint: TransportEndpoint) async throws {
        guard let identity = engine.localIdentity else { return }
        let frame = CoreFrame(
            type: .control,
            sender: identity.peerID,
            receiver: PeerID(0),
            sequence: 1,
            payload: .control(.hello(ControlMessage.Hello(
                hostname: identity.hostname,
                virtualIPv4: identity.virtualIPv4,
                virtualIPv6: identity.virtualIPv6,
                publicKey: identity.publicKey,
                version: "swift-core"
            )))
        )
        try await transport.send(frame, to: endpoint)
        try await waitUntil(remote.peerStore.peer(id: identity.peerID) != nil,
                            timeout: .milliseconds(1000))
    }

    private static func ipv4Packet(source: [UInt8], destination: [UInt8]) -> Data {
        var data = Data([0x45, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 64, 17, 0x00, 0x00])
        data.append(contentsOf: source)
        data.append(contentsOf: destination)
        return data
    }

    private static func ipv6Packet(source: [UInt16], destination: [UInt16]) -> Data {
        var data = Data([0x60, 0x00, 0x00, 0x00, 0x00, 0x00, 58, 64])
        for group in source + destination {
            data.append(UInt8(group >> 8))
            data.append(UInt8(group & 0xFF))
        }
        return data
    }

    private static func waitUntil(_ condition: @autoclosure @escaping () -> Bool,
                                  timeout: Duration) async throws {
        let start = ContinuousClock.now
        while !condition() {
            if ContinuousClock.now - start > timeout {
                throw SelfTestError.timeout
            }
            try await Task.sleep(for: .milliseconds(10))
        }
    }

    private static func withTimeout<T>(milliseconds: UInt64,
                                       operation: @escaping () async -> T?) async -> T? {
        await withTaskGroup(of: T?.self) { group in
            group.addTask { await operation() }
            group.addTask {
                try? await Task.sleep(for: .milliseconds(milliseconds))
                return nil
            }
            let result = await group.next() ?? nil
            group.cancelAll()
            return result
        }
    }

    enum SelfTestError: Error { case timeout }
}

private extension MeshEngine {
    func sessionEstablished(with remote: MeshEngine) -> Bool {
        guard let peerID = remote.localIdentity?.peerID else { return false }
        return hasEstablishedSession(with: peerID)
    }
}

final class InMemoryTransport: Transport, @unchecked Sendable {
    let endpoint: TransportEndpoint
    let inboundFrames: AsyncStream<TransportInboundFrame>

    private(set) var sentFrames: [CoreFrame] = []
    private var continuation: AsyncStream<TransportInboundFrame>.Continuation?
    private var peers: [TransportEndpoint: InMemoryTransport] = [:]

    init(endpoint: TransportEndpoint) {
        self.endpoint = endpoint
        let stream = AsyncStream<TransportInboundFrame>.makeStream()
        inboundFrames = stream.stream
        continuation = stream.continuation
    }

    func connect(to peer: InMemoryTransport) {
        peers[peer.endpoint] = peer
        peer.peers[endpoint] = self
    }

    func start() async throws {}
    func stop() async { continuation?.finish() }

    func send(_ frame: CoreFrame, to endpoint: TransportEndpoint) async throws {
        guard let peer = peers[endpoint] else { throw TransportError.sendFailed }
        sentFrames.append(frame)
        peer.continuation?.yield(TransportInboundFrame(frame: frame, remoteEndpoint: self.endpoint))
    }
}
