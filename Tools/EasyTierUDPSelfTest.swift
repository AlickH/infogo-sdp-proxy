import Foundation
import Network

/// EasyTier 真实 UDP 自检：两个 MeshEngine 各开 UDP listener，
/// B 用 bootstrap peer 连 A，验证双向会话/路由/IPv4 加密包。
@main
struct EasyTierUDPSelfTest {
    private static var passed = 0
    private static var failed = 0

    private static func check(_ name: String, _ ok: Bool) {
        if ok { passed += 1; print("  PASS  \(name)") }
        else { failed += 1; print("  FAIL  \(name)") }
    }

    static func main() async {
        setvbuf(stdout, nil, _IONBF, 0)
        print("=== EasyTier 真实 UDP 自检 ===")
        let a = MeshEngine(deviceSeed: Data(repeating: 0xA1, count: 32))
        let b = MeshEngine(deviceSeed: Data(repeating: 0xB2, count: 32))
        do {
            try await a.start(configuration: MeshEngineConfiguration(
                networkName: "udp-selftest", networkSecret: "secret",
                virtualIPv4: "10.9.0.1/24",
                listeners: ["udp://127.0.0.1:21010"]))
            try await b.start(configuration: MeshEngineConfiguration(
                networkName: "udp-selftest", networkSecret: "secret",
                virtualIPv4: "10.9.0.2/24",
                peers: ["udp://127.0.0.1:21010"],
                listeners: ["udp://127.0.0.1:21011"]))
            guard let aid = a.localIdentity?.peerID, let bid = b.localIdentity?.peerID else {
                print("FAIL 缺少 identity"); exit(1)
            }
            try await waitUntil(a.hasEstablishedSession(with: bid), timeout: .seconds(5))
            try await waitUntil(b.hasEstablishedSession(with: aid), timeout: .seconds(5))
            check("A 有 peer B", a.peerStore.peer(id: bid) != nil)
            check("B 有 peer A", b.peerStore.peer(id: aid) != nil)
            check("A→B 会话", a.hasEstablishedSession(with: bid))
            check("B→A 会话", b.hasEstablishedSession(with: aid))
            check("A 有 B 的路由", a.routeTable.routes.contains { String(describing: $0).contains("10.9.0.2") } || a.routeTable.routes.count == 1)
            check("B 有 A 的路由", b.routeTable.routes.count == 1)

            let ab = ipv4Packet(source: [10, 9, 0, 1], destination: [10, 9, 0, 2])
            var outB = b.outboundPackets.makeAsyncIterator()
            await a.receivePacket(PacketTunnelPacket(data: ab, protocolFamily: AF_INET))
            let gotAB = await withTimeout(milliseconds: 2000) { await outB.next() }
            check("IPv4 A→B", gotAB == PacketTunnelPacket(data: ab, protocolFamily: AF_INET))

            let ba = ipv4Packet(source: [10, 9, 0, 2], destination: [10, 9, 0, 1])
            var outA = a.outboundPackets.makeAsyncIterator()
            await b.receivePacket(PacketTunnelPacket(data: ba, protocolFamily: AF_INET))
            let gotBA = await withTimeout(milliseconds: 2000) { await outA.next() }
            check("IPv4 B→A", gotBA == PacketTunnelPacket(data: ba, protocolFamily: AF_INET))
        } catch {
            check("流程异常: \(error)", false)
        }
        await a.stop(); await b.stop()

        // IPv6 环回直连：双引擎仅开 v6 listener + 虚拟 v6 地址，验证 v6 会话与包透传。
        let c = MeshEngine(deviceSeed: Data(repeating: 0xC3, count: 32))
        let d = MeshEngine(deviceSeed: Data(repeating: 0xD4, count: 32))
        do {
            try await c.start(configuration: MeshEngineConfiguration(
                networkName: "udp-selftest", networkSecret: "secret",
                virtualIPv6: "fd00::1/64",
                listeners: ["udp://[::1]:21012"]))
            try await d.start(configuration: MeshEngineConfiguration(
                networkName: "udp-selftest", networkSecret: "secret",
                virtualIPv6: "fd00::2/64",
                peers: ["udp://[::1]:21012"],
                listeners: ["udp://[::1]:21013"]))
            guard let cid = c.localIdentity?.peerID, let did = d.localIdentity?.peerID else {
                print("FAIL v6 缺少 identity"); exit(1)
            }
            try await waitUntil(c.hasEstablishedSession(with: did), timeout: .seconds(5))
            try await waitUntil(d.hasEstablishedSession(with: cid), timeout: .seconds(5))
            check("v6 C→D 会话", c.hasEstablishedSession(with: did))
            check("v6 D→C 会话", d.hasEstablishedSession(with: cid))

            let ping6 = ipv6Packet(sourceLast: 1, destinationLast: 2)
            var outD = d.outboundPackets.makeAsyncIterator()
            await c.receivePacket(PacketTunnelPacket(data: ping6, protocolFamily: AF_INET6))
            let got6 = await withTimeout(milliseconds: 2000) { await outD.next() }
            check("IPv6 C→D", got6 == PacketTunnelPacket(data: ping6, protocolFamily: AF_INET6))
        } catch {
            check("v6 流程异常: \(error)", false)
        }
        await c.stop(); await d.stop()
        print("通过 \(passed) 项，失败 \(failed) 项")
        exit(failed == 0 ? 0 : 1)
    }

    private static func ipv4Packet(source: [UInt8], destination: [UInt8]) -> Data {
        var data = Data([0x45, 0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 64, 17, 0, 0])
        data.append(contentsOf: source); data.append(contentsOf: destination)
        return data
    }

    /// 最小 IPv6 包头（无载荷，nextHeader=59 No Next Header）；src/dst 为 fd00::N。
    private static func ipv6Packet(sourceLast: UInt8, destinationLast: UInt8) -> Data {
        var data = Data([0x60, 0, 0, 0, 0, 0, 59, 64])
        var src = [UInt8](repeating: 0, count: 16)
        src[0] = 0xFD
        src[15] = sourceLast
        var dst = [UInt8](repeating: 0, count: 16)
        dst[0] = 0xFD
        dst[15] = destinationLast
        data.append(contentsOf: src)
        data.append(contentsOf: dst)
        return data
    }

    private static func waitUntil(_ condition: @autoclosure @escaping () -> Bool,
                                  timeout: Duration) async throws {
        let start = ContinuousClock.now
        while !condition() {
            if ContinuousClock.now - start > timeout { throw SelfTestError.timeout }
            try await Task.sleep(for: .milliseconds(10))
        }
    }

    private static func withTimeout<T>(milliseconds: UInt64,
                                       operation: @escaping () async -> T?) async -> T? {
        await withTaskGroup(of: T?.self) { group in
            group.addTask { await operation() }
            group.addTask { try? await Task.sleep(for: .milliseconds(milliseconds)); return nil }
            let result = await group.next() ?? nil
            group.cancelAll()
            return result
        }
    }

    enum SelfTestError: Error { case timeout }
}
