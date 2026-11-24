// MASQUEEngine（CONNECT-IP L3）自检。
//
// 用法：
//   masque-engine-selftest <server> <port> <serverPubB64> <clientPrivB64> <uri>
//                          [network]
// network 传 "h2" 时验证 HTTP/2 CONNECT-IP 传输（默认 HTTP/3）。
//
// 用真实的 ne/Merged/MASQUEEngine.swift + EngineProtocol.swift 编译，验证：
//   - prepare 的静态地址/路由
//   - start 后 CONNECT-IP 建立、ADDRESS_ASSIGN/ROUTE_ADVERTISEMENT 填进
//     engine.addresses / engine.routes
//   - deliver(IP 包) → HTTP Datagram → 服务端回显 → onOutbound
//   - health / probeLatency / freshness
//   - networkChange 后再次 prepare 不会把服务端下发的值冲掉
// 不启动任何 VPN / utun。

import Foundation

let args = CommandLine.arguments
guard args.count >= 6 else {
    FileHandle.standardError.write(Data(
        "usage: masque-engine-selftest <server> <port> <serverPubB64> "
        .utf8))
    FileHandle.standardError.write(Data(
        "<clientPrivB64> <uri>\n".utf8))
    exit(1)
}

let server = args[1]
let port = Int(args[2]) ?? 0
let serverPublicKey = args[3]
let clientPrivateKey = args[4]
let uri = args[5]
let network = args.count > 6 ? args[6] : ""

let config: [String: Any] = {
    var config: [String: Any] = [
        "server": server,
        "port": port,
        "private-key": clientPrivateKey,
        "public-key": serverPublicKey,
        "sni": "localhost",
        "uri": uri,
        "network": network,
        "ip": "172.16.0.2/32",
        "ipv6": "fd00::2/128",
        // 选项正向用例：mtu 全链路生效（分片按 1200 的内层 MTU 走）；
        // dns 声明隧道 DNS 上游；ip-stack 只接受 system。
        "mtu": 1200,
        "remote-dns-resolve": true,
        "dns": ["172.16.0.53"],
        "ip-stack": "system",
    ]
    // h2 没有 QUIC 拥塞控制，拥塞选项只在 h3 配置里出现。
    if network.lowercased() != "h2" {
        config["congestion-controller"] = "newreno"
        config["cwnd"] = 64
    }
    return config
}()

let engine = MASQUEEngine(name: "masque-test")
engine.prepare(config: config)
print("PREPARE addresses=\(engine.addresses) routes=\(engine.routes) "
    + "mtu=\(engine.mtu) source=\(engine.tunnelSourceAddress ?? "nil")")
guard engine.tunnelSourceAddress == "172.16.0.2" else {
    print("FAIL 静态地址没有进入 tunnelSourceAddress")
    exit(2)
}
guard engine.tunnelSourceAddress6 == "fd00::2" else {
    print("FAIL 静态 IPv6 地址没有进入 tunnelSourceAddress6")
    exit(2)
}

let packetLock = NSLock()
var echoedPacket: Data?
var packetDone = DispatchSemaphore(value: 0)
var networkChanges = 0
var networkChangeDone = DispatchSemaphore(value: 0)

engine.onOutbound { packet in
    packetLock.lock()
    echoedPacket = packet
    packetLock.unlock()
    packetDone.signal()
}
engine.setNetworkChangeHandler {
    networkChanges += 1
    // 真实路径：MergedProvider.reapplySettings 会重新 prepare 所有引擎。
    // 这里模拟一次，确认服务端下发的地址/路由不会被静态配置覆盖。
    engine.prepare(config: config)
    networkChangeDone.signal()
}

var startError: Error?
let startDone = DispatchSemaphore(value: 0)
engine.start(config: config) { error in
    startError = error
    startDone.signal()
}
if startDone.wait(timeout: .now() + 30) == .timedOut {
    print("FAIL start timeout")
    exit(3)
}
if let startError {
    print("FAIL start: \(startError.localizedDescription)")
    exit(1)
}
print("START ok health=\(String(describing: engine.health()))")

// 等 ADDRESS_ASSIGN / ROUTE_ADVERTISEMENT 生效（最多 10 秒）。
var configured = false
for _ in 0..<100 {
    if engine.addresses.contains("172.16.0.2/32"),
       engine.addresses.contains("2606:4700:4700::2/128"),
       engine.routes.contains("0.0.0.0/0"),
       engine.routes.contains("::/0"),
       engine.routes.contains("2001:db8:100::/112") {
        configured = true
        break
    }
    Thread.sleep(forTimeInterval: 0.1)
}
guard configured else {
    print("FAIL CONNECT-IP 配置未到达 addresses=\(engine.addresses) routes=\(engine.routes)")
    exit(2)
}
print("CONFIG addresses=\(engine.addresses) routes=\(engine.routes)")
// 选项必须真的落到引擎状态上：mtu 与 dns 上游都能在这里直接读到。
guard engine.mtu == 1200 else {
    print("FAIL mtu 没有生效: \(engine.mtu)")
    exit(2)
}
guard engine.dnsServers == ["172.16.0.53"] else {
    print("FAIL dns 没有进入 engine.dnsServers: \(engine.dnsServers)")
    exit(2)
}
print("PASS mtu=\(engine.mtu) dnsServers=\(engine.dnsServers)（选项进入引擎状态）")
guard engine.tunnelSourceAddress6 == "2606:4700:4700::2" else {
    print("FAIL 服务端下发的 IPv6 地址没有成为 tunnelSourceAddress6: "
        + "\(engine.tunnelSourceAddress6 ?? "nil")")
    exit(2)
}
// 服务端广告了 ::/0 时本机地址已被覆盖，不需要再补 /128 主机路由；
// 回填逻辑只在「地址不在任何广告前缀里」时生效（见 MASQUEEngine）。
if networkChangeDone.wait(timeout: .now() + 10) == .timedOut {
    print("FAIL 没有触发 networkChange")
    exit(2)
}
// networkChange 里重新 prepare 之后，服务端下发的值必须还在。
guard engine.addresses.contains("172.16.0.2/32"),
      engine.addresses.contains("2606:4700:4700::2/128"),
      engine.routes.contains("0.0.0.0/0"),
      engine.routes.contains("2001:db8:100::/112") else {
    print("FAIL prepare 覆盖了 CONNECT-IP 下发值 addresses=\(engine.addresses) "
        + "routes=\(engine.routes)")
    exit(2)
}
print("PASS networkChange + prepare 保留服务端配置 (changes=\(networkChanges))")

// 一个最小 IPv4 包（ICMP），服务端原包回显。
var packet = Data(count: 34)
packet.withUnsafeMutableBytes { raw in
    let p = raw.bindMemory(to: UInt8.self)
    p[0] = 0x45
    p[1] = 0
    p[2] = 0; p[3] = 34
    p[4] = 0x12; p[5] = 0x34
    p[6] = 0x40; p[7] = 0
    p[8] = 64
    p[9] = 1
    p[10] = 0; p[11] = 0
    p[12] = 172; p[13] = 16; p[14] = 0; p[15] = 2
    p[16] = 1; p[17] = 1; p[18] = 1; p[19] = 1
    let marker = Array("MASQUE-IP-TEST".utf8)
    for (i, b) in marker.enumerated() { p[20 + i] = b }
}
engine.deliver(packet, domain: nil, policy: nil)
if packetDone.wait(timeout: .now() + 20) == .timedOut {
    print("FAIL IP echo timeout health=\(String(describing: engine.health()))")
    exit(3)
}
packetLock.lock()
let echoed = echoedPacket
packetLock.unlock()
func ipv4HeaderChecksumValid(_ data: Data) -> Bool {
    guard data.count >= 20 else { return false }
    var sum: UInt32 = 0
    for i in stride(from: 0, to: 20, by: 2) {
        sum &+= (UInt32(data[i]) << 8) | UInt32(data[i + 1])
    }
    while (sum >> 16) != 0 { sum = (sum & 0xffff) + (sum >> 16) }
    return UInt16(sum & 0xffff) == 0xffff
}
guard let echoed,
      echoed.count == packet.count,
      echoed[8] == 63,
      ipv4HeaderChecksumValid(echoed),
      echoed.prefix(8) == packet.prefix(8),
      echoed[9] == packet[9],
      echoed.dropFirst(12) == packet.dropFirst(12) else {
    print("FAIL IP echo mismatch")
    exit(2)
}
print("PASS MASQUEEngine deliver → CONNECT-IP → onOutbound 34B (TTL=63, checksum valid)")

// ── IPv6：同一个 CONNECT-IP 流上承载 IPv6 包（Context ID 0 不变，
//    载荷就是完整 IPv6 包）。
var v6Done = DispatchSemaphore(value: 0)
var v6Packet: Data?
engine.onOutbound { packet in
    packetLock.lock()
    v6Packet = packet
    packetLock.unlock()
    v6Done.signal()
}
var v6 = Data(count: 58)
v6.withUnsafeMutableBytes { raw in
    let p = raw.bindMemory(to: UInt8.self)
    p[0] = 0x60
    p[4] = 0; p[5] = 18
    p[6] = 58
    p[7] = 64
    let src6: [UInt8] = [0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0x00, 0x00,
                         0, 0, 0, 0, 0, 0, 0, 2]
    let dst6: [UInt8] = [0x20, 0x01, 0x0d, 0xb8, 0x01, 0x00, 0, 0,
                         0, 0, 0, 0, 0, 0, 0, 1]
    for (i, b) in src6.enumerated() { p[8 + i] = b }
    for (i, b) in dst6.enumerated() { p[24 + i] = b }
    p[40] = 128
    p[44] = 0x12; p[45] = 0x34
    p[46] = 0; p[47] = 1
    let marker = Array("ENGINE-V6-TEST".utf8)
    for (i, b) in marker.enumerated() { p[48 + i] = b }
}
engine.deliver(v6, domain: nil, policy: nil)
if v6Done.wait(timeout: .now() + 20) == .timedOut {
    print("FAIL IPv6 echo timeout")
    exit(3)
}
packetLock.lock()
let v6Echo = v6Packet
packetLock.unlock()
var expectedV6 = v6
expectedV6[7] = 63
guard v6Echo == expectedV6 else {
    print("FAIL IPv6 echo mismatch")
    exit(2)
}
print("PASS MASQUEEngine IPv6 deliver → CONNECT-IP → onOutbound 58B (HopLimit=63)")

// ── IPv4 分片：合并隧道 utun MTU=1500 时，1280 的 CONNECT-IP 内层 MTU
//    要求大包在引擎里分片。发一个 3000B 的包，服务端逐片回显，重组校验。
let fragmentLock = NSLock()
var fragments: [Data] = []
var fragmentDone = DispatchSemaphore(value: 0)
engine.onOutbound { packet in
    fragmentLock.lock()
    fragments.append(packet)
    let count = fragments.count
    fragmentLock.unlock()
    if count >= 3 { fragmentDone.signal() }
}

var bigPacket = Data(count: 3000)
bigPacket.withUnsafeMutableBytes { raw in
    let p = raw.bindMemory(to: UInt8.self)
    p[0] = 0x45
    p[1] = 0
    p[2] = UInt8((3000 >> 8) & 0xff); p[3] = UInt8(3000 & 0xff)
    p[4] = 0xab; p[5] = 0xcd
    p[6] = 0x40; p[7] = 0
    p[8] = 64
    p[9] = 1
    p[10] = 0; p[11] = 0
    p[12] = 172; p[13] = 16; p[14] = 0; p[15] = 2
    p[16] = 1; p[17] = 1; p[18] = 1; p[19] = 1
}
let originalPayload = Data(bigPacket[20...])
engine.deliver(bigPacket, domain: nil, policy: nil)
if fragmentDone.wait(timeout: .now() + 20) == .timedOut {
    print("FAIL 分片回显超时（收到 \(fragments.count) 片）")
    exit(3)
}
fragmentLock.lock()
let receivedFragments = fragments
fragmentLock.unlock()
let sorted = receivedFragments.sorted {
    let a = (UInt16($0[6] & 0x1f) << 8) | UInt16($0[7])
    let b = (UInt16($1[6] & 0x1f) << 8) | UInt16($1[7])
    return a < b
}
var reassembled = Data()
var expectedOffset = 0
for (index, fragment) in sorted.enumerated() {
    let ihl = Int(fragment[0] & 0x0f) * 4
    let flagsOffset = UInt16(fragment[6]) << 8 | UInt16(fragment[7])
    let offset = Int(flagsOffset & 0x1fff) * 8
    let more = (flagsOffset & 0x2000) != 0
    if offset != expectedOffset {
        print("FAIL 分片偏移不连续 \(offset) != \(expectedOffset)")
        exit(2)
    }
    expectedOffset += fragment.count - ihl
    if index == sorted.count - 1 {
        if more { print("FAIL 最后一片仍带 MF"); exit(2) }
    } else if !more {
        print("FAIL 中间片缺少 MF"); exit(2)
    }
    reassembled.append(fragment[ihl...])
}
guard reassembled == originalPayload else {
    print("FAIL 分片重组内容不一致 (\(reassembled.count) != \(originalPayload.count))")
    exit(2)
}
print("PASS MASQUEEngine IPv4 分片 \(sorted.count) 片 → 重组 \(reassembled.count)B")

guard engine.health() == true else {
    print("FAIL health != true")
    exit(2)
}
let latencyDone = DispatchSemaphore(value: 0)
var latency: Double?
engine.probeLatency { seconds in
    latency = seconds
    latencyDone.signal()
}
if latencyDone.wait(timeout: .now() + 5) == .timedOut || latency == nil {
    print("FAIL probeLatency 无结果")
    exit(2)
}
print("PASS probeLatency \(String(format: "%.3f", (latency ?? 0) * 1000)) ms")
if let freshness = engine.freshness(), freshness > 5 {
    print("FAIL freshness \(freshness) 过大")
    exit(2)
}
print("PASS freshness \(String(format: "%.3f", engine.freshness() ?? -1)) s")

// ── IPv4 / UDP 报文工具（只给下面的隧道内 DNS 用例用）──────────────────

func inetChecksum(_ data: [UInt8]) -> UInt16 {
    var sum: UInt32 = 0
    var index = 0
    while index + 1 < data.count {
        sum += (UInt32(data[index]) << 8) | UInt32(data[index + 1])
        index += 2
    }
    if index < data.count { sum += UInt32(data[index]) << 8 }
    while sum >> 16 != 0 { sum = (sum & 0xffff) + (sum >> 16) }
    return ~UInt16(sum & 0xffff)
}

func ipv4UDPPacket(src: [UInt8], dst: [UInt8], srcPort: UInt16,
                   dstPort: UInt16, payload: Data) -> Data {
    var udp = Data()
    udp.append(contentsOf: [UInt8(srcPort >> 8), UInt8(srcPort & 0xff),
                            UInt8(dstPort >> 8), UInt8(dstPort & 0xff)])
    let udpLength = 8 + payload.count
    udp.append(contentsOf: [UInt8(udpLength >> 8), UInt8(udpLength & 0xff),
                            0, 0])
    udp.append(payload)
    var pseudo = Data(src)
    pseudo.append(contentsOf: dst)
    pseudo.append(contentsOf: [0, 17,
                               UInt8(udpLength >> 8), UInt8(udpLength & 0xff)])
    pseudo.append(udp)
    let checksum = inetChecksum([UInt8](pseudo))
    udp[6] = UInt8((checksum >> 8) & 0xff)
    udp[7] = UInt8(checksum & 0xff)

    var header = Data([0x45, 0x00])
    let total = 20 + udp.count
    header.append(contentsOf: [UInt8(total >> 8), UInt8(total & 0xff)])
    header.append(contentsOf: [0x12, 0x34, 0x40, 0x00, 64, 17, 0, 0])
    header.append(contentsOf: src)
    header.append(contentsOf: dst)
    let headerChecksum = inetChecksum([UInt8](header))
    header[10] = UInt8((headerChecksum >> 8) & 0xff)
    header[11] = UInt8(headerChecksum & 0xff)
    return header + udp
}

func ipv4UDPPayload(_ packet: Data) -> (srcPort: UInt16, dstPort: UInt16,
                                        payload: Data)? {
    guard packet.count >= 28, (packet[0] >> 4) == 4, packet[9] == 17 else {
        return nil
    }
    let ihl = Int(packet[0] & 0x0f) * 4
    guard packet.count >= ihl + 8 else { return nil }
    let srcPort = UInt16(packet[ihl]) << 8 | UInt16(packet[ihl + 1])
    let dstPort = UInt16(packet[ihl + 2]) << 8 | UInt16(packet[ihl + 3])
    let length = Int(UInt16(packet[ihl + 4]) << 8 | UInt16(packet[ihl + 5]))
    guard length >= 8, ihl + length <= packet.count else { return nil }
    return (srcPort, dstPort, packet.subdata(in: (ihl + 8)..<(ihl + length)))
}

// ── 选项负向：非法/未实现值必须在 prepare/start 阶段明确失败 ─────────────

@MainActor func expectEngineConfigRejected(_ label: String, overrides: [String: Any]) {
    var badConfig = config
    for (key, value) in overrides { badConfig[key] = value }
    let badEngine = MASQUEEngine(name: "masque-bad")
    badEngine.prepare(config: badConfig)
    var message: String?
    let done = DispatchSemaphore(value: 0)
    badEngine.start(config: badConfig) { error in
        message = error?.localizedDescription
        done.signal()
    }
    if done.wait(timeout: .now() + 5) == .timedOut {
        print("FAIL 负向 \(label)：start 没有立即失败")
        exit(2)
    }
    guard let message else {
        print("FAIL 负向 \(label)：非法配置被接受")
        exit(2)
    }
    print("PASS 拒绝 \(label): \(message)")
}

expectEngineConfigRejected("mtu=500（太小）", overrides: ["mtu": 500])
expectEngineConfigRejected("mtu=2000（太大）", overrides: ["mtu": 2000])
expectEngineConfigRejected("ip-stack=gvisor（未实现）",
                           overrides: ["ip-stack": "gvisor"])
expectEngineConfigRejected("congestion-controller=brutal（无速率来源）",
                           overrides: ["congestion-controller": "brutal"])
expectEngineConfigRejected("bbr-profile=standard（只支持 BBRv1）",
                           overrides: ["bbr-profile": "standard"])
expectEngineConfigRejected("cwnd=0（非法窗口）", overrides: ["cwnd": 0])
expectEngineConfigRejected("remote-dns-resolve 无 dns",
                           overrides: ["remote-dns-resolve": true, "dns": []])
expectEngineConfigRejected("network=h2 + congestion-controller",
                           overrides: ["network": "h2",
                                       "congestion-controller": "newreno"])

// ── 隧道内 DNS：DNS 查询 IP 包经 CONNECT-IP 发出，服务端 DNS 应答器回包 ──
//
// 客户端把 A 查询封成 IPv4/UDP 包（源=隧道地址 172.16.0.2，目的=配置的
// dns 172.16.0.53:53）交给 engine.deliver；服务端 Tools/MASQUEServer 在
// CONNECT-IP 流里识别 DNS 查询并返回 A=198.51.100.7。这里校验回包内容。
let dnsQuery = DnsMessage.buildQuery("masque-ip-dns.test")
let dnsPacket = ipv4UDPPacket(src: [172, 16, 0, 2], dst: [172, 16, 0, 53],
                              srcPort: 40000, dstPort: 53, payload: dnsQuery)
let dnsLock = NSLock()
var dnsResponse: Data?
let dnsDone = DispatchSemaphore(value: 0)
engine.onOutbound { packet in
    guard let udp = ipv4UDPPayload(packet), udp.dstPort == 40000,
          udp.srcPort == 53 else { return }
    dnsLock.lock()
    dnsResponse = udp.payload
    dnsLock.unlock()
    dnsDone.signal()
}
engine.deliver(dnsPacket, domain: nil, policy: nil)
if dnsDone.wait(timeout: .now() + 20) == .timedOut {
    print("FAIL 隧道内 DNS 查询没有回包")
    exit(3)
}
dnsLock.lock()
let response = dnsResponse
dnsLock.unlock()
guard let response,
      let answer = DnsMessage.parseAnswers(response).first,
      answer.ip == "198.51.100.7" else {
    print("FAIL 隧道内 DNS 应答内容不符: \(String(describing: response?.count))B")
    exit(2)
}
print("PASS 隧道内 DNS 172.16.0.53:53 → \(answer.ip)"
    + "（\(dnsPacket.count)B 查询 / \(response.count)B 应答）")

engine.stop()
print("PASS masque CONNECT-IP engine")
exit(0)
