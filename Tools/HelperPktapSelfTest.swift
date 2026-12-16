import Foundation
import Darwin

private var failures = 0

private func check(_ cond: Bool, _ name: String) {
    if cond {
        print("  PASS  \(name)")
    } else {
        print("  FAIL  \(name)")
        failures += 1
    }
}

private func putLE32(_ buf: inout [UInt8], offset: Int, _ v: UInt32) {
    buf[offset] = UInt8(v & 0xFF)
    buf[offset + 1] = UInt8((v >> 8) & 0xFF)
    buf[offset + 2] = UInt8((v >> 16) & 0xFF)
    buf[offset + 3] = UInt8((v >> 24) & 0xFF)
}

private func putCString(_ buf: inout [UInt8], offset: Int, maxLen: Int, _ text: String) {
    let bytes = Array(text.utf8.prefix(maxLen - 1))
    for i in 0..<bytes.count {
        buf[offset + i] = bytes[i]
    }
}

/// 构造合成的 XNU DLT_PKTAP 报文（精确对齐 `struct pktap_header` 偏移）。
private func makePktapPacket(
    pthLength: UInt32 = 160,
    typeNext: UInt32 = 1,
    flags: UInt32 = 0x0000_0002, // PTH_FLAG_DIR_OUT
    family: UInt32 = UInt32(AF_INET),
    preLen: UInt32 = 4,
    pid: Int32 = 4321,
    comm: String = "nsurlsessiond",
    epid: Int32 = 1234,
    ecomm: String = "Gemini",
    ifname: String = "utun4",
    ipPayload: [UInt8]
) -> [UInt8] {
    var buf = [UInt8](repeating: 0, count: Int(pthLength + preLen) + ipPayload.count)
    putLE32(&buf, offset: 0, pthLength)
    putLE32(&buf, offset: 4, typeNext)
    putLE32(&buf, offset: 8, preLen == 14 ? 1 : 0) // DLT_EN10MB / DLT_NULL
    putCString(&buf, offset: 12, maxLen: 24, ifname)
    putLE32(&buf, offset: 36, flags)
    putLE32(&buf, offset: 40, family)
    putLE32(&buf, offset: 44, preLen)
    putLE32(&buf, offset: 48, 0)
    putLE32(&buf, offset: 52, UInt32(bitPattern: pid))
    putCString(&buf, offset: 56, maxLen: 17, comm)
    if pthLength >= 105 {
        putLE32(&buf, offset: 84, UInt32(bitPattern: epid))
        putCString(&buf, offset: 88, maxLen: 17, ecomm)
    }
    let start = Int(pthLength + preLen)
    for i in 0..<ipPayload.count {
        buf[start + i] = ipPayload[i]
    }
    return buf
}

private func makeIPv4TCP(srcPort: UInt16, dstPort: UInt16, tcpFlags: UInt8, ihlWords: UInt8 = 5, fragOffset: UInt16 = 0) -> [UInt8] {
    let ihl = Int(ihlWords) * 4
    var pkt = [UInt8](repeating: 0, count: ihl + 20)
    pkt[0] = (4 << 4) | (ihlWords & 0x0F)
    pkt[6] = UInt8((fragOffset >> 8) & 0xFF)
    pkt[7] = UInt8(fragOffset & 0xFF)
    pkt[9] = UInt8(IPPROTO_TCP)
    pkt[ihl] = UInt8(srcPort >> 8)
    pkt[ihl + 1] = UInt8(srcPort & 0xFF)
    pkt[ihl + 2] = UInt8(dstPort >> 8)
    pkt[ihl + 3] = UInt8(dstPort & 0xFF)
    pkt[ihl + 13] = tcpFlags
    return pkt
}

private func makeIPv4UDP(srcPort: UInt16, dstPort: UInt16) -> [UInt8] {
    var pkt = [UInt8](repeating: 0, count: 28)
    pkt[0] = 0x45
    pkt[9] = UInt8(IPPROTO_UDP)
    pkt[20] = UInt8(srcPort >> 8)
    pkt[21] = UInt8(srcPort & 0xFF)
    pkt[22] = UInt8(dstPort >> 8)
    pkt[23] = UInt8(dstPort & 0xFF)
    return pkt
}

private func makeIPv6TCP(srcPort: UInt16, dstPort: UInt16, tcpFlags: UInt8) -> [UInt8] {
    var pkt = [UInt8](repeating: 0, count: 60)
    pkt[0] = 0x60
    pkt[6] = UInt8(IPPROTO_TCP)
    pkt[40] = UInt8(srcPort >> 8)
    pkt[41] = UInt8(srcPort & 0xFF)
    pkt[42] = UInt8(dstPort >> 8)
    pkt[43] = UInt8(dstPort & 0xFF)
    pkt[53] = tcpFlags
    return pkt
}

private func makeIPv6UDP(srcPort: UInt16, dstPort: UInt16) -> [UInt8] {
    var pkt = [UInt8](repeating: 0, count: 48)
    pkt[0] = 0x60
    pkt[6] = UInt8(IPPROTO_UDP)
    pkt[40] = UInt8(srcPort >> 8)
    pkt[41] = UInt8(srcPort & 0xFF)
    pkt[42] = UInt8(dstPort >> 8)
    pkt[43] = UInt8(dstPort & 0xFF)
    return pkt
}

private func cStringFromTuple<T>(_ tuple: T) -> String {
    withUnsafeBytes(of: tuple) { raw in
        let bytes = raw.prefix { $0 != 0 }
        return String(decoding: bytes, as: UTF8.self)
    }
}

@main
struct HelperPktapSelfTest {
    static func main() {
        // 1. BPF 过滤器测试
        let v4Syn = makePktapPacket(ipPayload: makeIPv4TCP(srcPort: 54321, dstPort: 443, tcpFlags: 0x02))
        check(flame_pktap_bpf_matches(v4Syn, v4Syn.count), "BPF 放行 IPv4 出站 TCP SYN")

        let v4SynWithOpts = makePktapPacket(ipPayload: makeIPv4TCP(srcPort: 54321, dstPort: 443, tcpFlags: 0x02, ihlWords: 6))
        check(flame_pktap_bpf_matches(v4SynWithOpts, v4SynWithOpts.count), "BPF 正确处理带 IPv4 选项的 TCP SYN (IHL=24)")

        let v4SynAck = makePktapPacket(ipPayload: makeIPv4TCP(srcPort: 54321, dstPort: 443, tcpFlags: 0x12))
        check(!flame_pktap_bpf_matches(v4SynAck, v4SynAck.count), "BPF 过滤 IPv4 TCP SYN+ACK")

        let v4PshAck = makePktapPacket(ipPayload: makeIPv4TCP(srcPort: 54321, dstPort: 443, tcpFlags: 0x18))
        check(!flame_pktap_bpf_matches(v4PshAck, v4PshAck.count), "BPF 过滤 IPv4 TCP PSH+ACK 数据包")

        let v4Udp = makePktapPacket(ipPayload: makeIPv4UDP(srcPort: 55111, dstPort: 443))
        check(flame_pktap_bpf_matches(v4Udp, v4Udp.count), "BPF 放行 IPv4 出站 UDP/QUIC")

        let v6Syn = makePktapPacket(family: UInt32(AF_INET6), ipPayload: makeIPv6TCP(srcPort: 54322, dstPort: 443, tcpFlags: 0x02))
        check(flame_pktap_bpf_matches(v6Syn, v6Syn.count), "BPF 放行 IPv6 出站 TCP SYN")

        let v6Ack = makePktapPacket(family: UInt32(AF_INET6), ipPayload: makeIPv6TCP(srcPort: 54322, dstPort: 443, tcpFlags: 0x10))
        check(!flame_pktap_bpf_matches(v6Ack, v6Ack.count), "BPF 过滤 IPv6 TCP ACK 数据包")

        let v6Udp = makePktapPacket(family: UInt32(AF_INET6), ipPayload: makeIPv6UDP(srcPort: 55222, dstPort: 443))
        check(flame_pktap_bpf_matches(v6Udp, v6Udp.count), "BPF 放行 IPv6 出站 UDP/QUIC")

        let inbound = makePktapPacket(flags: 0x0000_0001, ipPayload: makeIPv4TCP(srcPort: 443, dstPort: 54321, tcpFlags: 0x02))
        check(!flame_pktap_bpf_matches(inbound, inbound.count), "BPF 过滤入站方向报文")

        let pidZero = makePktapPacket(pid: 0, ipPayload: makeIPv4UDP(srcPort: 55111, dstPort: 443))
        check(!flame_pktap_bpf_matches(pidZero, pidZero.count), "BPF 过滤 pid == 0 内核报文")

        let pidNeg = makePktapPacket(pid: -1, ipPayload: makeIPv4UDP(srcPort: 55111, dstPort: 443))
        check(!flame_pktap_bpf_matches(pidNeg, pidNeg.count), "BPF 过滤 pid == -1 未知进程报文")

        let etherSyn = makePktapPacket(preLen: 14, ifname: "en0", ipPayload: makeIPv4TCP(srcPort: 60001, dstPort: 443, tcpFlags: 0x02))
        check(flame_pktap_bpf_matches(etherSyn, etherSyn.count), "BPF 支持 DLT_EN10MB (pre_len=14) 物理网卡出站 SYN")

        // macOS XNU 真实 pktap_header 长度为 280 (0x0118) 字节：BPF 必须精确解析 16 位小端 pth_length 并过滤非 SYN 数据包
        let hdr280Syn = makePktapPacket(pthLength: 280, ipPayload: makeIPv4TCP(srcPort: 60002, dstPort: 443, tcpFlags: 0x02))
        check(flame_pktap_bpf_matches(hdr280Syn, hdr280Syn.count), "BPF 精确放行 pth_length=280 的 IPv4 TCP SYN")

        let hdr280Ack = makePktapPacket(pthLength: 280, ipPayload: makeIPv4TCP(srcPort: 60002, dstPort: 443, tcpFlags: 0x18))
        check(!flame_pktap_bpf_matches(hdr280Ack, hdr280Ack.count), "BPF 精确过滤 pth_length=280 的 IPv4 TCP PSH+ACK 数据包")

        let hdr280Udp = makePktapPacket(pthLength: 280, ipPayload: makeIPv4UDP(srcPort: 60003, dstPort: 443))
        check(flame_pktap_bpf_matches(hdr280Udp, hdr280Udp.count), "BPF 精确放行 pth_length=280 的 IPv4 UDP/QUIC")

        let hdr280V6Ack = makePktapPacket(pthLength: 280, family: UInt32(AF_INET6), ipPayload: makeIPv6TCP(srcPort: 60004, dstPort: 443, tcpFlags: 0x10))
        check(!flame_pktap_bpf_matches(hdr280V6Ack, hdr280V6Ack.count), "BPF 精确过滤 pth_length=280 的 IPv6 TCP ACK 数据包")

        // Fallback: pth_frame_pre_length == 0 但实际带 4 字节 DLT_NULL 头（常见于 utun/lo0）
        var nullLinkPayload: [UInt8] = [0x00, 0x00, 0x00, 0x02] // AF_INET
        nullLinkPayload.append(contentsOf: makeIPv4UDP(srcPort: 56001, dstPort: 443))
        let nullZeroPre = makePktapPacket(family: 0, preLen: 0, ifname: "utun4", ipPayload: nullLinkPayload)
        check(flame_pktap_bpf_matches(nullZeroPre, nullZeroPre.count), "BPF 支持 pre_len=0 + DLT_NULL (+4) 兜底与 family=0")
        var evNullZero = flame_pktap_event_t()
        check(flame_pktap_parse_packet(nullZeroPre, nullZeroPre.count, &evNullZero) && evNullZero.src_port == 56001 && evNullZero.proto == UInt8(IPPROTO_UDP),
              "解析 pre_len=0 + DLT_NULL (+4) 准确")

        // Fallback: pth_frame_pre_length == 0 但实际带 14 字节以太网头 (DLT_EN10MB)
        var ethLinkPayload = [UInt8](repeating: 0, count: 14)
        ethLinkPayload[12] = 0x08; ethLinkPayload[13] = 0x00
        ethLinkPayload.append(contentsOf: makeIPv4TCP(srcPort: 56002, dstPort: 443, tcpFlags: 0x02))
        var ethZeroPre = makePktapPacket(family: 0, preLen: 0, ifname: "en0", ipPayload: ethLinkPayload)
        putLE32(&ethZeroPre, offset: 8, 1) // DLT_EN10MB
        check(flame_pktap_bpf_matches(ethZeroPre, ethZeroPre.count), "BPF 支持 pre_len=0 + DLT_EN10MB (+14) 兜底")
        var evEthZero = flame_pktap_event_t()
        check(flame_pktap_parse_packet(ethZeroPre, ethZeroPre.count, &evEthZero) && evEthZero.src_port == 56002 && evEthZero.is_syn == 1,
              "解析 pre_len=0 + DLT_EN10MB (+14) 准确")

        // 非 IP 以太网帧（ARP）即使 pre_len=0 也不得误放行
        var arpPayload = [UInt8](repeating: 0, count: 42)
        arpPayload[12] = 0x08; arpPayload[13] = 0x06
        var arpPkt = makePktapPacket(family: 0, preLen: 0, ifname: "en0", ipPayload: arpPayload)
        putLE32(&arpPkt, offset: 8, 1)
        check(!flame_pktap_bpf_matches(arpPkt, arpPkt.count), "BPF 过滤 pre_len=0 的非 IP (ARP) 帧")

        // 2. pktap 报文解析测试
        var ev = flame_pktap_event_t()
        check(flame_pktap_parse_packet(v4Syn, v4Syn.count, &ev), "解析 IPv4 TCP SYN 成功")
        check(ev.src_port == 54321 && ev.dst_port == 443 && ev.proto == UInt8(IPPROTO_TCP) && ev.is_syn == 1,
              "IPv4 TCP SYN 端口/协议/标志位准确")
        check(ev.pid == 4321 && ev.epid == 1234, "提取 pth_pid 与 pth_epid 准确")
        check(cStringFromTuple(ev.comm) == "nsurlsessiond" && cStringFromTuple(ev.ecomm) == "Gemini" && cStringFromTuple(ev.ifname) == "utun4",
              "提取 pth_comm / pth_ecomm / pth_ifname 准确")

        var ev6 = flame_pktap_event_t()
        check(flame_pktap_parse_packet(v6Udp, v6Udp.count, &ev6), "解析 IPv6 UDP 成功")
        check(ev6.src_port == 55222 && ev6.dst_port == 443 && ev6.proto == UInt8(IPPROTO_UDP) && ev6.is_syn == 0,
              "IPv6 UDP 端口/协议准确")

        var evEther = flame_pktap_event_t()
        check(flame_pktap_parse_packet(etherSyn, etherSyn.count, &evEther), "解析 en0 pre_len=14 成功")
        check(evEther.src_port == 60001 && cStringFromTuple(evEther.ifname) == "en0", "en0 偏移与网卡名解析准确")

        let fragPkt = makePktapPacket(ipPayload: makeIPv4TCP(srcPort: 54321, dstPort: 443, tcpFlags: 0x02, fragOffset: 8))
        var evFrag = flame_pktap_event_t()
        check(!flame_pktap_parse_packet(fragPkt, fragPkt.count, &evFrag), "拒绝非首片 IPv4 分片")

        // 3. PortAttributionTable TCP/UDP 分桶隔离测试
        let table = PortAttributionTable()
        table.upsert(proto: .tcp, port: 54321, dstPort: 443, pid: 100, name: "Safari", path: "/Applications/Safari.app/Contents/MacOS/Safari", now: 1000)
        table.upsert(proto: .udp, port: 54321, dstPort: 443, pid: 200, name: "Gemini", path: "/Applications/Gemini.app/Contents/MacOS/Gemini", now: 1001)

        let tcpEntry = table.lookup(port: 54321, proto: .tcp, now: 1002)
        let udpEntry = table.lookup(port: 54321, proto: .udp, now: 1002)
        check(tcpEntry?.name == "Safari" && tcpEntry?.pid == 100, "同端口 TCP 桶归属 Safari 不被 UDP 覆盖")
        check(udpEntry?.name == "Gemini" && udpEntry?.pid == 200, "同端口 UDP 桶归属 Gemini 不被 TCP 覆盖")

        let tcpJSON = table.portJSON(port: 54321, proto: .tcp, now: 1002)
        let udpJSON = table.portJSON(port: 54321, proto: .udp, now: 1002)
        let tcpObj = (try? JSONSerialization.jsonObject(with: tcpJSON)) as? [String: Any]
        let udpObj = (try? JSONSerialization.jsonObject(with: udpJSON)) as? [String: Any]
        check(tcpObj?["name"] as? String == "Safari" && tcpObj?["proto"] as? String == "tcp", "单端口 TCP JSON 正确返回 Safari")
        check(udpObj?["name"] as? String == "Gemini" && udpObj?["proto"] as? String == "udp", "单端口 UDP JSON 正确返回 Gemini")

        let fullJSON = table.buildJSON(now: 1002)
        let fullObj = (try? JSONSerialization.jsonObject(with: fullJSON)) as? [String: Any]
        let tcpMap = fullObj?["tcp"] as? [String: [String: Any]]
        let udpMap = fullObj?["udp"] as? [String: [String: Any]]
        let portsMap = fullObj?["ports"] as? [String: [String: Any]]
        check(tcpMap?["54321"]?["name"] as? String == "Safari", "全表 JSON 包含独立 tcp 映射")
        check(udpMap?["54321"]?["name"] as? String == "Gemini", "全表 JSON 包含独立 udp 映射")
        check(portsMap?["54321"]?["name"] as? String == "Gemini", "全表 JSON 兼容 ports 字段并保留较新记录")
        check(tcpObj?["firstSeen"] as? Int == 1000, "单端口 JSON 输出 firstSeen")

        // 同 PID 刷新保留 firstSeen，换 PID 重置
        table.upsert(proto: .tcp, port: 54321, dstPort: 443, pid: 100, name: "Safari", path: "/Applications/Safari.app/Contents/MacOS/Safari", now: 1010)
        let refreshed = table.lookup(port: 54321, proto: .tcp, now: 1011)
        check(refreshed?.firstSeen == 1000 && refreshed?.lastSeen == 1010, "同 PID 刷新保留 firstSeen 并更新 lastSeen")
        table.upsert(proto: .tcp, port: 54321, dstPort: 443, pid: 300, name: "Other", path: "/tmp/Other", now: 1020)
        let replaced = table.lookup(port: 54321, proto: .tcp, now: 1021)
        check(replaced?.firstSeen == 1020 && replaced?.pid == 300, "换 PID 重置 firstSeen")

        // 4. NetstatParser 动态列解析测试
        let tcpLine = "tcp4       0      0  198.18.0.1.54321       142.250.1.1.443        ESTABLISHED    131072 131072  Google Chrome:4321     00000 00000 00000000 00000000"
        let parsedTCP = NetstatParser.parseLine(tcpLine)
        check(parsedTCP?.port == 54321 && parsedTCP?.pid == 4321 && parsedTCP?.name == "Google Chrome" && parsedTCP?.proto == .tcp,
              "NetstatParser 正确解析含空格进程名与 TCP 协议")

        let udpLine = "udp4       0      0  198.18.0.1.55111       142.250.1.1.443                       196724 9216   Safari:9876            00000 00000"
        let parsedUDP = NetstatParser.parseLine(udpLine)
        check(parsedUDP?.port == 55111 && parsedUDP?.pid == 9876 && parsedUDP?.name == "Safari" && parsedUDP?.proto == .udp,
              "NetstatParser 正确解析不同尾部列数的 UDP 行")

        let udp6Line = "udp6       0      0  fde0::1.55222          2606:4700::1.443                      196724 9216   WeChat:7777            0 0 0 0 0 0 0 0 0"
        let parsedUDP6 = NetstatParser.parseLine(udp6Line)
        check(parsedUDP6?.port == 55222 && parsedUDP6?.pid == 7777 && parsedUDP6?.name == "WeChat" && parsedUDP6?.proto == .udp,
              "NetstatParser 正确解析 IPv6 UDP 行")

        // 5. PFNATStateParser 解析测试（macOS vmnet pf NAT 状态表）
        let pfMacTCP = PFNATStateParser.parseLine("ALL tcp 10.211.55.3:51234 -> 198.19.0.1:33858 -> 192.168.64.6:7680       ESTABLISHED:ESTABLISHED")
        check(pfMacTCP?.proto == .tcp && pfMacTCP?.natPort == 33858 && pfMacTCP?.origIP == "10.211.55.3" && pfMacTCP?.dstPort == 7680,
              "PFNATStateParser 正确解析 macOS 双箭头出站 TCP NAT 行")

        let pfMacUDP = PFNATStateParser.parseLine("ALL udp 10.211.55.3:61001 -> 198.19.0.1:41234 -> 8.8.8.8:53       MULTIPLE:MULTIPLE")
        check(pfMacUDP?.proto == .udp && pfMacUDP?.natPort == 41234 && pfMacUDP?.origIP == "10.211.55.3" && pfMacUDP?.dstPort == 53,
              "PFNATStateParser 正确解析 macOS 双箭头出站 UDP NAT 行")

        let pfTCP = PFNATStateParser.parseLine("ALL tcp 198.19.0.1:33858 (10.211.55.3:51234) -> 192.168.64.6:7680       ESTABLISHED:ESTABLISHED")
        check(pfTCP?.proto == .tcp && pfTCP?.natPort == 33858 && pfTCP?.origIP == "10.211.55.3" && pfTCP?.dstPort == 7680,
              "PFNATStateParser 兼容解析括号格式出站 TCP NAT 行")

        let pfNonNAT = PFNATStateParser.parseLine("ALL tcp 198.19.0.1:50000 -> 1.1.1.1:443       ESTABLISHED:ESTABLISHED")
        check(pfNonNAT == nil, "PFNATStateParser 忽略非 NAT 普通连接行")

        let pfInbound = PFNATStateParser.parseLine("ALL tcp 192.168.64.6:7680 <- 198.19.0.1:33858 <- 10.211.55.3:51234       ESTABLISHED:ESTABLISHED")
        check(pfInbound == nil, "PFNATStateParser 忽略入站 RDR 方向行")

        if failures == 0 {
            print("ALL HELPER PKTAP & ATTRIBUTION TESTS PASSED")
            exit(0)
        } else {
            print("\(failures) HELPER PKTAP TEST(S) FAILED")
            exit(1)
        }
    }
}
