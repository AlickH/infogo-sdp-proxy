import Foundation
import Darwin

/// 原始以太网 / IPv4 / UDP / ARP 帧编解码与校验和工具（纯函数，无 root 依赖）。
public enum RawFrameCodec {
    public static let broadcastMAC: [UInt8] = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]

    public struct ParsedUDPFrame: Equatable, Sendable {
        public let srcMAC: [UInt8]
        public let dstMAC: [UInt8]
        public let srcIP: UInt32 // network byte order
        public let dstIP: UInt32 // network byte order
        public let srcPort: UInt16
        public let dstPort: UInt16
        public let payload: Data
    }

    public static func parseMAC(_ text: String) -> [UInt8]? {
        let parts = text.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: ":")
        guard parts.count == 6 else { return nil }
        var out: [UInt8] = []
        out.reserveCapacity(6)
        for p in parts {
            guard p.count == 2, let byte = UInt8(p, radix: 16) else { return nil }
            out.append(byte)
        }
        return out
    }

    public static func formatMAC(_ bytes: [UInt8]) -> String {
        guard bytes.count >= 6 else { return "" }
        return String(
            format: "%02x:%02x:%02x:%02x:%02x:%02x",
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
        )
    }

    public static func internetChecksum(_ data: [UInt8], offset: Int, length: Int) -> UInt16 {
        var sum: UInt32 = 0
        var i = offset
        let end = min(data.count, offset + length)
        while i + 1 < end {
            sum &+= (UInt32(data[i]) << 8) | UInt32(data[i + 1])
            i += 2
        }
        if i < end {
            sum &+= UInt32(data[i]) << 8
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) &+ (sum >> 16)
        }
        return UInt16(~sum & 0xFFFF)
    }

    public static func udpChecksum(srcIP: UInt32, dstIP: UInt32, udpSegment: [UInt8]) -> UInt16 {
        let srcH = UInt32(bigEndian: srcIP)
        let dstH = UInt32(bigEndian: dstIP)
        var sum: UInt32 = 0
        sum &+= (srcH >> 16) & 0xFFFF
        sum &+= srcH & 0xFFFF
        sum &+= (dstH >> 16) & 0xFFFF
        sum &+= dstH & 0xFFFF
        sum &+= 17 // UDP
        sum &+= UInt32(udpSegment.count)

        var i = 0
        while i + 1 < udpSegment.count {
            sum &+= (UInt32(udpSegment[i]) << 8) | UInt32(udpSegment[i + 1])
            i += 2
        }
        if i < udpSegment.count {
            sum &+= UInt32(udpSegment[i]) << 8
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) &+ (sum >> 16)
        }
        let result = UInt16(~sum & 0xFFFF)
        return result == 0 ? 0xFFFF : result
    }

    public static func buildEthernetIPv4UDPFrame(
        srcMAC: [UInt8],
        dstMAC: [UInt8],
        srcIP: UInt32,
        dstIP: UInt32,
        srcPort: UInt16,
        dstPort: UInt16,
        payload: Data
    ) -> Data? {
        guard srcMAC.count == 6, dstMAC.count == 6 else { return nil }
        let udpLen = 8 + payload.count
        let ipLen = 20 + udpLen
        guard ipLen <= 65535 else { return nil }

        var frame = [UInt8](repeating: 0, count: 14 + ipLen)
        // Ethernet header (14B)
        for i in 0..<6 {
            frame[i] = dstMAC[i]
            frame[6 + i] = srcMAC[i]
        }
        frame[12] = 0x08
        frame[13] = 0x00

        // IPv4 header (20B)
        let ipOff = 14
        frame[ipOff + 0] = 0x45
        frame[ipOff + 1] = 0x10 // IPTOS_LOWDELAY
        frame[ipOff + 2] = UInt8((ipLen >> 8) & 0xFF)
        frame[ipOff + 3] = UInt8(ipLen & 0xFF)
        frame[ipOff + 4] = 0x00
        frame[ipOff + 5] = 0x00
        frame[ipOff + 6] = 0x00
        frame[ipOff + 7] = 0x00
        frame[ipOff + 8] = 64
        frame[ipOff + 9] = 17 // UDP
        let srcH = UInt32(bigEndian: srcIP)
        let dstH = UInt32(bigEndian: dstIP)
        frame[ipOff + 12] = UInt8((srcH >> 24) & 0xFF)
        frame[ipOff + 13] = UInt8((srcH >> 16) & 0xFF)
        frame[ipOff + 14] = UInt8((srcH >> 8) & 0xFF)
        frame[ipOff + 15] = UInt8(srcH & 0xFF)
        frame[ipOff + 16] = UInt8((dstH >> 24) & 0xFF)
        frame[ipOff + 17] = UInt8((dstH >> 16) & 0xFF)
        frame[ipOff + 18] = UInt8((dstH >> 8) & 0xFF)
        frame[ipOff + 19] = UInt8(dstH & 0xFF)
        let ipCsum = internetChecksum(frame, offset: ipOff, length: 20)
        frame[ipOff + 10] = UInt8((ipCsum >> 8) & 0xFF)
        frame[ipOff + 11] = UInt8(ipCsum & 0xFF)

        // UDP header (8B) + payload
        var udp = [UInt8](repeating: 0, count: udpLen)
        udp[0] = UInt8((srcPort >> 8) & 0xFF)
        udp[1] = UInt8(srcPort & 0xFF)
        udp[2] = UInt8((dstPort >> 8) & 0xFF)
        udp[3] = UInt8(dstPort & 0xFF)
        udp[4] = UInt8((udpLen >> 8) & 0xFF)
        udp[5] = UInt8(udpLen & 0xFF)
        if !payload.isEmpty {
            payload.copyBytes(to: &udp[8], count: payload.count)
        }
        let uCsum = udpChecksum(srcIP: srcIP, dstIP: dstIP, udpSegment: udp)
        udp[6] = UInt8((uCsum >> 8) & 0xFF)
        udp[7] = UInt8(uCsum & 0xFF)

        for i in 0..<udpLen {
            frame[ipOff + 20 + i] = udp[i]
        }
        return Data(frame)
    }

    public static func parseEthernetIPv4UDPFrame(_ frame: Data) -> ParsedUDPFrame? {
        guard frame.count >= 14 + 20 + 8 else { return nil }
        let b = Array(frame)
        guard b[12] == 0x08 && b[13] == 0x00 else { return nil } // IPv4

        let ipOff = 14
        guard (b[ipOff] >> 4) == 4 else { return nil }
        let ihl = Int(b[ipOff] & 0x0F) * 4
        guard ihl >= 20, ipOff + ihl + 8 <= b.count else { return nil }
        guard b[ipOff + 9] == 17 else { return nil } // UDP

        let ipTotalLen = (Int(b[ipOff + 2]) << 8) | Int(b[ipOff + 3])
        guard ipTotalLen >= ihl + 8, ipOff + ipTotalLen <= b.count else { return nil }
        // 拒绝分片 IPv4 包（MF 或 frag_offset != 0）
        let fragFlags = (UInt16(b[ipOff + 6]) << 8) | UInt16(b[ipOff + 7])
        guard (fragFlags & 0x3FFF) == 0 else { return nil }

        let udpOff = ipOff + ihl
        let srcPort = (UInt16(b[udpOff]) << 8) | UInt16(b[udpOff + 1])
        let dstPort = (UInt16(b[udpOff + 2]) << 8) | UInt16(b[udpOff + 3])
        let udpLen = (Int(b[udpOff + 4]) << 8) | Int(b[udpOff + 5])
        guard udpLen >= 8, udpOff + udpLen <= ipOff + ipTotalLen else { return nil }

        let srcH = (UInt32(b[ipOff + 12]) << 24)
            | (UInt32(b[ipOff + 13]) << 16)
            | (UInt32(b[ipOff + 14]) << 8)
            | UInt32(b[ipOff + 15])
        let dstH = (UInt32(b[ipOff + 16]) << 24)
            | (UInt32(b[ipOff + 17]) << 16)
            | (UInt32(b[ipOff + 18]) << 8)
            | UInt32(b[ipOff + 19])

        let payload = Data(b[(udpOff + 8)..<(udpOff + udpLen)])
        return ParsedUDPFrame(
            srcMAC: Array(b[6..<12]),
            dstMAC: Array(b[0..<6]),
            srcIP: srcH.bigEndian,
            dstIP: dstH.bigEndian,
            srcPort: srcPort,
            dstPort: dstPort,
            payload: payload
        )
    }

    public static func buildARPRequestFrame(senderMAC: [UInt8], senderIP: UInt32, targetIP: UInt32) -> Data? {
        guard senderMAC.count == 6 else { return nil }
        var frame = [UInt8](repeating: 0, count: 42)
        // Ethernet header
        for i in 0..<6 {
            frame[i] = 0xFF
            frame[6 + i] = senderMAC[i]
        }
        frame[12] = 0x08
        frame[13] = 0x06 // ARP

        // ARP payload (28B)
        frame[14] = 0x00; frame[15] = 0x01 // HTYPE = Ethernet
        frame[16] = 0x08; frame[17] = 0x00 // PTYPE = IPv4
        frame[18] = 6 // HLEN
        frame[19] = 4 // PLEN
        frame[20] = 0x00; frame[21] = 0x01 // OPER = Request

        for i in 0..<6 { frame[22 + i] = senderMAC[i] }
        let sH = UInt32(bigEndian: senderIP)
        frame[28] = UInt8((sH >> 24) & 0xFF)
        frame[29] = UInt8((sH >> 16) & 0xFF)
        frame[30] = UInt8((sH >> 8) & 0xFF)
        frame[31] = UInt8(sH & 0xFF)
        // Target MAC = 00:00:00:00:00:00
        let tH = UInt32(bigEndian: targetIP)
        frame[38] = UInt8((tH >> 24) & 0xFF)
        frame[39] = UInt8((tH >> 16) & 0xFF)
        frame[40] = UInt8((tH >> 8) & 0xFF)
        frame[41] = UInt8(tH & 0xFF)
        return Data(frame)
    }

    public static func isARPReply(_ frame: Data, forIP targetIP: UInt32) -> Bool {
        guard frame.count >= 42 else { return false }
        let b = Array(frame)
        guard b[12] == 0x08 && b[13] == 0x06 else { return false }
        guard b[20] == 0x00 && b[21] == 0x02 else { return false } // ARP Reply
        let senderH = (UInt32(b[28]) << 24)
            | (UInt32(b[29]) << 16)
            | (UInt32(b[30]) << 8)
            | UInt32(b[31])
        return senderH.bigEndian == targetIP
    }

    /// 解析任意合法 ARP Reply 帧，返回发送方 (IPv4, 小写冒号 MAC)。
    public static func parseARPReply(_ frame: Data) -> (ip: String, mac: String)? {
        guard frame.count >= 42 else { return nil }
        let b = Array(frame)
        guard b[12] == 0x08 && b[13] == 0x06 else { return nil }
        guard b[20] == 0x00 && b[21] == 0x02 else { return nil }
        let macBytes = Array(b[22..<28])
        guard (macBytes[0] & 0x01) == 0, !macBytes.allSatisfy({ $0 == 0 }) else { return nil }
        let senderH = (UInt32(b[28]) << 24)
            | (UInt32(b[29]) << 16)
            | (UInt32(b[30]) << 8)
            | UInt32(b[31])
        guard senderH != 0 else { return nil }
        let ip = "\((senderH >> 24) & 0xFF).\((senderH >> 16) & 0xFF).\((senderH >> 8) & 0xFF).\(senderH & 0xFF)"
        return (ip, formatMAC(macBytes))
    }
}

#if !HELPER_ATTRIBUTION_STANDALONE_TEST
/// macOS `/dev/bpf*` 设备封装：绑定指定物理网卡，安装内核级 `BIOCSETF` 过滤器（仅放行 UDP dst 67）。
final class BPFDevice: @unchecked Sendable {
    private let lock = NSLock()
    private let readQueue = DispatchQueue(label: "com.alick.flame.helper.bpf", qos: .userInitiated)
    private var fd: Int32 = -1
    private var bufLen: Int = 32768
    private var readSource: DispatchSourceRead?
    private var onFrame: (@Sendable (Data) -> Void)?

    func open(interfaceName: String, onFrame: @escaping @Sendable (Data) -> Void) -> Bool {
        readQueue.sync {
            closeLocked()
            var actualLen: UInt32 = 0
            let newFD = flame_bpf_open_and_configure(interfaceName, &actualLen)
            guard newFD >= 0, actualLen > 0 else { return false }

            let src = DispatchSource.makeReadSource(fileDescriptor: newFD, queue: readQueue)
            src.setEventHandler { [weak self] in
                self?.handleReadable()
            }
            src.setCancelHandler {
                Darwin.close(newFD)
            }

            lock.lock()
            self.fd = newFD
            self.bufLen = Int(actualLen)
            self.onFrame = onFrame
            self.readSource = src
            lock.unlock()

            src.resume()
            return true
        }
    }

    func close() {
        readQueue.sync {
            closeLocked()
        }
    }

    private func closeLocked() {
        lock.lock()
        let src = readSource
        let oldFD = fd
        readSource = nil
        fd = -1
        onFrame = nil
        lock.unlock()

        if let src {
            src.cancel()
        } else if oldFD >= 0 {
            Darwin.close(oldFD)
        }
    }

    @discardableResult
    func sendFrame(_ frame: Data) -> Bool {
        lock.lock()
        let curFD = fd
        lock.unlock()
        guard curFD >= 0 else { return false }
        return frame.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return false }
            while true {
                let w = Darwin.write(curFD, base, raw.count)
                if w < 0 && errno == EINTR { continue }
                return w == raw.count
            }
        }
    }

    private func handleReadable() {
        lock.lock()
        let curFD = fd
        let blen = bufLen
        let callback = onFrame
        lock.unlock()
        guard curFD >= 0, let callback else { return }

        var buf = [UInt8](repeating: 0, count: blen)
        while true {
            let n = Darwin.read(curFD, &buf, blen)
            if n < 0 {
                if errno == EINTR { continue }
                return
            }
            if n == 0 { return }
            Self.extractFrames(from: buf, count: n, handler: callback)
            return
        }
    }

    static func extractFrames(from buf: [UInt8], count: Int, handler: (Data) -> Void) {
        // macOS 上 struct bpf_hdr 字段总长 18 字节（timeval32 8B + caplen 4B + datalen 4B + hdrlen 2B），
        // 但 Swift MemoryLayout<bpf_hdr>.size 会按 4 字节对齐补齐到 20；内核实际写入的 bh_hdrlen 为 18！
        // 若用 MemoryLayout<bpf_hdr>.size (20) 做下界检查，18 >= 20 恒为 false，会丢弃全部 BPF 报文。
        let bpfHdrPackedSize = 18
        var offset = 0
        while offset + bpfHdrPackedSize <= count {
            let capLen: Int
            let hdrLen: Int
            if offset + MemoryLayout<bpf_hdr>.size <= count {
                let hdr: bpf_hdr = buf.withUnsafeBytes { raw in
                    raw.loadUnaligned(fromByteOffset: offset, as: bpf_hdr.self)
                }
                capLen = Int(hdr.bh_caplen)
                hdrLen = Int(hdr.bh_hdrlen)
            } else {
                capLen = buf.withUnsafeBytes { Int($0.loadUnaligned(fromByteOffset: offset + 8, as: UInt32.self)) }
                hdrLen = buf.withUnsafeBytes { Int($0.loadUnaligned(fromByteOffset: offset + 16, as: UInt16.self)) }
            }
            guard hdrLen >= bpfHdrPackedSize, capLen > 0, offset + hdrLen + capLen <= count else {
                break
            }
            let frameStart = offset + hdrLen
            let frameEnd = frameStart + capLen
            handler(Data(buf[frameStart..<frameEnd]))
            let step = Int(flame_bpf_hdr_align(size_t(hdrLen + capLen)))
            guard step > 0 else { break }
            offset += step
        }
    }

    /// 分配前 ARP 冲突探测：向局域网广播 ARP Request，若在 `timeoutMs` 内收到 ARP Reply 说明 IP 已被占用。
    static func arpProbe(
        interfaceName: String,
        senderMAC: [UInt8],
        senderIP: UInt32,
        targetIP: UInt32,
        timeoutMs: Int = 150
    ) -> Bool {
        var actualLen: UInt32 = 0
        let fd = flame_bpf_open_and_configure_arp(interfaceName, &actualLen)
        guard fd >= 0, actualLen > 0 else { return false }
        defer { Darwin.close(fd) }

        guard let req = RawFrameCodec.buildARPRequestFrame(
            senderMAC: senderMAC,
            senderIP: senderIP,
            targetIP: targetIP
        ) else { return false }

        let wroteOK: Bool = req.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return false }
            while true {
                let w = Darwin.write(fd, base, raw.count)
                if w < 0 && errno == EINTR { continue }
                return w == raw.count
            }
        }
        guard wroteOK else { return false }

        let deadline = DispatchTime.now().uptimeNanoseconds + UInt64(timeoutMs) * 1_000_000
        var buf = [UInt8](repeating: 0, count: Int(actualLen))
        var occupied = false

        while !occupied {
            let nowNs = DispatchTime.now().uptimeNanoseconds
            guard nowNs < deadline else { break }
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let remMs = Int32(max(1, Int((deadline - nowNs) / 1_000_000)))
            let pr = poll(&pfd, 1, min(remMs, 50))
            if pr < 0 {
                if errno == EINTR { continue }
                break
            }
            if (pfd.revents & Int16(POLLERR | POLLHUP | POLLNVAL)) != 0 {
                break
            }
            if pr > 0 && (pfd.revents & Int16(POLLIN)) != 0 {
                let n = Darwin.read(fd, &buf, buf.count)
                if n > 0 {
                    extractFrames(from: buf, count: n) { frame in
                        if RawFrameCodec.isARPReply(frame, forIP: targetIP) {
                            occupied = true
                        }
                    }
                }
            }
        }
        return occupied
    }

    /// 启动前探测局域网是否已有其他 DHCP 服务器（广播一次探测性 DHCPDISCOVER，监听 UDP dst 68 回复）。
    static func probeExistingDHCPServer(
        interfaceName: String,
        srcMAC: [UInt8],
        timeoutMs: Int = 600
    ) -> String? {
        var actualLen: UInt32 = 0
        let fd = flame_bpf_open_and_configure_dhcp_probe(interfaceName, &actualLen)
        guard fd >= 0, actualLen > 0 else { return nil }
        defer { Darwin.close(fd) }

        let xid = UInt32.random(in: 1...UInt32.max)
        let discover = DHCPMessage.buildProbeDiscover(xid: xid, clientMAC: srcMAC)
        guard let frame = RawFrameCodec.buildEthernetIPv4UDPFrame(
            srcMAC: srcMAC,
            dstMAC: RawFrameCodec.broadcastMAC,
            srcIP: 0,
            dstIP: 0xFFFF_FFFF,
            srcPort: 68,
            dstPort: 67,
            payload: discover
        ) else { return nil }

        let wroteOK: Bool = frame.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return false }
            while true {
                let w = Darwin.write(fd, base, raw.count)
                if w < 0 && errno == EINTR { continue }
                return w == raw.count
            }
        }
        guard wroteOK else { return nil }

        let deadline = DispatchTime.now().uptimeNanoseconds + UInt64(timeoutMs) * 1_000_000
        var buf = [UInt8](repeating: 0, count: Int(actualLen))
        var detectedServer: String?

        while detectedServer == nil {
            let nowNs = DispatchTime.now().uptimeNanoseconds
            guard nowNs < deadline else { break }
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let remMs = Int32(max(1, Int((deadline - nowNs) / 1_000_000)))
            let pr = poll(&pfd, 1, min(remMs, 80))
            if pr < 0 {
                if errno == EINTR { continue }
                break
            }
            if (pfd.revents & Int16(POLLERR | POLLHUP | POLLNVAL)) != 0 {
                break
            }
            if pr > 0 && (pfd.revents & Int16(POLLIN)) != 0 {
                let n = Darwin.read(fd, &buf, buf.count)
                if n > 0 {
                    extractFrames(from: buf, count: n) { rawFrame in
                        guard let udp = RawFrameCodec.parseEthernetIPv4UDPFrame(rawFrame),
                              let msg = DHCPMessage.decode(udp.payload),
                              msg.xid == xid,
                              msg.messageType == .offer else { return }
                        if let sid = msg.serverIdentifier {
                            detectedServer = GatewayRuleBuilder.formatIPv4(in_addr(s_addr: sid))
                        } else if udp.srcIP != 0 {
                            detectedServer = GatewayRuleBuilder.formatIPv4(in_addr(s_addr: udp.srcIP))
                        }
                    }
                }
            }
        }
        return detectedServer
    }

    /// 主动 ARP 扫描当前局域网子网（最多扫描所属 /24 的 254 个主机），收集存活设备的 IP/MAC 映射。
    static func arpSweep(
        interfaceName: String,
        senderMAC: [UInt8],
        senderIP: UInt32,
        subnetMask: UInt32,
        waitMs: Int = 650
    ) -> [(ip: String, mac: String)] {
        guard senderMAC.count == 6, senderIP != 0, subnetMask != 0 else { return [] }
        var actualLen: UInt32 = 0
        let fd = flame_bpf_open_and_configure_arp(interfaceName, &actualLen)
        guard fd >= 0, actualLen > 0 else { return [] }
        defer { Darwin.close(fd) }

        let sHost = UInt32(bigEndian: senderIP)
        let maskHost = UInt32(bigEndian: subnetMask)
        let netHost = sHost & maskHost
        let bcastHost = netHost | ~maskHost

        // 限制扫描范围为包含本机 IP 的 /24 子网交集，最多 254 个目标
        let slash24Net = sHost & 0xFFFF_FF00
        let slash24Bcast = slash24Net | 0x0000_00FF
        let scanStart = max(netHost &+ 1, slash24Net &+ 1)
        let scanEnd = min(bcastHost > 0 ? bcastHost - 1 : slash24Bcast - 1, slash24Bcast - 1)
        guard scanStart <= scanEnd else { return [] }

        var targets: [UInt32] = []
        targets.reserveCapacity(254)
        var cur = scanStart
        while cur <= scanEnd {
            if cur != sHost {
                targets.append(cur.bigEndian)
            }
            if targets.count >= 254 || cur == UInt32.max { break }
            cur += 1
        }
        guard !targets.isEmpty else { return [] }

        for (idx, targetNet) in targets.enumerated() {
            if let req = RawFrameCodec.buildARPRequestFrame(
                senderMAC: senderMAC,
                senderIP: senderIP,
                targetIP: targetNet
            ) {
                req.withUnsafeBytes { raw in
                    guard let base = raw.baseAddress else { return }
                    while true {
                        let w = Darwin.write(fd, base, raw.count)
                        if w < 0 && errno == EINTR { continue }
                        break
                    }
                }
            }
            if idx % 16 == 15 {
                usleep(1500)
            }
        }

        let deadline = DispatchTime.now().uptimeNanoseconds + UInt64(max(100, waitMs)) * 1_000_000
        var buf = [UInt8](repeating: 0, count: Int(actualLen))
        var seen = Set<String>()
        var results: [(ip: String, mac: String)] = []

        while true {
            let nowNs = DispatchTime.now().uptimeNanoseconds
            guard nowNs < deadline else { break }
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let remMs = Int32(max(1, Int((deadline - nowNs) / 1_000_000)))
            let pr = poll(&pfd, 1, min(remMs, 50))
            if pr < 0 {
                if errno == EINTR { continue }
                break
            }
            if (pfd.revents & Int16(POLLERR | POLLHUP | POLLNVAL)) != 0 {
                break
            }
            if pr > 0 && (pfd.revents & Int16(POLLIN)) != 0 {
                let n = Darwin.read(fd, &buf, buf.count)
                if n > 0 {
                    extractFrames(from: buf, count: n) { frame in
                        if let reply = RawFrameCodec.parseARPReply(frame),
                           seen.insert(reply.mac).inserted {
                            results.append(reply)
                        }
                    }
                }
            }
        }
        return results
    }
}
#endif
