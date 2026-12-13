import Foundation

/// L3 `.pcap` 文件只读分析器：优先使用本机 `tshark`，缺失时零依赖回退至纯 Swift `LINKTYPE_RAW` 解析器。
enum PcapAnalyzer {
    enum AnalyzeError: Error, LocalizedError {
        case fileNotFound(String)
        case unreadableFile(String)
        case invalidPcap(String)

        var errorDescription: String? {
            switch self {
            case .fileNotFound(let p): return "找不到指定的 pcap 文件：\(p)"
            case .unreadableFile(let p): return "无法读取 pcap 文件：\(p)"
            case .invalidPcap(let reason): return "无效的 pcap 文件：\(reason)"
            }
        }
    }

    static func analyze(filePath: String, topN: Int = 10, forceSwift: Bool = false) throws -> [String: Any] {
        let clampedTopN = max(1, min(topN, 50))
        let url = URL(fileURLWithPath: filePath)
        guard FileManager.default.fileExists(atPath: url.path) else {
            throw AnalyzeError.fileNotFound(filePath)
        }
        let attrs = try? FileManager.default.attributesOfItem(atPath: url.path)
        let fileBytes = (attrs?[.size] as? NSNumber)?.uint64Value ?? 0

        if !forceSwift, let tsharkPath = findTshark() {
            if let summary = try? analyzeWithTshark(
                tsharkPath: tsharkPath,
                filePath: url.path,
                fileBytes: fileBytes,
                topN: clampedTopN
            ) {
                return summary
            }
        }
        return try analyzeWithSwift(filePath: url.path, fileBytes: fileBytes, topN: clampedTopN)
    }

    // MARK: - tshark 路径

    static func findTshark() -> String? {
        let candidates = [
            "/opt/homebrew/bin/tshark",
            "/usr/local/bin/tshark",
            "/Applications/Wireshark.app/Contents/MacOS/tshark",
            "/usr/bin/tshark",
        ]
        for c in candidates where FileManager.default.isExecutableFile(atPath: c) {
            return c
        }
        if let pathEnv = ProcessInfo.processInfo.environment["PATH"] {
            for dir in pathEnv.split(separator: ":") {
                let candidate = String(dir) + "/tshark"
                if FileManager.default.isExecutableFile(atPath: candidate) {
                    return candidate
                }
            }
        }
        return nil
    }

    private static func runProcess(_ executable: String, args: [String], timeoutSec: TimeInterval = 20) -> (exitCode: Int32, stdout: String)? {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: executable)
        proc.arguments = args
        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe

        do {
            try proc.run()
        } catch {
            return nil
        }

        let deadline = Date().addingTimeInterval(timeoutSec)
        var outData = Data()
        let group = DispatchGroup()
        group.enter()
        DispatchQueue.global(qos: .utility).async {
            outData = outPipe.fileHandleForReading.readDataToEndOfFile()
            group.leave()
        }

        while proc.isRunning && Date() < deadline {
            Thread.sleep(forTimeInterval: 0.05)
        }
        if proc.isRunning {
            proc.terminate()
            return nil
        }
        _ = group.wait(timeout: .now() + 2)
        let text = String(data: outData, encoding: .utf8) ?? ""
        return (proc.terminationStatus, text)
    }

    private static func analyzeWithTshark(
        tsharkPath: String,
        filePath: String,
        fileBytes: UInt64,
        topN: Int
    ) throws -> [String: Any] {
        // 单次遍历提取每个包的核心诊断字段（只读，不做名称解析 -n）
        let fields = [
            "frame.time_epoch",
            "frame.len",
            "ip.proto",
            "ipv6.nxt",
            "ip.src",
            "ip.dst",
            "ipv6.src",
            "ipv6.dst",
            "tcp.srcport",
            "tcp.dstport",
            "udp.srcport",
            "udp.dstport",
            "tcp.flags.syn",
            "tcp.flags.reset",
            "tcp.analysis.retransmission",
            "dns.flags.response",
            "dns.id",
            "dns.qry.name",
            "dns.flags.rcode",
            "tls.handshake.extensions_server_name",
        ]
        var args = ["-n", "-r", filePath, "-T", "fields", "-E", "separator=\t", "-E", "occurrence=f"]
        for f in fields {
            args.append("-e")
            args.append(f)
        }
        guard let result = runProcess(tsharkPath, args: args), result.exitCode == 0 else {
            throw AnalyzeError.invalidPcap("tshark 解析失败")
        }

        var totalPackets = 0
        var firstTime: Double?
        var lastTime: Double?
        var protoCounts: [String: Int] = [:]
        var flowStats: [String: (packets: Int, bytes: Int, resets: Int, retrans: Int)] = [:]
        var tcpSyn = 0
        var tcpRst = 0
        var tcpRetrans = 0
        var dnsQueries = 0
        var dnsResponses = 0
        var dnsFailed = 0
        var dnsPending: [String: String] = [:] // key -> domain
        var dnsFailedDomains: [String: Int] = [:]
        var tlsClientHellos = 0
        var sniCounts: [String: Int] = [:]

        for rawLine in result.stdout.split(separator: "\n", omittingEmptySubsequences: true) {
            let cols = rawLine.split(separator: "\t", omittingEmptySubsequences: false).map(String.init)
            guard cols.count >= 20 else { continue }
            totalPackets += 1

            if let ts = Double(cols[0]) {
                if firstTime == nil { firstTime = ts }
                lastTime = ts
            }
            let frameLen = Int(cols[1]) ?? 0
            let protoNum = Int(cols[2]) ?? Int(cols[3]) ?? -1
            let protoName = protocolName(protoNum)
            protoCounts[protoName, default: 0] += 1

            let srcIP = !cols[4].isEmpty ? cols[4] : cols[6]
            let dstIP = !cols[5].isEmpty ? cols[5] : cols[7]
            let srcPort = !cols[8].isEmpty ? cols[8] : cols[10]
            let dstPort = !cols[9].isEmpty ? cols[9] : cols[11]
            let flowKey = normalizedFlowKey(proto: protoName, srcIP: srcIP, srcPort: srcPort, dstIP: dstIP, dstPort: dstPort)

            var st = flowStats[flowKey] ?? (0, 0, 0, 0)
            st.packets += 1
            st.bytes += frameLen

            if cols[12] == "1" || cols[12].lowercased() == "true" { tcpSyn += 1 }
            if cols[13] == "1" || cols[13].lowercased() == "true" {
                tcpRst += 1
                st.resets += 1
            }
            if !cols[14].isEmpty {
                tcpRetrans += 1
                st.retrans += 1
            }
            flowStats[flowKey] = st

            let dnsRespFlag = cols[15]
            let dnsID = cols[16]
            let dnsName = cols[17]
            let dnsRcode = Int(cols[18]) ?? 0
            if !dnsRespFlag.isEmpty {
                if dnsRespFlag == "0" || dnsRespFlag.lowercased() == "false" {
                    dnsQueries += 1
                    if !dnsID.isEmpty {
                        dnsPending["\(srcIP):\(srcPort)->\(dstIP):\(dstPort)#\(dnsID)"] = dnsName
                    }
                } else {
                    dnsResponses += 1
                    if !dnsID.isEmpty {
                        dnsPending.removeValue(forKey: "\(dstIP):\(dstPort)->\(srcIP):\(srcPort)#\(dnsID)")
                    }
                    if dnsRcode != 0 {
                        dnsFailed += 1
                        let dom = dnsName.isEmpty ? "<unknown>" : dnsName
                        dnsFailedDomains[dom, default: 0] += 1
                    }
                }
            }

            let sni = cols[19]
            if !sni.isEmpty {
                tlsClientHellos += 1
                sniCounts[sni, default: 0] += 1
            }
        }

        let duration = max(0, (lastTime ?? 0) - (firstTime ?? 0))
        return buildSummary(
            engine: "tshark",
            filePath: filePath,
            fileBytes: fileBytes,
            totalPackets: totalPackets,
            duration: duration,
            protoCounts: protoCounts,
            flowStats: flowStats,
            tcpSyn: tcpSyn,
            tcpRst: tcpRst,
            tcpRetrans: tcpRetrans,
            dnsQueries: dnsQueries,
            dnsResponses: dnsResponses,
            dnsFailed: dnsFailed,
            dnsUnanswered: dnsPending.count,
            dnsFailedDomains: dnsFailedDomains,
            tlsClientHellos: tlsClientHellos,
            sniCounts: sniCounts,
            topN: topN
        )
    }

    // MARK: - 纯 Swift 回退解析器（LINKTYPE_RAW = 101 / LINKTYPE_ETHERNET = 1）

    private static func analyzeWithSwift(filePath: String, fileBytes: UInt64, topN: Int) throws -> [String: Any] {
        guard let data = try? Data(contentsOf: URL(fileURLWithPath: filePath)) else {
            throw AnalyzeError.unreadableFile(filePath)
        }
        guard data.count >= 24 else {
            throw AnalyzeError.invalidPcap("文件长度不足 24 字节全局头")
        }

        let magicLE = readUInt32LE(data, at: 0)
        let isLittleEndian: Bool
        let isNanosecond: Bool
        switch magicLE {
        case 0xA1B2_C3D4:
            isLittleEndian = true; isNanosecond = false
        case 0xA1B2_3C4D:
            isLittleEndian = true; isNanosecond = true
        case 0xD4C3_B2A1:
            isLittleEndian = false; isNanosecond = false
        case 0x4D3C_B2A1:
            isLittleEndian = false; isNanosecond = true
        default:
            throw AnalyzeError.invalidPcap(String(format: "不支持的魔数 0x%08X", magicLE))
        }

        let linkType = isLittleEndian ? readUInt32LE(data, at: 20) : readUInt32BE(data, at: 20)
        // 支持 LINKTYPE_RAW (101) 与 LINKTYPE_ETHERNET (1)
        guard linkType == 101 || linkType == 1 else {
            throw AnalyzeError.invalidPcap("纯 Swift 解析器仅支持 LINKTYPE_RAW(101)/ETHERNET(1)，当前为 \(linkType)")
        }

        var offset = 24
        var totalPackets = 0
        var firstTime: Double?
        var lastTime: Double?
        var protoCounts: [String: Int] = [:]
        var flowStats: [String: (packets: Int, bytes: Int, resets: Int, retrans: Int)] = [:]
        var tcpSyn = 0
        var tcpRst = 0
        var tcpRetrans = 0
        var seenTCPSeq = Set<String>()
        var dnsQueries = 0
        var dnsResponses = 0
        var dnsFailed = 0
        var dnsPending: [String: String] = [:]
        var dnsFailedDomains: [String: Int] = [:]
        var tlsClientHellos = 0
        var sniCounts: [String: Int] = [:]

        while offset + 16 <= data.count {
            let tsSec = isLittleEndian ? readUInt32LE(data, at: offset) : readUInt32BE(data, at: offset)
            let tsSub = isLittleEndian ? readUInt32LE(data, at: offset + 4) : readUInt32BE(data, at: offset + 4)
            let inclLen = Int(isLittleEndian ? readUInt32LE(data, at: offset + 8) : readUInt32BE(data, at: offset + 8))
            let origLen = Int(isLittleEndian ? readUInt32LE(data, at: offset + 12) : readUInt32BE(data, at: offset + 12))
            offset += 16
            guard inclLen >= 0, offset + inclLen <= data.count else { break }

            let ts = Double(tsSec) + Double(tsSub) / (isNanosecond ? 1_000_000_000.0 : 1_000_000.0)
            if firstTime == nil { firstTime = ts }
            lastTime = ts
            totalPackets += 1

            let pktStart = offset
            let pktEnd = offset + inclLen
            offset = pktEnd

            var ipStart = pktStart
            if linkType == 1 {
                guard pktEnd - pktStart >= 14 else { continue }
                let etherType = readUInt16BE(data, at: pktStart + 12)
                guard etherType == 0x0800 || etherType == 0x86DD else {
                    protoCounts["OTHER", default: 0] += 1
                    continue
                }
                ipStart = pktStart + 14
            }

            guard ipStart < pktEnd else { continue }
            let version = data[ipStart] >> 4
            let protoNum: Int
            let srcIP: String
            let dstIP: String
            let l4Start: Int

            if version == 4 {
                guard pktEnd - ipStart >= 20 else { continue }
                let ihl = Int(data[ipStart] & 0x0F) * 4
                guard ihl >= 20, ipStart + ihl <= pktEnd else { continue }
                protoNum = Int(data[ipStart + 9])
                srcIP = formatIPv4(data, at: ipStart + 12)
                dstIP = formatIPv4(data, at: ipStart + 16)
                l4Start = ipStart + ihl
            } else if version == 6 {
                guard pktEnd - ipStart >= 40 else { continue }
                protoNum = Int(data[ipStart + 6])
                srcIP = formatIPv6(data, at: ipStart + 8)
                dstIP = formatIPv6(data, at: ipStart + 24)
                l4Start = ipStart + 40
            } else {
                protoCounts["OTHER", default: 0] += 1
                continue
            }

            let protoName = protocolName(protoNum)
            protoCounts[protoName, default: 0] += 1

            var srcPort = ""
            var dstPort = ""
            var isRst = false
            var isRetrans = false

            if protoNum == 6, pktEnd - l4Start >= 20 { // TCP
                let sp = readUInt16BE(data, at: l4Start)
                let dp = readUInt16BE(data, at: l4Start + 2)
                srcPort = String(sp)
                dstPort = String(dp)
                let seq = readUInt32BE(data, at: l4Start + 4)
                let dataOffset = Int((data[l4Start + 12] >> 4) & 0x0F) * 4
                let flags = data[l4Start + 13]
                if (flags & 0x02) != 0 { tcpSyn += 1 }
                if (flags & 0x04) != 0 {
                    tcpRst += 1
                    isRst = true
                }
                if dataOffset >= 20 && l4Start + dataOffset <= pktEnd {
                    let payloadStart = l4Start + dataOffset
                    let payloadLen = pktEnd - payloadStart
                    if payloadLen > 0 {
                        let seqKey = "\(srcIP):\(sp)->\(dstIP):\(dp)#\(seq)#\(payloadLen)"
                        if !seenTCPSeq.insert(seqKey).inserted {
                            tcpRetrans += 1
                            isRetrans = true
                        }
                        if let sni = extractTLSSNI(data, start: payloadStart, end: pktEnd) {
                            tlsClientHellos += 1
                            sniCounts[sni, default: 0] += 1
                        }
                    }
                }
            } else if protoNum == 17, pktEnd - l4Start >= 8 { // UDP
                let sp = readUInt16BE(data, at: l4Start)
                let dp = readUInt16BE(data, at: l4Start + 2)
                srcPort = String(sp)
                dstPort = String(dp)
                let payloadStart = l4Start + 8
                if (sp == 53 || dp == 53), pktEnd - payloadStart >= 12 {
                    let txID = readUInt16BE(data, at: payloadStart)
                    let dnsFlags = readUInt16BE(data, at: payloadStart + 2)
                    let isResponse = (dnsFlags & 0x8000) != 0
                    let rcode = Int(dnsFlags & 0x000F)
                    let qname = parseDNSQName(data, dnsStart: payloadStart, end: pktEnd) ?? ""
                    if !isResponse {
                        dnsQueries += 1
                        dnsPending["\(srcIP):\(sp)->\(dstIP):\(dp)#\(txID)"] = qname
                    } else {
                        dnsResponses += 1
                        dnsPending.removeValue(forKey: "\(dstIP):\(dp)->\(srcIP):\(sp)#\(txID)")
                        if rcode != 0 {
                            dnsFailed += 1
                            let dom = qname.isEmpty ? "<unknown>" : qname
                            dnsFailedDomains[dom, default: 0] += 1
                        }
                    }
                }
            }

            let flowKey = normalizedFlowKey(proto: protoName, srcIP: srcIP, srcPort: srcPort, dstIP: dstIP, dstPort: dstPort)
            var st = flowStats[flowKey] ?? (0, 0, 0, 0)
            st.packets += 1
            st.bytes += max(origLen, inclLen)
            if isRst { st.resets += 1 }
            if isRetrans { st.retrans += 1 }
            flowStats[flowKey] = st
        }

        let duration = max(0, (lastTime ?? 0) - (firstTime ?? 0))
        return buildSummary(
            engine: "swift-fallback",
            filePath: filePath,
            fileBytes: fileBytes,
            totalPackets: totalPackets,
            duration: duration,
            protoCounts: protoCounts,
            flowStats: flowStats,
            tcpSyn: tcpSyn,
            tcpRst: tcpRst,
            tcpRetrans: tcpRetrans,
            dnsQueries: dnsQueries,
            dnsResponses: dnsResponses,
            dnsFailed: dnsFailed,
            dnsUnanswered: dnsPending.count,
            dnsFailedDomains: dnsFailedDomains,
            tlsClientHellos: tlsClientHellos,
            sniCounts: sniCounts,
            topN: topN
        )
    }

    // MARK: - 汇总与解析工具

    private static func buildSummary(
        engine: String,
        filePath: String,
        fileBytes: UInt64,
        totalPackets: Int,
        duration: Double,
        protoCounts: [String: Int],
        flowStats: [String: (packets: Int, bytes: Int, resets: Int, retrans: Int)],
        tcpSyn: Int,
        tcpRst: Int,
        tcpRetrans: Int,
        dnsQueries: Int,
        dnsResponses: Int,
        dnsFailed: Int,
        dnsUnanswered: Int,
        dnsFailedDomains: [String: Int],
        tlsClientHellos: Int,
        sniCounts: [String: Int],
        topN: Int
    ) -> [String: Any] {
        let topFlows = flowStats
            .sorted { $0.value.bytes > $1.value.bytes }
            .prefix(topN)
            .map { key, v -> [String: Any] in
                [
                    "flow": key,
                    "packets": v.packets,
                    "bytes": v.bytes,
                    "resets": v.resets,
                    "retransmissions": v.retrans,
                ]
            }

        let anomalyFlows = flowStats
            .filter { $0.value.resets > 0 || $0.value.retrans > 0 }
            .sorted { ($0.value.resets + $0.value.retrans) > ($1.value.resets + $1.value.retrans) }
            .prefix(topN)
            .map { key, v -> [String: Any] in
                [
                    "flow": key,
                    "packets": v.packets,
                    "resets": v.resets,
                    "retransmissions": v.retrans,
                ]
            }

        let topSNI = sniCounts
            .sorted { $0.value > $1.value }
            .prefix(topN)
            .map { ["sni": $0.key, "count": $0.value] }

        let topFailedDNS = dnsFailedDomains
            .sorted { $0.value > $1.value }
            .prefix(topN)
            .map { ["domain": $0.key, "count": $0.value] }

        return [
            "engine": engine,
            "file": URL(fileURLWithPath: filePath).lastPathComponent,
            "path": filePath,
            "fileBytes": Int(fileBytes),
            "totalPackets": totalPackets,
            "durationSeconds": (duration * 1000).rounded() / 1000.0,
            "protocols": protoCounts,
            "dns": [
                "queries": dnsQueries,
                "responses": dnsResponses,
                "failed": dnsFailed,
                "unanswered": dnsUnanswered,
                "topFailedDomains": topFailedDNS,
            ],
            "tcp": [
                "syn": tcpSyn,
                "rst": tcpRst,
                "retransmissions": tcpRetrans,
                "anomalousFlows": anomalyFlows,
            ],
            "tls": [
                "clientHellos": tlsClientHellos,
                "topSNI": topSNI,
            ],
            "topFlows": topFlows,
        ]
    }

    private static func protocolName(_ num: Int) -> String {
        switch num {
        case 1: return "ICMP"
        case 6: return "TCP"
        case 17: return "UDP"
        case 58: return "ICMPv6"
        default: return num >= 0 ? "IP_\(num)" : "OTHER"
        }
    }

    private static func normalizedFlowKey(proto: String, srcIP: String, srcPort: String, dstIP: String, dstPort: String) -> String {
        let a = srcPort.isEmpty ? srcIP : "\(srcIP):\(srcPort)"
        let b = dstPort.isEmpty ? dstIP : "\(dstIP):\(dstPort)"
        return a <= b ? "\(proto) \(a) <-> \(b)" : "\(proto) \(b) <-> \(a)"
    }

    private static func readUInt16BE(_ data: Data, at i: Int) -> UInt16 {
        (UInt16(data[i]) << 8) | UInt16(data[i + 1])
    }

    private static func readUInt32LE(_ data: Data, at i: Int) -> UInt32 {
        UInt32(data[i])
            | (UInt32(data[i + 1]) << 8)
            | (UInt32(data[i + 2]) << 16)
            | (UInt32(data[i + 3]) << 24)
    }

    private static func readUInt32BE(_ data: Data, at i: Int) -> UInt32 {
        (UInt32(data[i]) << 24)
            | (UInt32(data[i + 1]) << 16)
            | (UInt32(data[i + 2]) << 8)
            | UInt32(data[i + 3])
    }

    private static func formatIPv4(_ data: Data, at i: Int) -> String {
        "\(data[i]).\(data[i + 1]).\(data[i + 2]).\(data[i + 3])"
    }

    private static func formatIPv6(_ data: Data, at i: Int) -> String {
        var groups: [String] = []
        groups.reserveCapacity(8)
        for g in 0..<8 {
            let val = readUInt16BE(data, at: i + g * 2)
            groups.append(String(format: "%x", val))
        }
        return groups.joined(separator: ":")
    }

    private static func parseDNSQName(_ data: Data, dnsStart: Int, end: Int) -> String? {
        var idx = dnsStart + 12
        var labels: [String] = []
        var guardSteps = 0
        while idx < end && guardSteps < 64 {
            guardSteps += 1
            let len = Int(data[idx])
            if len == 0 { break }
            if (len & 0xC0) == 0xC0 { break } // 压缩指针
            idx += 1
            guard idx + len <= end else { return nil }
            if let s = String(data: data[idx..<(idx + len)], encoding: .utf8) {
                labels.append(s)
            }
            idx += len
        }
        return labels.isEmpty ? nil : labels.joined(separator: ".")
    }

    /// 从 TCP 载荷起始位置尝试提取 TLS ClientHello SNI。
    private static func extractTLSSNI(_ data: Data, start: Int, end: Int) -> String? {
        // TLS Record: ContentType=0x16 (Handshake), Version=0x03xx, Length(2), HandshakeType=0x01 (ClientHello)
        guard end - start >= 43,
              data[start] == 0x16,
              data[start + 1] == 0x03,
              data[start + 5] == 0x01 else {
            return nil
        }
        var p = start + 5 + 4 + 2 + 32 // handshake hdr(4) + client_version(2) + random(32)
        guard p < end else { return nil }
        // session_id
        let sessLen = Int(data[p]); p += 1 + sessLen
        guard p + 2 <= end else { return nil }
        // cipher_suites
        let cipherLen = Int(readUInt16BE(data, at: p)); p += 2 + cipherLen
        guard p + 1 <= end else { return nil }
        // compression_methods
        let compLen = Int(data[p]); p += 1 + compLen
        guard p + 2 <= end else { return nil }
        // extensions
        let extTotalLen = Int(readUInt16BE(data, at: p)); p += 2
        let extEnd = min(end, p + extTotalLen)
        while p + 4 <= extEnd {
            let extType = readUInt16BE(data, at: p)
            let extLen = Int(readUInt16BE(data, at: p + 2))
            p += 4
            guard p + extLen <= extEnd else { break }
            if extType == 0x0000, extLen >= 5 { // server_name
                let listLen = Int(readUInt16BE(data, at: p))
                let nameType = data[p + 2]
                let nameLen = Int(readUInt16BE(data, at: p + 3))
                if listLen >= nameLen + 3, nameType == 0x00, p + 5 + nameLen <= p + extLen {
                    return String(data: data[(p + 5)..<(p + 5 + nameLen)], encoding: .utf8)
                }
            }
            p += extLen
        }
        return nil
    }
}
