import Foundation
import Darwin
import FlameShared

// MARK: - 纯函数指纹识别与 OUI 厂商查询（无 root 依赖，可直接属性测试）

public enum DeviceFingerprinter {
    /// 判断 MAC 是否为本地管理/隐私随机地址（首字节 bit1=1 且 bit0=0）。
    public static func isPrivateMAC(_ mac: String) -> Bool {
        let parts = mac.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: ":")
        guard parts.count == 6, let first = UInt8(parts[0], radix: 16) else {
            return false
        }
        return (first & 0x03) == 0x02
    }

    /// 根据 OUI 前三字节查找厂商名称；隐私随机 MAC 返回 nil。
    public static func vendorForMAC(_ mac: String) -> String? {
        guard !isPrivateMAC(mac) else { return nil }
        let parts = mac.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().split(separator: ":")
        guard parts.count == 6 else { return nil }
        var normalized: [String] = []
        normalized.reserveCapacity(3)
        for i in 0..<3 {
            guard let byte = UInt8(parts[i], radix: 16) else { return nil }
            normalized.append(String(format: "%02x", byte))
        }
        let prefix = normalized.joined(separator: ":")
        return ouiTable[prefix]
    }

    /// 解码局域网主机名（优先严格 UTF-8，回退 GB18030 / Big5 / ISO-Latin1，消除中文乱码）。
    public static func decodeLANHostname(_ bytes: ArraySlice<UInt8>) -> String {
        decodeLANHostname(Array(bytes))
    }

    public static func decodeLANHostname(_ bytes: [UInt8]) -> String {
        var trimmed = bytes
        while let last = trimmed.last, last == 0x00 || last == 0x20 {
            trimmed.removeLast()
        }
        guard !trimmed.isEmpty else { return "" }
        let data = Data(trimmed)
        let trimSet = CharacterSet.controlCharacters.union(.whitespacesAndNewlines)

        func clean(_ str: String?) -> String? {
            guard let str else { return nil }
            let s = str.trimmingCharacters(in: trimSet)
            guard !s.isEmpty, !s.contains("\u{FFFD}") else { return nil }
            return s
        }

        if let utf8 = clean(String(bytes: data, encoding: .utf8)) {
            return utf8
        }
        let gb18030 = String.Encoding(rawValue: CFStringConvertEncodingToNSStringEncoding(
            CFStringEncoding(CFStringEncodings.GB_18030_2000.rawValue)
        ))
        if let gb = clean(String(bytes: data, encoding: gb18030)) {
            return gb
        }
        let big5 = String.Encoding(rawValue: CFStringConvertEncodingToNSStringEncoding(
            CFStringEncoding(CFStringEncodings.big5_HKSCS_1999.rawValue)
        ))
        if let b5 = clean(String(bytes: data, encoding: big5)) {
            return b5
        }
        return clean(String(bytes: data, encoding: .isoLatin1)) ?? ""
    }

    /// 根据 DHCP Option 60 (Vendor Class)、Option 55 (Parameter Request List) 与主机名推断操作系统。
    public static func osHintFromDHCP(vendorClass: String?, paramRequestList: [UInt8], hostname: String? = nil) -> String? {
        if let vc = vendorClass?.lowercased(), !vc.isEmpty {
            if vc.contains("android") || vc.contains("dhcpcd") { return "Android" }
            if vc.contains("msft") { return "Windows" }
            if vc.contains("udhcp") || vc.contains("openwrt") || vc.contains("linux") { return "Linux" }
            if vc.contains("aaplbsdpc") { return "macOS" }
        }
        if let hn = hostname?.lowercased(), !hn.isEmpty {
            if hn.contains("iphone") || hn.contains("ipad") || hn.contains("macbook") ||
                hn.contains("imac") || hn.contains("mac-mini") || hn.contains("macmini") ||
                hn.contains("mac-studio") || hn.contains("macstudio") || hn.contains("homepod") ||
                hn.contains("apple-tv") || hn.contains("appletv") {
                return "Apple"
            }
            if hn.hasPrefix("desktop-") || hn.hasPrefix("laptop-") || hn.hasPrefix("win-") {
                return "Windows"
            }
            let androidMarkers = [
                "huawei", "honor", "aln-", "bra-", "lna-", "ada-", "els-", "noh-", "oce-",
                "vog-", "pgt-", "bvl-", "vivo", "iqoo", "oppo", "oneplus", "redmi",
                "xiaomi", "poco", "galaxy", "sm-", "m20", "m21",
            ]
            if androidMarkers.contains(where: { hn.contains($0) }) {
                return "Android"
            }
        }
        guard !paramRequestList.isEmpty else { return nil }
        let set = Set(paramRequestList)
        // Windows: 常请求 NetBIOS 44/46/47 + MS Classless Static Route 249
        if set.contains(249) || (set.contains(44) && set.contains(46)) {
            return "Windows"
        }
        // Android / HarmonyOS: 先于 Apple 判断！部分安卓/鸿蒙机型也会请求 114/121，但必带 51/58/59 (Lease/T1/T2) 或 28 (Broadcast)
        if (set.contains(51) && (set.contains(58) || set.contains(59))) ||
            (set.contains(28) && set.contains(51) && !set.contains(119) && !set.contains(252)) {
            return "Android"
        }
        // Apple (iOS / macOS / iPadOS / tvOS): 不请求 44/46/51/58/59，通常带 119 (Domain Search) 与 252 (WPAD) 或 121+119/252
        if !set.contains(44) && !set.contains(46) &&
            !set.contains(51) && !set.contains(58) && !set.contains(59) &&
            set.contains(1) && set.contains(3) && set.contains(6) && set.contains(15) &&
            ((set.contains(119) && set.contains(252)) || (set.contains(121) && (set.contains(119) || set.contains(252)))) {
            return "Apple"
        }
        return nil
    }

    /// 从主机名推断 Apple 常见设备类型（如 `APhone` / `iPhone` / `iPad` / `MacBook`）。
    public static func modelHintFromHostname(_ hostname: String) -> String? {
        let lower = hostname.lowercased()
        guard !lower.isEmpty else { return nil }
        if lower.contains("ipad") { return "iPad" }
        if lower.contains("iphone") { return "iPhone" }
        if lower.contains("macbook pro") || lower.contains("macbookpro") { return "MacBook Pro" }
        if lower.contains("macbook air") || lower.contains("macbookair") { return "MacBook Air" }
        if lower.contains("macbook") { return "MacBook" }
        if lower.contains("imac") { return "iMac" }
        if lower.contains("mac mini") || lower.contains("macmini") { return "Mac mini" }
        if lower.contains("mac studio") || lower.contains("macstudio") { return "Mac Studio" }
        if lower.contains("homepod") { return "HomePod" }
        if lower.contains("apple tv") || lower.contains("appletv") { return "Apple TV" }
        return nil
    }

    /// 将 Bonjour TXT 记录里的 Apple 硬件型号标识符美化为可读名称。
    public static func friendlyAppleModel(_ rawModel: String) -> String {
        let trimmed = rawModel.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        let lower = trimmed.lowercased()
        if lower.hasPrefix("macbookpro") { return "MacBook Pro" }
        if lower.hasPrefix("macbookair") { return "MacBook Air" }
        if lower.hasPrefix("macbook") { return "MacBook" }
        if lower.hasPrefix("imac") { return "iMac" }
        if lower.hasPrefix("macmini") { return "Mac mini" }
        if lower.hasPrefix("macstudio") { return "Mac Studio" }
        if lower.hasPrefix("macpro") { return "Mac Pro" }
        if lower.hasPrefix("mac"), lower.dropFirst(3).first?.isNumber == true, lower.contains(",") {
            return "Mac"
        }
        if lower.hasPrefix("iphone") { return "iPhone" }
        if lower.hasPrefix("ipad") { return "iPad" }
        if lower.hasPrefix("appletv") { return "Apple TV" }
        if lower.hasPrefix("audioaccessory") { return "HomePod" }
        if lower.hasPrefix("watch") { return "Apple Watch" }
        return trimmed
    }

    /// 精选常见局域网设备 IEEE OUI 厂商前缀表（覆盖路由器、Apple、主流手机、PC 网卡、NAS 与 IoT）。
    private static let ouiTable: [String: String] = [
        // Apple
        "00:03:93": "Apple", "00:0a:95": "Apple", "00:1b:63": "Apple", "00:25:00": "Apple",
        "00:26:bb": "Apple", "04:0c:ce": "Apple", "10:90:fa": "Apple", "14:10:9f": "Apple",
        "18:af:61": "Apple", "20:c9:d0": "Apple", "28:cf:e9": "Apple", "3c:07:54": "Apple",
        "40:6c:8f": "Apple", "48:60:bc": "Apple", "5c:96:9d": "Apple", "60:f8:1d": "Apple",
        "68:96:7b": "Apple", "70:56:81": "Apple", "78:31:c1": "Apple", "7c:d1:c3": "Apple",
        "84:38:35": "Apple", "88:66:a5": "Apple", "8c:85:90": "Apple", "90:84:0d": "Apple",
        "98:01:a7": "Apple", "a4:5e:60": "Apple", "ac:bc:32": "Apple", "b8:e8:56": "Apple",
        "c8:2a:14": "Apple", "d0:23:db": "Apple", "dc:2b:2a": "Apple", "e0:ac:cb": "Apple",
        "f0:18:98": "Apple", "f4:5c:89": "Apple", "f8:1e:df": "Apple",
        // ASUSTek / ROG
        "04:92:26": "华硕", "08:60:6e": "华硕", "10:c3:7b": "华硕", "1c:87:2c": "华硕",
        "2c:56:dc": "华硕", "30:5a:3a": "华硕", "38:d5:47": "华硕", "40:b0:76": "华硕",
        "50:46:5d": "华硕", "60:45:cb": "华硕", "70:4d:7b": "华硕", "88:d7:f6": "华硕",
        "a0:36:bc": "华硕", "ac:22:0b": "华硕", "b0:6e:bf": "华硕", "d8:50:e6": "华硕",
        "f0:79:59": "华硕", "f8:32:e4": "华硕",
        // Huawei / Honor
        "00:e0:fc": "华为", "04:f9:38": "华为", "10:47:80": "华为", "20:0b:c7": "华为",
        "24:09:95": "华为", "28:31:52": "华为", "34:6b:d3": "华为", "48:46:fb": "华为",
        "54:89:98": "华为", "60:de:44": "华为", "70:72:3c": "华为", "80:b6:86": "华为",
        "88:cf:98": "华为", "9c:28:ef": "华为", "ac:85:3d": "华为", "c4:ff:1f": "华为",
        "d4:6a:a8": "华为", "e4:c2:d1": "华为", "f4:cb:52": "华为",
        // Xiaomi / Redmi
        "04:cf:8c": "小米", "10:2a:b3": "小米", "14:f6:5a": "小米", "28:6c:07": "小米",
        "34:ce:00": "小米", "38:a4:ed": "小米", "4c:63:71": "小米", "50:64:2b": "小米",
        "64:09:80": "小米", "64:cc:2e": "小米", "74:23:44": "小米", "78:11:dc": "小米",
        "8c:be:be": "小米", "98:fa:e3": "小米", "ac:c1:ee": "小米", "c4:0b:cb": "小米",
        "d4:97:0b": "小米", "f0:b4:29": "小米", "f8:a4:5f": "小米",
        // OPPO / OnePlus / vivo
        "1c:77:f6": "OPPO", "2c:5b:b8": "OPPO", "a4:3b:fa": "OPPO", "c0:9f:05": "OnePlus",
        "94:65:2d": "OnePlus", "20:5d:47": "vivo", "9c:a5:25": "vivo", "f4:29:81": "vivo",
        // Samsung
        "00:16:32": "三星", "08:08:c2": "三星", "18:3a:2d": "三星", "24:4b:81": "三星",
        "38:aa:3c": "三星", "50:cc:f8": "三星", "68:eb:ae": "三星", "84:25:db": "三星",
        "94:35:0a": "三星", "a8:06:00": "三星", "cc:07:ab": "三星", "e4:7c:f9": "三星",
        // Google / Chromecast
        "00:1a:11": "Google", "3c:5a:b4": "Google", "54:60:09": "Google", "94:eb:2c": "Google",
        "a4:77:33": "Google", "f4:f5:d8": "Google", "f4:f5:e8": "Google",
        // Intel / Realtek / Dell / HP / Lenovo / Microsoft
        "00:15:5d": "Microsoft", "28:18:78": "Microsoft", "7c:1e:52": "Microsoft",
        "00:1b:21": "Intel", "3c:a9:f4": "Intel", "68:05:ca": "Intel", "80:86:f2": "Intel",
        "a4:4c:c8": "Dell", "d4:be:d9": "Dell", "f8:b1:56": "Dell",
        "3c:d9:2b": "HP", "94:57:a5": "HP", "d4:c9:ef": "HP",
        "00:21:cc": "Lenovo", "50:7b:9d": "Lenovo", "98:fa:9b": "Lenovo",
        "00:e0:4c": "Realtek", "52:54:00": "QEMU/KVM", "00:0c:29": "VMware", "00:50:56": "VMware",
        // Routers / Networking (TP-Link, Netgear, Cisco, Ubiquiti, MikroTik, H3C, Ruijie)
        "14:cf:92": "TP-Link", "50:c7:bf": "TP-Link", "60:e3:27": "TP-Link", "98:da:c4": "TP-Link",
        "b0:4e:26": "TP-Link", "c0:25:e9": "TP-Link", "d8:07:b6": "TP-Link", "ec:08:6b": "TP-Link",
        "f4:ec:38": "TP-Link", "00:14:6c": "Netgear", "20:e5:2a": "Netgear", "9c:3d:cf": "Netgear",
        "a0:40:a0": "Netgear", "c4:04:15": "Netgear", "00:1e:58": "D-Link", "1c:7e:e5": "D-Link",
        "00:23:69": "Linksys", "c0:56:27": "Linksys", "04:18:d6": "Ubiquiti", "18:e8:29": "Ubiquiti",
        "24:a4:3c": "Ubiquiti", "74:83:c2": "Ubiquiti", "80:2a:a8": "Ubiquiti", "f0:9f:c2": "Ubiquiti",
        "4c:5e:0c": "MikroTik", "64:d1:54": "MikroTik", "b8:69:f4": "MikroTik", "d4:ca:6d": "MikroTik",
        "00:0f:e2": "H3C", "38:22:d6": "H3C", "70:f9:6d": "H3C", "58:69:6c": "锐捷", "00:d0:f8": "锐捷",
        "f8:38:8d": "路由器/网络设备",
        // NAS / Console / IoT / TV
        "00:11:32": "群晖 Synology", "90:09:d0": "群晖 Synology", "00:08:9b": "威联通 QNAP", "24:5e:be": "威联通 QNAP",
        "00:04:1f": "Sony", "00:d9:d1": "Sony", "70:9e:29": "Sony", "f8:46:1c": "Sony",
        "00:17:ab": "Nintendo", "40:f4:07": "Nintendo", "98:b6:e9": "Nintendo", "e8:4e:ce": "Nintendo",
        "b8:27:eb": "树莓派", "dc:a6:32": "树莓派", "e4:5f:01": "树莓派", "2c:cf:67": "树莓派",
        "24:0a:c4": "Espressif IoT", "30:ae:a4": "Espressif IoT", "7c:9e:bd": "Espressif IoT",
        "00:0e:58": "Sonos", "5c:aa:fd": "Sonos", "94:9f:3e": "Sonos",
        "00:e0:91": "LG", "a8:23:fe": "LG", "c4:36:6c": "LG",
        "00:90:a9": "Western Digital", "74:75:48": "Amazon", "f0:27:2d": "Amazon",
    ]
}

// MARK: - NetBIOS (UDP 137 NBSTAT) 报文编解码（纯函数）

public enum NetBIOSCodec {
    public static func buildNameStatusQuery(transactionID: UInt16) -> Data {
        var b = [UInt8](repeating: 0, count: 50)
        b[0] = UInt8((transactionID >> 8) & 0xFF)
        b[1] = UInt8(transactionID & 0xFF)
        b[2] = 0x00 // Flags: Query
        b[3] = 0x00
        b[4] = 0x00; b[5] = 0x01 // QDCOUNT = 1
        // Encoded wildcard "*" (0x2A + 15 spaces): length 32 (' '), CKAAA...
        b[12] = 0x20
        b[13] = 0x43 // 'C' (0x41 + 2)
        b[14] = 0x4B // 'K' (0x41 + 10)
        for i in 15..<45 {
            b[i] = 0x41 // 'A' (0x00 nibble)
        }
        b[45] = 0x00 // End of name
        b[46] = 0x00; b[47] = 0x21 // QTYPE = NBSTAT (33)
        b[48] = 0x00; b[49] = 0x01 // QCLASS = IN (1)
        return Data(b)
    }

    public static func parseNameStatusResponse(_ data: Data, expectedTransactionID: UInt16) -> String? {
        let b = Array(data)
        guard b.count >= 42 else { return nil }
        let tid = (UInt16(b[0]) << 8) | UInt16(b[1])
        guard tid == expectedTransactionID else { return nil }
        guard (b[2] & 0x80) != 0 else { return nil } // Must be response

        // Skip header (12B) + Answer Name (variable)
        var idx = 12
        while idx < b.count {
            let len = Int(b[idx])
            if len == 0 {
                idx += 1
                break
            }
            if (len & 0xC0) == 0xC0 {
                idx += 2
                break
            }
            idx += 1 + len
        }
        // TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2) + NUM_NAMES(1) = 11 bytes
        guard idx + 11 <= b.count else { return nil }
        let rdLength = (Int(b[idx + 8]) << 8) | Int(b[idx + 9])
        let numNames = Int(b[idx + 10])
        idx += 11
        guard numNames > 0, rdLength >= 1 + numNames * 18, idx + numNames * 18 <= b.count else {
            return nil
        }

        for i in 0..<numNames {
            let entryStart = idx + i * 18
            let suffix = b[entryStart + 15]
            let flags = (UInt16(b[entryStart + 16]) << 8) | UInt16(b[entryStart + 17])
            let isGroup = (flags & 0x8000) != 0
            // 0x00 unique = Workstation name
            if suffix == 0x00 && !isGroup {
                let rawName = DeviceFingerprinter.decodeLANHostname(b[entryStart..<(entryStart + 15)])
                if !rawName.isEmpty && !rawName.hasPrefix("__MSBROWSE__") {
                    return rawName
                }
            }
        }
        return nil
    }
}

// MARK: - mDNS 反向 PTR 查询编解码（纯函数）

public enum MDNSCodec {
    public static func buildReversePTRQuery(ip: String, transactionID: UInt16 = 0) -> Data? {
        let parts = ip.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: ".")
        guard parts.count == 4 else { return nil }
        for p in parts {
            guard let v = UInt8(p), Int(v) >= 0 else { return nil }
        }
        var pkt: [UInt8] = [
            UInt8((transactionID >> 8) & 0xFF), UInt8(transactionID & 0xFF),
            0x00, 0x00, // Flags: standard query
            0x00, 0x01, // QDCOUNT = 1
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]
        let labels = parts.reversed().map(String.init) + ["in-addr", "arpa"]
        for label in labels {
            let utf8 = Array(label.utf8)
            guard !utf8.isEmpty, utf8.count <= 63 else { return nil }
            pkt.append(UInt8(utf8.count))
            pkt.append(contentsOf: utf8)
        }
        pkt.append(0x00)
        pkt.append(contentsOf: [0x00, 0x0C]) // QTYPE = PTR (12)
        pkt.append(contentsOf: [0x80, 0x01]) // QCLASS = IN + QU bit (unicast response preferred)
        return Data(pkt)
    }

    public static func parseReversePTRResponse(_ data: Data) -> String? {
        let b = Array(data)
        guard b.count >= 12 else { return nil }
        guard (b[2] & 0x80) != 0 else { return nil } // Must be response
        let qdCount = (Int(b[4]) << 8) | Int(b[5])
        let anCount = (Int(b[6]) << 8) | Int(b[7])
        guard anCount > 0 else { return nil }

        var idx = 12
        for _ in 0..<qdCount {
            guard let next = skipName(b, at: idx), next + 4 <= b.count else { return nil }
            idx = next + 4
        }

        for _ in 0..<anCount {
            guard let afterName = skipName(b, at: idx), afterName + 10 <= b.count else { return nil }
            let rrType = (UInt16(b[afterName]) << 8) | UInt16(b[afterName + 1])
            let rdLength = (Int(b[afterName + 8]) << 8) | Int(b[afterName + 9])
            let rdataIdx = afterName + 10
            guard rdataIdx + rdLength <= b.count else { return nil }
            if rrType == 12 { // PTR
                if let name = readName(b, at: rdataIdx) {
                    let cleaned = stripLocalSuffix(name)
                    if !cleaned.isEmpty {
                        return cleaned
                    }
                }
            }
            idx = rdataIdx + rdLength
        }
        return nil
    }

    private static func stripLocalSuffix(_ name: String) -> String {
        var s = name.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.hasSuffix(".") { s.removeLast() }
        if s.lowercased().hasSuffix(".local") {
            s = String(s.dropLast(6))
        }
        return s.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private static func skipName(_ b: [UInt8], at start: Int) -> Int? {
        var idx = start
        var steps = 0
        while idx < b.count && steps < 64 {
            steps += 1
            let len = Int(b[idx])
            if len == 0 { return idx + 1 }
            if (len & 0xC0) == 0xC0 {
                return idx + 2 <= b.count ? idx + 2 : nil
            }
            idx += 1 + len
        }
        return nil
    }

    private static func readName(_ b: [UInt8], at start: Int) -> String? {
        var idx = start
        var labels: [String] = []
        var hops = 0
        var steps = 0
        while idx < b.count && steps < 64 {
            steps += 1
            let len = Int(b[idx])
            if len == 0 {
                return labels.isEmpty ? nil : labels.joined(separator: ".")
            }
            if (len & 0xC0) == 0xC0 {
                guard idx + 1 < b.count else { return nil }
                let ptr = ((len & 0x3F) << 8) | Int(b[idx + 1])
                guard ptr < b.count, hops < 16 else { return nil }
                hops += 1
                idx = ptr
                continue
            }
            idx += 1
            guard idx + len <= b.count else { return nil }
            let label = DeviceFingerprinter.decodeLANHostname(b[idx..<(idx + len)])
            if !label.isEmpty {
                labels.append(label)
            }
            idx += len
        }
        return nil
    }
}

// MARK: - 运行时多源局域网发现服务（Bonjour / mDNS + 单播 NetBIOS + Apple lockdownd）

#if !HELPER_ATTRIBUTION_STANDALONE_TEST
final class LANDeviceDiscoveryService: NSObject, NetServiceBrowserDelegate, NetServiceDelegate, @unchecked Sendable {
    struct DiscoveredInfo: Equatable, Sendable {
        var name: String?
        var model: String?
        var osHint: String?
        var updatedAt: Double
    }

    private static let serviceTypes = [
        "_apple-mobdev2._tcp.",
        "_raop._tcp.",
        "_rdlink._tcp.",
        "_companion-link._tcp.",
        "_airplay._tcp.",
        "_device-info._tcp.",
        "_smb._tcp.",
        "_googlecast._tcp.",
        "_hap._tcp.",
        "_ipp._tcp.",
    ]

    private let lock = NSLock()
    private let probeQueue = DispatchQueue(label: "com.alick.flame.helper.probe", qos: .utility, attributes: .concurrent)

    private var byIP: [String: DiscoveredInfo] = [:]
    private var byMAC: [String: DiscoveredInfo] = [:]
    private var lastProbe: [String: Double] = [:]
    private var browsers: [NetServiceBrowser] = []
    private var activeServices: [NetService] = []
    private var browserThread: Thread?
    private var browserRunLoop: RunLoop?
    private var stopRequested = false

    func start() {
        lock.lock()
        guard browserThread == nil else {
            lock.unlock()
            return
        }
        stopRequested = false
        lock.unlock()

        let thread = Thread { [weak self] in
            self?.runBrowserLoop()
        }
        thread.name = "com.alick.flame.helper.bonjour"
        thread.qualityOfService = .utility
        lock.lock()
        browserThread = thread
        lock.unlock()
        thread.start()
    }

    func stop() {
        lock.lock()
        stopRequested = true
        let rl = browserRunLoop
        let bList = browsers
        let sList = activeServices
        browsers.removeAll()
        activeServices.removeAll()
        browserThread = nil
        browserRunLoop = nil
        lock.unlock()

        if let rl {
            CFRunLoopPerformBlock(rl.getCFRunLoop(), CFRunLoopMode.defaultMode.rawValue) {
                for b in bList { b.stop() }
                for s in sList { s.stop() }
                CFRunLoopStop(rl.getCFRunLoop())
            }
            CFRunLoopWakeUp(rl.getCFRunLoop())
        }
    }

    /// 主动重启所有 Bonjour 浏览器并清空单播探测冷却时间。
    func rescan() {
        lock.lock()
        lastProbe.removeAll()
        let rl = browserRunLoop
        lock.unlock()

        guard let rl else {
            start()
            return
        }
        CFRunLoopPerformBlock(rl.getCFRunLoop(), CFRunLoopMode.defaultMode.rawValue) { [weak self] in
            guard let self else { return }
            self.lock.lock()
            let oldBrowsers = self.browsers
            let oldServices = self.activeServices
            self.browsers.removeAll()
            self.activeServices.removeAll()
            let stopped = self.stopRequested
            self.lock.unlock()

            for b in oldBrowsers { b.stop() }
            for s in oldServices { s.stop() }
            guard !stopped else { return }

            var created: [NetServiceBrowser] = []
            for svcType in Self.serviceTypes {
                let browser = NetServiceBrowser()
                browser.delegate = self
                browser.schedule(in: rl, forMode: .default)
                browser.searchForServices(ofType: svcType, inDomain: "local.")
                created.append(browser)
            }
            self.lock.lock()
            self.browsers = created
            self.lock.unlock()
        }
        CFRunLoopWakeUp(rl.getCFRunLoop())
    }

    func lookup(ip: String, mac: String? = nil) -> DiscoveredInfo? {
        lock.lock()
        defer { lock.unlock() }
        let ipInfo = ip.isEmpty ? nil : byIP[ip]
        let macInfo = mac.flatMap { $0.isEmpty ? nil : byMAC[$0.lowercased()] }
        switch (ipInfo, macInfo) {
        case (nil, nil):
            return nil
        case let (a?, nil):
            return a
        case let (nil, b?):
            return b
        case let (a?, b?):
            return DiscoveredInfo(
                name: (a.name?.isEmpty == false ? a.name : b.name),
                model: (a.model?.isEmpty == false ? a.model : b.model),
                osHint: (a.osHint?.isEmpty == false ? a.osHint : b.osHint),
                updatedAt: max(a.updatedAt, b.updatedAt)
            )
        }
    }

    /// 异步触发局域网设备单播探测（反向 mDNS PTR + NetBIOS UDP 137 + iOS lockdownd TCP 62078），绝不阻塞 HTTP 响应。
    func probeDeviceIfNeeded(ip: String, needsHostname: Bool, needsModel: Bool, force: Bool = false) {
        guard needsHostname || needsModel else { return }
        guard GatewayRuleBuilder.parseIPv4(ip) != nil else { return }
        let now = Date().timeIntervalSince1970
        lock.lock()
        if !force, let last = lastProbe[ip], now - last < 300 {
            lock.unlock()
            return
        }
        if lastProbe.count > 256 {
            lastProbe = lastProbe.filter { now - $0.value < 300 }
        }
        lastProbe[ip] = now
        lock.unlock()

        probeQueue.async { [weak self] in
            var resolvedName: String?
            if needsHostname {
                if let ptrName = Self.queryReverseMDNS(ip: ip), !ptrName.isEmpty {
                    resolvedName = ptrName
                    let modelHint = DeviceFingerprinter.modelHintFromHostname(ptrName)
                    let osHint = DeviceFingerprinter.osHintFromDHCP(vendorClass: nil, paramRequestList: [], hostname: ptrName)
                    self?.record(ip: ip, mac: nil, name: ptrName, model: modelHint, osHint: osHint)
                } else if let nbName = Self.queryNetBIOSName(ip: ip), !nbName.isEmpty {
                    resolvedName = nbName
                    let osHint = DeviceFingerprinter.osHintFromDHCP(vendorClass: nil, paramRequestList: [], hostname: nbName)
                    self?.record(ip: ip, mac: nil, name: nbName, model: nil, osHint: osHint)
                }
            }
            if needsModel {
                let alreadyHasModel = (resolvedName.flatMap { DeviceFingerprinter.modelHintFromHostname($0) } != nil)
                if !alreadyHasModel && Self.probeTCPPort(ip: ip, port: 62078, timeoutMs: 200) {
                    self?.record(ip: ip, mac: nil, name: nil, model: "iPhone / iPad", osHint: "iOS")
                }
            }
        }
    }

    private func runBrowserLoop() {
        let rl = RunLoop.current
        lock.lock()
        if stopRequested {
            lock.unlock()
            return
        }
        browserRunLoop = rl
        var createdBrowsers: [NetServiceBrowser] = []
        for svcType in Self.serviceTypes {
            let browser = NetServiceBrowser()
            browser.delegate = self
            browser.schedule(in: rl, forMode: .default)
            browser.searchForServices(ofType: svcType, inDomain: "local.")
            createdBrowsers.append(browser)
        }
        browsers = createdBrowsers
        lock.unlock()

        while true {
            lock.lock()
            let shouldStop = stopRequested
            lock.unlock()
            if shouldStop { break }
            _ = rl.run(mode: .default, before: Date(timeIntervalSinceNow: 1.0))
        }
    }

    // MARK: - NetServiceBrowserDelegate

    func netServiceBrowser(_ browser: NetServiceBrowser, didFind service: NetService, moreComing: Bool) {
        service.delegate = self
        lock.lock()
        if activeServices.count >= 128 {
            activeServices.removeFirst()
        }
        activeServices.append(service)
        lock.unlock()
        if let rl = RunLoop.current as RunLoop? {
            service.schedule(in: rl, forMode: .default)
        }
        service.resolve(withTimeout: 3.0)
    }

    // MARK: - NetServiceDelegate

    func netServiceDidResolveAddress(_ sender: NetService) {
        let ips = Self.extractIPv4Addresses(from: sender)
        let txt = sender.txtRecordData().map { NetService.dictionary(fromTXTRecord: $0) } ?? [:]
        func txtString(_ keys: [String]) -> String? {
            for key in keys {
                if let data = txt[key] {
                    let val = DeviceFingerprinter.decodeLANHostname(Array(data))
                    if !val.isEmpty { return val }
                }
            }
            return nil
        }

        let svcType = sender.type.lowercased()
        let svcName = sender.name.trimmingCharacters(in: .whitespacesAndNewlines)
        var extractedMAC: String? = nil
        var rawName = txtString(["fn"]) ?? svcName

        if svcType.contains("_apple-mobdev2") {
            if let atIdx = svcName.firstIndex(of: "@") {
                let prefix = String(svcName[..<atIdx]).lowercased()
                if prefix.split(separator: ":").count == 6 {
                    extractedMAC = prefix
                }
            }
            if let hn = sender.hostName {
                var stripped = hn.trimmingCharacters(in: .whitespacesAndNewlines)
                if stripped.hasSuffix(".") { stripped.removeLast() }
                if stripped.lowercased().hasSuffix(".local") { stripped = String(stripped.dropLast(6)) }
                if !stripped.isEmpty {
                    rawName = stripped
                } else if extractedMAC != nil {
                    rawName = ""
                }
            } else if extractedMAC != nil {
                rawName = ""
            }
        } else if svcType.contains("_rdlink") || svcType.contains("_remotepairing") {
            if let hn = sender.hostName {
                var stripped = hn.trimmingCharacters(in: .whitespacesAndNewlines)
                if stripped.hasSuffix(".") { stripped.removeLast() }
                if stripped.lowercased().hasSuffix(".local") { stripped = String(stripped.dropLast(6)) }
                rawName = Self.isOpaqueIdentifierName(stripped) ? "" : stripped
            } else if Self.isOpaqueIdentifierName(rawName) {
                rawName = ""
            }
        } else if svcType.contains("_raop"), let atIdx = svcName.firstIndex(of: "@") {
            let prefix = String(svcName[..<atIdx])
            let afterAt = String(svcName[svcName.index(after: atIdx)...]).trimmingCharacters(in: .whitespacesAndNewlines)
            if prefix.count == 12, prefix.allSatisfy(\.isHexDigit) {
                let lowerHex = prefix.lowercased()
                var pairs: [String] = []
                var idx = lowerHex.startIndex
                for _ in 0..<6 {
                    let next = lowerHex.index(idx, offsetBy: 2)
                    pairs.append(String(lowerHex[idx..<next]))
                    idx = next
                }
                extractedMAC = pairs.joined(separator: ":")
            }
            if !afterAt.isEmpty {
                rawName = afterAt
            }
        }
        if Self.isOpaqueIdentifierName(rawName) {
            if let hn = sender.hostName {
                var stripped = hn.trimmingCharacters(in: .whitespacesAndNewlines)
                if stripped.hasSuffix(".") { stripped.removeLast() }
                if stripped.lowercased().hasSuffix(".local") { stripped = String(stripped.dropLast(6)) }
                rawName = Self.isOpaqueIdentifierName(stripped) ? "" : stripped
            } else {
                rawName = ""
            }
        }

        let rawModel = txtString(["rpMd", "model", "md", "am", "ty"])
        var friendlyModel = rawModel.map { DeviceFingerprinter.friendlyAppleModel($0) }
        if (friendlyModel?.isEmpty ?? true), !rawName.isEmpty {
            friendlyModel = DeviceFingerprinter.modelHintFromHostname(rawName)
        }

        var osHint: String? = nil
        if svcType.contains("_apple-mobdev2") {
            osHint = "iOS"
            if friendlyModel == nil {
                friendlyModel = "iPhone / iPad"
            }
        } else if svcType.contains("_companion-link") || svcType.contains("_airplay") ||
                    svcType.contains("_device-info") || svcType.contains("_raop") ||
                    svcType.contains("_rdlink") {
            osHint = "Apple"
        } else if svcType.contains("_googlecast") {
            osHint = "Cast"
        } else if svcType.contains("_ipp") {
            osHint = "Printer"
        }

        guard !ips.isEmpty || extractedMAC != nil else {
            return
        }
        if ips.isEmpty, let mac = extractedMAC {
            record(ip: nil, mac: mac, name: rawName.isEmpty ? nil : rawName, model: friendlyModel, osHint: osHint)
            return
        }
        for ip in ips {
            record(ip: ip, mac: extractedMAC, name: rawName.isEmpty ? nil : rawName, model: friendlyModel, osHint: osHint)
        }
        cleanupService(sender)
    }

    func netService(_ sender: NetService, didNotResolve errorDict: [String: NSNumber]) {
        cleanupService(sender)
    }

    private func cleanupService(_ service: NetService) {
        service.stop()
        lock.lock()
        activeServices.removeAll { $0 === service }
        lock.unlock()
    }

    static func nameRichness(_ name: String) -> Int {
        var score = 0
        if name.contains(".") || name.contains(" ") || name.contains("'") || name.contains("’") {
            score += 2
        }
        if name.unicodeScalars.contains(where: { !$0.isASCII }) {
            score += 2
        }
        return score
    }

    static func isOpaqueIdentifierName(_ name: String) -> Bool {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return false }
        if UUID(uuidString: trimmed) != nil { return true }
        if trimmed.count >= 12 {
            var hexCount = 0
            var allHexOrSep = true
            for ch in trimmed {
                if ch.isHexDigit {
                    hexCount += 1
                } else if ch == "-" || ch == ":" {
                    continue
                } else {
                    allHexOrSep = false
                    break
                }
            }
            if allHexOrSep && hexCount >= 12 { return true }
        }
        return false
    }

    static func normalizedHostKey(_ name: String) -> String {
        var s = name.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.hasSuffix(".") { s.removeLast() }
        if s.lowercased().hasSuffix(".local") { s = String(s.dropLast(6)) }
        if s.lowercased().hasSuffix(".lan") { s = String(s.dropLast(4)) }
        let scalars = s.lowercased().unicodeScalars.filter { CharacterSet.alphanumerics.contains($0) }
        return String(String.UnicodeScalarView(scalars))
    }

    private func record(ip: String?, mac: String?, name: String?, model: String?, osHint: String?) {
        let name = name.flatMap { Self.isOpaqueIdentifierName($0) ? nil : $0 }
        let now = Date().timeIntervalSince1970
        lock.lock()
        if let ip, !ip.isEmpty {
            var existing = byIP[ip] ?? DiscoveredInfo(name: nil, model: nil, osHint: nil, updatedAt: now)
            if let name, !name.isEmpty {
                if let cur = existing.name, !cur.isEmpty {
                    let sameLogicalName = Self.normalizedHostKey(name) == Self.normalizedHostKey(cur)
                    if !sameLogicalName || Self.nameRichness(name) >= Self.nameRichness(cur) {
                        existing.name = name
                    }
                } else {
                    existing.name = name
                }
            }
            if let model, !model.isEmpty {
                let isGeneric = (model == "iPhone / iPad")
                let existingIsSpecific = (existing.model != nil && !existing.model!.isEmpty && existing.model != "iPhone / iPad")
                if !isGeneric || !existingIsSpecific {
                    existing.model = model
                }
            }
            if let osHint, !osHint.isEmpty {
                if existing.osHint == nil || osHint == "iOS" {
                    existing.osHint = osHint
                }
            }
            existing.updatedAt = now
            byIP[ip] = existing
            if byIP.count > 256 {
                let sorted = byIP.sorted { $0.value.updatedAt > $1.value.updatedAt }.prefix(192)
                byIP = Dictionary(uniqueKeysWithValues: sorted.map { ($0.key, $0.value) })
            }
        }
        if let mac, !mac.isEmpty {
            let norm = mac.lowercased()
            var existing = byMAC[norm] ?? DiscoveredInfo(name: nil, model: nil, osHint: nil, updatedAt: now)
            if let name, !name.isEmpty {
                if let cur = existing.name, !cur.isEmpty {
                    let sameLogicalName = Self.normalizedHostKey(name) == Self.normalizedHostKey(cur)
                    if !sameLogicalName || Self.nameRichness(name) >= Self.nameRichness(cur) {
                        existing.name = name
                    }
                } else {
                    existing.name = name
                }
            }
            if let model, !model.isEmpty {
                let isGeneric = (model == "iPhone / iPad")
                let existingIsSpecific = (existing.model != nil && !existing.model!.isEmpty && existing.model != "iPhone / iPad")
                if !isGeneric || !existingIsSpecific {
                    existing.model = model
                }
            }
            if let osHint, !osHint.isEmpty {
                if existing.osHint == nil || osHint == "iOS" {
                    existing.osHint = osHint
                }
            }
            existing.updatedAt = now
            byMAC[norm] = existing
            if byMAC.count > 256 {
                let sorted = byMAC.sorted { $0.value.updatedAt > $1.value.updatedAt }.prefix(192)
                byMAC = Dictionary(uniqueKeysWithValues: sorted.map { ($0.key, $0.value) })
            }
        }
        lock.unlock()
    }

    private static func extractIPv4Addresses(from service: NetService) -> [String] {
        guard let addrs = service.addresses else { return [] }
        var out: [String] = []
        for data in addrs {
            let ip: String? = data.withUnsafeBytes { raw in
                guard raw.count >= MemoryLayout<sockaddr>.size,
                      let sa = raw.baseAddress?.assumingMemoryBound(to: sockaddr.self),
                      Int32(sa.pointee.sa_family) == AF_INET,
                      raw.count >= MemoryLayout<sockaddr_in>.size else {
                    return nil
                }
                let sin = raw.baseAddress!.assumingMemoryBound(to: sockaddr_in.self).pointee
                let str = GatewayRuleBuilder.formatIPv4(sin.sin_addr)
                if str.isEmpty || str.hasPrefix("127.") || str.hasPrefix("169.254.") {
                    return nil
                }
                return str
            }
            if let ip, !out.contains(ip) {
                out.append(ip)
            }
        }
        return out
    }

    private static func queryNetBIOSName(ip: String) -> String? {
        guard let addr = GatewayRuleBuilder.parseIPv4(ip) else { return nil }
        let sock = socket(AF_INET, SOCK_DGRAM, 0)
        guard sock >= 0 else { return nil }
        defer { close(sock) }

        var tv = timeval(tv_sec: 0, tv_usec: 180_000)
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        let tid = UInt16.random(in: 1...UInt16.max)
        let query = NetBIOSCodec.buildNameStatusQuery(transactionID: tid)
        var sin = sockaddr_in()
        sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        sin.sin_family = sa_family_t(AF_INET)
        sin.sin_port = UInt16(137).bigEndian
        sin.sin_addr = addr

        let sent = query.withUnsafeBytes { raw -> ssize_t in
            guard let base = raw.baseAddress else { return -1 }
            return withUnsafePointer(to: &sin) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    sendto(sock, base, raw.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        guard sent == query.count else { return nil }

        var buf = [UInt8](repeating: 0, count: 1024)
        let r = recv(sock, &buf, buf.count, 0)
        guard r > 0 else { return nil }
        return NetBIOSCodec.parseNameStatusResponse(Data(buf[0..<r]), expectedTransactionID: tid)
    }

    private static func queryReverseMDNS(ip: String) -> String? {
        guard let query = MDNSCodec.buildReversePTRQuery(ip: ip),
              let mdnsAddr = GatewayRuleBuilder.parseIPv4("224.0.0.251") else { return nil }
        let sock = socket(AF_INET, SOCK_DGRAM, 0)
        guard sock >= 0 else { return nil }
        defer { close(sock) }

        var tv = timeval(tv_sec: 0, tv_usec: 200_000)
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var sin = sockaddr_in()
        sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        sin.sin_family = sa_family_t(AF_INET)
        sin.sin_port = UInt16(5353).bigEndian
        sin.sin_addr = mdnsAddr

        let sent = query.withUnsafeBytes { raw -> ssize_t in
            guard let base = raw.baseAddress else { return -1 }
            return withUnsafePointer(to: &sin) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    sendto(sock, base, raw.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        guard sent == query.count else { return nil }

        var buf = [UInt8](repeating: 0, count: 1024)
        let r = recv(sock, &buf, buf.count, 0)
        guard r > 0 else { return nil }
        return MDNSCodec.parseReversePTRResponse(Data(buf[0..<r]))
    }

    private static func probeTCPPort(ip: String, port: UInt16, timeoutMs: Int32) -> Bool {
        guard let addr = GatewayRuleBuilder.parseIPv4(ip) else { return false }
        let sock = socket(AF_INET, SOCK_STREAM, 0)
        guard sock >= 0 else { return false }
        defer { close(sock) }

        let flags = fcntl(sock, F_GETFL, 0)
        if flags >= 0 {
            _ = fcntl(sock, F_SETFL, flags | O_NONBLOCK)
        }

        var sin = sockaddr_in()
        sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        sin.sin_family = sa_family_t(AF_INET)
        sin.sin_port = port.bigEndian
        sin.sin_addr = addr

        let rc = withUnsafePointer(to: &sin) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                connect(sock, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if rc == 0 { return true }
        guard errno == EINPROGRESS else { return false }

        var pfd = pollfd(fd: sock, events: Int16(POLLOUT), revents: 0)
        let pr = poll(&pfd, 1, timeoutMs)
        guard pr > 0, (pfd.revents & Int16(POLLOUT)) != 0 else { return false }

        var soErr: Int32 = 0
        var len = socklen_t(MemoryLayout<Int32>.size)
        guard getsockopt(sock, SOL_SOCKET, SO_ERROR, &soErr, &len) == 0 else { return false }
        return soErr == 0
    }
}
#endif
