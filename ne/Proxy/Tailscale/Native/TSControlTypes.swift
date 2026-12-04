import Foundation

/// Tailscale 官方控制面（`controlplane.tailscale.com`）最小必需协议模型（对齐 `tailscale.com/tailcfg`）。
enum TSControlTypes {
    /// 与官方控制面协商的能力版本号（对齐 Tailscale v1.106.4：支持 ts2021 + DERP v2 + DISCO + MagicDNS + PrimaryRoutes + ML-KEM-768 混合后量子握手）。
    static let capabilityVersion: Int = 152
    /// 对端支持混合后量子握手的最低 CapabilityVersion（对齐 tailscale/tailscale node_backend.go）。
    static let hybridHandshakeMinCapVer: Int = 152
    /// 控制面紧急降级混合后量子握手的能力标记（对齐 tailcfg/nodecap）。
    static let disableHybridHandshakesCap = "https://tailscale.com/cap/disable-hybrid-handshakes"

    /// 忽略任意 JSON 值的占位编解码器，用于只读取 CapMap 键名并支持本地缓存持久化。
    struct IgnoreJSON: Codable, Sendable {
        init() {}
        init(from decoder: Decoder) throws {}
        func encode(to encoder: Encoder) throws {
            var c = encoder.singleValueContainer()
            try c.encodeNil()
        }
    }

    /// `GET /key?v=<capver>` 返回的控制面公钥（官方 JSON 字段为小写 `publicKey` / `legacyPublicKey`）。
    struct ServerPublicKeyResponse: Decodable {
        let publicKey: String?
        let legacyPublicKey: String?
        let PublicKey: String?
        let LegacyPublicKey: String?

        var noisePublicKeyHex: String? {
            guard let raw = publicKey ?? PublicKey ?? legacyPublicKey ?? LegacyPublicKey else { return nil }
            return TSControlTypes.stripKeyPrefix(raw)
        }
    }

    struct Hostinfo: Codable {
        var IPNVersion: String?
        var Hostname: String?
        var OS: String?
        var OSVersion: String?
        var GoArch: String?
        var RoutableIPs: [String]?
        var Services: [Service]?
        var NetInfo: NetInfo?
    }

    struct Service: Codable {
        var Proto: String
        var Port: UInt16
        var Description: String?
    }

    struct NetInfo: Codable {
        var PreferredDERP: Int?
        var HaveV6: Bool?
        var UDP: Bool?
    }

    struct RegisterRequest: Encodable {
        var Version: Int = TSControlTypes.capabilityVersion
        var NodeKey: String
        var Auth: RegisterAuth?
        var Hostinfo: Hostinfo
        var Followup: String?
        var Expiry: String?
        var Ephemeral: Bool = false
    }

    struct RegisterAuth: Encodable {
        var AuthKey: String?
    }

    struct RegisterResponse: Decodable {
        var MachineAuthorized: Bool?
        var AuthURL: String?
        var Error: String?
        var NodeKeyExpired: Bool?
    }

    struct MapRequest: Encodable {
        var Version: Int = TSControlTypes.capabilityVersion
        var Compress: String = "" // 明文 JSON，零额外解压依赖
        var KeepAlive: Bool = false
        var NodeKey: String
        var DiscoKey: String
        var Endpoints: [String]
        var Stream: Bool = true
        var Hostinfo: Hostinfo?
        var ReadOnly: Bool = false
        var OmitPeers: Bool = false
    }

    struct MapResponse: Decodable {
        var KeepAlive: Bool?
        var Node: NodeInfo?
        var DERPMap: DERPMap?
        var Peers: [NodeInfo]?
        var PeersChanged: [NodeInfo]?
        var PeersChangedPatch: [PeerChange]?
        var PeersRemoved: [Int64]?
        var DNSConfig: DNSConfig?
        var PacketFilter: [FilterRule]?
        var Domain: String?
        var ControlTime: String?
    }

    /// 对齐 `tailcfg.PeerChange`：控制面在 CapVer >= 54 下通过 PeersChangedPatch 增量推送端点、HomeDERP、在线状态与能力变更。
    struct PeerChange: Decodable {
        var NodeID: Int64
        var DERPRegion: Int?
        var Cap: Int?
        var CapMap: [String: IgnoreJSON]?
        var Endpoints: [String]?
        var Key: String?
        var DiscoKey: String?
        var Online: Bool?
    }

    /// 对齐 `tailcfg.FilterRule`：控制面下发的入站 ACL 包过滤规则。
    struct FilterRule: Codable, Sendable {
        var SrcIPs: [String]?
        var DstPorts: [NetPortRange]?
        var IPProto: [Int]?
    }

    struct NetPortRange: Codable, Sendable {
        var IP: String?
        var Ports: PortRange?
    }

    struct PortRange: Codable, Sendable {
        var First: UInt16?
        var Last: UInt16?
    }

    struct Location: Codable, Sendable {
        var Country: String?
        var CountryCode: String?
        var City: String?
        var CityCode: String?
        var Priority: Int?
    }

    struct NodeInfo: Codable, Sendable {
        var ID: Int64?
        var StableID: String?
        var Name: String?
        var Key: String?          // "nodekey:..."
        var DiscoKey: String?     // "discokey:..."
        var Addresses: [String]?  // ["100.64.0.1/32", "fd7a:.../128"]
        var AllowedIPs: [String]?
        var Endpoints: [String]?
        var DERP: String?         // "127.3.3.40:1" -> region 1
        var HomeDERP: Int?
        var Hostinfo: NodeHostinfo?
        var Online: Bool?
        var PrimaryRoutes: [String]?
        var Cap: Int?
        var Capabilities: [String]?
        var CapMap: [String: IgnoreJSON]?

        func hasCap(_ cap: String) -> Bool {
            if CapMap?[cap] != nil { return true }
            if let list = Capabilities, list.contains(cap) { return true }
            return false
        }

        /// 对齐 tailscale/tailscale `peerUsesHybridHandshakes`：对端 Cap >= 152 且未下发禁用标记。
        var supportsHybridHandshake: Bool {
            (Cap ?? 0) >= TSControlTypes.hybridHandshakeMinCapVer
                && !hasCap(TSControlTypes.disableHybridHandshakesCap)
        }

        var effectiveHomeDERP: Int? {
            if let h = HomeDERP, h > 0 { return h }
            if let d = DERP, let colon = d.lastIndex(of: ":"),
               let region = Int(d[d.index(after: colon)...]), region > 0 {
                return region
            }
            return nil
        }

        var isExitNodeOption: Bool {
            let ips = AllowedIPs ?? []
            return ips.contains("0.0.0.0/0") || ips.contains("::/0")
        }
    }

    struct NodeHostinfo: Codable, Sendable {
        var Hostname: String?
        var OS: String?
        var RoutableIPs: [String]?
        var Location: Location?
    }

    struct DERPMap: Codable, Sendable {
        var Regions: [String: DERPRegion]?
    }

    struct DERPRegion: Codable, Sendable {
        var RegionID: Int
        var RegionCode: String
        var RegionName: String?
        var Avoid: Bool?
        var Nodes: [DERPNode]?

        var canServeDERP: Bool {
            guard let nodes = Nodes else { return false }
            return nodes.contains { $0.STUNOnly != true }
        }
    }

    struct DERPNode: Codable, Sendable {
        var Name: String
        var RegionID: Int
        var HostName: String
        var CertName: String?
        var IPv4: String?
        var IPv6: String?
        var STUNPort: Int?
        var DERPPort: Int?
        var STUNOnly: Bool?
        var InsecureForTests: Bool?
        var CanPort80: Bool?

        /// 官方规范：STUNPort == 0 或缺省表示 3478；< 0 表示禁用 STUN。
        var effectiveSTUNPort: UInt16? {
            let raw = STUNPort ?? 0
            if raw < 0 { return nil }
            if raw == 0 { return 3478 }
            return UInt16(exactly: raw)
        }

        /// 官方规范：DERPPort == 0 或缺省表示 443。
        var effectiveDERPPort: UInt16 {
            if let p = DERPPort, p > 0, let u = UInt16(exactly: p) { return u }
            return 443
        }

        /// 有效 IPv4 字面量（排除空串与官方禁用标记 "none"）。
        var effectiveIPv4: String? {
            guard let ip = IPv4?.trimmingCharacters(in: .whitespaces), !ip.isEmpty, ip.lowercased() != "none" else {
                return nil
            }
            return ip
        }

        var effectiveDialHost: String {
            effectiveIPv4 ?? HostName
        }
    }

    struct DNSConfig: Codable, Sendable {
        var Resolvers: [DNSResolver]?
        var Routes: [String: [DNSResolver]?]?
        var Domains: [String]?
        var ExtraRecords: [DNSRecord]?
        var Proxied: Bool?
    }

    struct DNSResolver: Codable, Sendable {
        var Addr: String?
    }

    struct DNSRecord: Codable, Sendable {
        var Name: String?
        var recordType: String?
        var Value: String?

        enum CodingKeys: String, CodingKey {
            case Name
            case recordType = "Type"
            case Value
        }
    }

    static func stripKeyPrefix(_ typedKey: String) -> String {
        if let colon = typedKey.firstIndex(of: ":") {
            return String(typedKey[typedKey.index(after: colon)...])
        }
        return typedKey
    }

    static func rawKeyData(_ typedKey: String?) -> Data? {
        guard let typedKey else { return nil }
        let hex = stripKeyPrefix(typedKey)
        guard let data = WGCrypto.data(fromHex: hex), data.count == 32 else { return nil }
        return data
    }
}
