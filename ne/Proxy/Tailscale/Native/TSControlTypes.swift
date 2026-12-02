import Foundation

/// Tailscale 官方控制面（`controlplane.tailscale.com`）最小必需协议模型（对齐 `tailscale.com/tailcfg`）。
enum TSControlTypes {
    /// 与官方控制面协商的能力版本号（稳定现代版本，支持 ts2021 + DERP v2 + DISCO + MagicDNS + PrimaryRoutes）。
    static let capabilityVersion: Int = 100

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
        var PeersRemoved: [Int64]?
        var DNSConfig: DNSConfig?
        var Domain: String?
        var ControlTime: String?
    }

    struct NodeInfo: Decodable {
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

    struct NodeHostinfo: Decodable {
        var Hostname: String?
        var OS: String?
        var RoutableIPs: [String]?
    }

    struct DERPMap: Decodable {
        var Regions: [String: DERPRegion]?
    }

    struct DERPRegion: Decodable {
        var RegionID: Int
        var RegionCode: String
        var RegionName: String?
        var Nodes: [DERPNode]?
    }

    struct DERPNode: Decodable {
        var Name: String
        var RegionID: Int
        var HostName: String
        var IPv4: String?
        var IPv6: String?
        var STUNPort: Int?
        var DERPPort: Int?
        var STUNOnly: Bool?
    }

    struct DNSConfig: Decodable {
        var Resolvers: [DNSResolver]?
        var Domains: [String]?
        var Proxied: Bool?
    }

    struct DNSResolver: Decodable {
        var Addr: String?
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
