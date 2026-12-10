import CryptoKit
import Foundation

/// Tailscale 官方控制面（`controlplane.tailscale.com`）最小必需协议模型（对齐 `tailscale.com/tailcfg`）。
enum TSControlTypes {
    /// 与官方控制面协商的能力版本号（对齐 tailscale/tailscale main 的 `CurrentCapabilityVersion = 153`）。
    static let capabilityVersion: Int = 153
    /// 对端支持混合后量子握手的最低 CapabilityVersion（对齐 tailscale/tailscale
    /// `ipn/ipnlocal/node_backend.go` 的 `peerUsesHybridHandshakes`：`peer.Cap() >= 152`；
    /// 153 未改变该门槛，tailcfg 中 cap 152 即「支持 hybrid PQ handshakes」）。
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
        // 对齐 tailcfg.RegisterRequest：轮换 nodeKey 时回带旧公钥，控制面据此
        // 把旧 NodeKeySignature 交还给客户端重签（见 RegisterResponse）。
        var OldNodeKey: String? = nil
        // 对齐 tailcfg.RegisterRequest.NLKey（key.TLPublic.MarshalText 为
        // "nlpub:<hex>"）：本机 tailnet-lock（Ed25519）公钥，官方每次注册恒发送。
        var NLKey: String? = nil
        // 对齐 tailcfg.RegisterRequest.NodeKeySignature（tkatype.MarshaledSignature，
        // Go []byte 的 JSON 形式为 base64）：用 NL 私钥对旧签名重签后的新签名。
        var NodeKeySignature: String? = nil
    }

    struct RegisterAuth: Encodable {
        var AuthKey: String?
    }

    struct RegisterResponse: Decodable {
        var MachineAuthorized: Bool?
        var AuthURL: String?
        var Error: String?
        var NodeKeyExpired: Bool?
        // 对齐 tailcfg.RegisterResponse.NodeKeySignature：当前节点密钥签名，
        // 需在轮换 nodeKey 后用本机 NL 私钥重签（SigRotation）再回带注册。
        var NodeKeySignature: String?
    }

    /// 对齐 `tailcfg.TKAInfo`（tailcfg/tka.go）：MapResponse 携带的控制面
    /// TKA 视图；Head 为 tka.AUMHash 的 base32 文本，Disabled 时应走停用流程。
    struct TKAInfo: Decodable, Sendable {
        var Head: String?
        var Disabled: Bool?
    }

    /// 对齐 `tailcfg.TKABootstrapRequest`（/machine/tka/bootstrap）。
    struct TKABootstrapRequest: Encodable {
        var Version: Int = TSControlTypes.capabilityVersion
        var NodeKey: String
        var Head: String
    }

    /// 对齐 `tailcfg.TKABootstrapResponse`：GenesisAUM（base64）或停用秘密。
    struct TKABootstrapResponse: Decodable {
        var GenesisAUM: String?
        var DisablementSecret: String?
    }

    /// 对齐 `tailcfg.TKASyncOfferRequest`（/machine/tka/sync/offer）。
    struct TKASyncOfferRequest: Encodable {
        var Version: Int = TSControlTypes.capabilityVersion
        var NodeKey: String
        var Head: String
        var Ancestors: [String]
    }

    /// 对齐 `tailcfg.TKASyncOfferResponse`：MissingAUMs 为 base64 的 CBOR AUM 列表。
    struct TKASyncOfferResponse: Decodable {
        var Head: String?
        var Ancestors: [String]?
        var MissingAUMs: [String]?
    }

    /// 对齐 `tailcfg.TKASyncSendRequest`（/machine/tka/sync/send）。
    struct TKASyncSendRequest: Encodable {
        var Version: Int = TSControlTypes.capabilityVersion
        var NodeKey: String
        var Head: String
        var MissingAUMs: [String]
        var Interactive: Bool = false
    }

    /// 对齐 `tailcfg.TKASyncSendResponse`。
    struct TKASyncSendResponse: Decodable {
        var Head: String?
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
        // 对齐 tailcfg.MapRequest（仅 Stream=true 时适用）：重连时回带上次会话的
        // handle 与已处理到的最大 Seq，服务端可只补发增量；服务端也可忽略并新开会话。
        var MapSessionHandle: String? = nil
        var MapSessionSeq: Int64? = nil
    }

    /// 对齐 `tailcfg.PingRequest`（仅解码客户端需要响应的字段）。
    struct PingRequest: Decodable, Sendable {
        var URL: String?
        var URLIsNoise: Bool?
        var Log: Bool?
        var Types: String?
        var IP: String?
    }

    struct MapResponse: Decodable {
        var MapSessionHandle: String?
        var Seq: Int64?
        var PingRequest: PingRequest?
        var PopBrowserURL: String?
        var KeepAlive: Bool?
        var Node: NodeInfo?
        var TKAInfo: TKAInfo?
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
        // 对齐 tailcfg.PeerChange.KeySignature（base64 CBOR 签名）：Key 变更时同步变更。
        var KeySignature: String?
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
        // 对齐 tailcfg.Node.KeySignature（base64）：tailnet lock 下授权本节点
        // 公钥的 CBOR 签名；未开启 lock 的 tailnet 上恒缺失。
        var KeySignature: String?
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

    // MARK: - Tailnet Lock (TKA) 最小实现（对齐 tailscale.com/tka 与 tailcfg/tka.go）
    //
    // 官方链：MapResponse.TKAInfo → /machine/tka/bootstrap 取 genesis
    // checkpoint AUM → /machine/tka/sync/offer|send 同步增量 AUM →
    // 用链重放出的 State 密钥集验证 NodeKeySignature（CBOR，Ed25519 签
    // 名覆盖 BLAKE2s-256(SigHash)）。本实现只做线性 tracked 链：更新的
    // PrevAUMHash 必须恰等于当前 Head（分叉/回滚直接拒绝、不存储），
    // 不做官方 Chonk 的多链存储与权重分叉选择（pickNextAUM）。
    enum TKA {
        // SigKind（tka/sig.go）
        static let sigDirect: UInt64 = 1
        static let sigRotation: UInt64 = 2
        static let sigCredential: UInt64 = 3
        // AUMKind（tka/aum.go）
        static let aumAddKey: UInt64 = 1
        static let aumRemoveKey: UInt64 = 2
        static let aumNoOp: UInt64 = 3
        static let aumUpdateKey: UInt64 = 4
        static let aumCheckpoint: UInt64 = 5
        // tka.KeyKind / limits.go
        static let key25519: UInt64 = 1
        static let maxKeys = 512
        static let maxDisablementValues = 32
        static let maxKeyVotes: UInt64 = 4096
        static let maxMetaBytes = 512

        // MARK: CBOR 最小编解码（CTAP2 确定性子集）
        //
        // 官方用 fxamacker/cbor CTAP2EncOptions 编码、DecOptions 解码
        // （禁止不定长/标签/重复键、MaxNestedLevels=16）。这里只实现
        // 本地结构需要的类型；SigHash 用「原始字节删去签名字段」重组，
        // 对官方规范编码的输入与官方重编码结果逐字节一致。

        enum CBORValue {
            case uint(UInt64)
            case bytes(Data)
            case text(String)
            case array([CBORValue])
            case map([CBOREntry])
            case null
            case boolean(Bool)
        }

        struct CBOREntry {
            var key: CBORValue
            var keyRaw: [UInt8]
            var value: CBORValue
            var valueRaw: [UInt8]
        }

        struct CBORParser {
            let bytes: [UInt8]
            var pos: Int = 0
            var depth: Int = 0

            mutating func parseTop() -> CBORValue? {
                guard let v = parseValue(), pos == bytes.count else { return nil }
                return v
            }

            mutating func parseValue() -> CBORValue? {
                guard pos < bytes.count, depth <= 16 else { return nil }
                depth += 1
                defer { depth -= 1 }
                let major = bytes[pos] >> 5
                let info = bytes[pos] & 0x1F
                pos += 1
                guard let arg = readArg(info) else { return nil }
                switch major {
                case 0:
                    return .uint(arg)
                case 1:
                    return nil // 负整数在本协议字段中不存在
                case 2:
                    guard arg <= UInt64(bytes.count - pos), pos + Int(arg) <= bytes.count else { return nil }
                    let d = Data(bytes[pos..<(pos + Int(arg))])
                    pos += Int(arg)
                    return .bytes(d)
                case 3:
                    guard arg <= UInt64(bytes.count - pos), pos + Int(arg) <= bytes.count else { return nil }
                    let s = String(bytes: bytes[pos..<(pos + Int(arg))], encoding: .utf8)
                    pos += Int(arg)
                    guard let s else { return nil }
                    return .text(s)
                case 4:
                    guard arg <= 4096 else { return nil }
                    var out: [CBORValue] = []
                    out.reserveCapacity(Int(arg))
                    for _ in 0..<arg {
                        guard let v = parseValue() else { return nil }
                        out.append(v)
                    }
                    return .array(out)
                case 5:
                    guard arg <= 1024 else { return nil }
                    var entries: [CBOREntry] = []
                    var seenKeys = Set<UInt64>()
                    for _ in 0..<arg {
                        let kStart = pos
                        guard let k = parseValue() else { return nil }
                        let kRaw = Array(bytes[kStart..<pos])
                        if case let .uint(u) = k {
                            guard seenKeys.insert(u).inserted else { return nil } // 官方禁重复键
                        }
                        let vStart = pos
                        guard let v = parseValue() else { return nil }
                        let vRaw = Array(bytes[vStart..<pos])
                        entries.append(CBOREntry(key: k, keyRaw: kRaw, value: v, valueRaw: vRaw))
                    }
                    return .map(entries)
                case 7:
                    if info == 22 { return .null }
                    if info == 20 { return .boolean(false) }
                    if info == 21 { return .boolean(true) }
                    return nil
                default:
                    return nil // major 6 标签：官方 DecOptions 禁止
                }
            }

            private mutating func readArg(_ info: UInt8) -> UInt64? {
                switch info {
                case 0..<24:
                    return UInt64(info)
                case 24:
                    guard pos < bytes.count else { return nil }
                    defer { pos += 1 }
                    return UInt64(bytes[pos])
                case 25:
                    guard pos + 2 <= bytes.count else { return nil }
                    defer { pos += 2 }
                    return (UInt64(bytes[pos]) << 8) | UInt64(bytes[pos + 1])
                case 26:
                    guard pos + 4 <= bytes.count else { return nil }
                    defer { pos += 4 }
                    return (UInt64(bytes[pos]) << 24) | (UInt64(bytes[pos + 1]) << 16)
                        | (UInt64(bytes[pos + 2]) << 8) | UInt64(bytes[pos + 3])
                case 27:
                    guard pos + 8 <= bytes.count else { return nil }
                    defer { pos += 8 }
                    var v: UInt64 = 0
                    for i in 0..<8 { v = (v << 8) | UInt64(bytes[pos + i]) }
                    return v
                default:
                    return nil // 28-30 保留、31 不定长：官方均禁止
                }
            }
        }

        static func cborEntries(_ v: CBORValue) -> [CBOREntry]? {
            if case let .map(e) = v { return e }
            return nil
        }

        static func entry(_ entries: [CBOREntry], _ key: UInt64) -> CBORValue? {
            for e in entries where e.key.uintValue == key { return e.value }
            return nil
        }

        /// 删去顶层 map 中 key == omitKey 的条目后重组原始字节（SigHash 用）。
        static func cborSansKey(_ raw: Data, omitKey: UInt64) -> Data? {
            var parser = CBORParser(bytes: [UInt8](raw))
            guard let top = parser.parseTop(), let entries = cborEntries(top) else { return nil }
            var out = encodeCBORHead(major: 5, length: UInt64(entries.count - 1))
            for e in entries where e.key.uintValue != omitKey {
                out.append(contentsOf: e.keyRaw)
                out.append(contentsOf: e.valueRaw)
            }
            return Data(out)
        }

        static func encodeCBORHead(major: UInt8, length: UInt64) -> [UInt8] {
            let base = major << 5
            switch length {
            case 0..<24:
                return [base | UInt8(length)]
            case 24..<256:
                return [base | 24, UInt8(length)]
            case 256..<65536:
                return [base | 25, UInt8(length >> 8), UInt8(length & 0xFF)]
            case 65536..<4294967296:
                return [base | 26, UInt8((length >> 24) & 0xFF), UInt8((length >> 16) & 0xFF),
                        UInt8((length >> 8) & 0xFF), UInt8(length & 0xFF)]
            default:
                var out: [UInt8] = [base | 27]
                for i in (0..<8).reversed() { out.append(UInt8((length >> (8 * i)) & 0xFF)) }
                return out
            }
        }

        static func encodeCBORUintKey(_ n: UInt64) -> [UInt8] { encodeCBORHead(major: 0, length: n) }

        static func encodeCBORBytes(_ d: Data) -> [UInt8] {
            encodeCBORHead(major: 2, length: UInt64(d.count)) + [UInt8](d)
        }

        // MARK: Ed25519 / BLAKE2s

        static func blake2s256(_ d: Data) -> Data { WGCrypto.hash(d) }

        static func ed25519Verify(publicKey: Data, message: Data, signature: Data) -> Bool {
            guard publicKey.count == 32, signature.count == 64,
                  let pub = try? Curve25519.Signing.PublicKey(rawRepresentation: publicKey) else { return false }
            return pub.isValidSignature(signature, for: message)
        }

        /// tka.AUMHash 的文本形式：base32 标准字母表、无填充（tka/aum.go）。
        static func aumHashText(_ hash: Data) -> String? {
            guard hash.count == 32 else { return nil }
            let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".utf8)
            var out: [UInt8] = []
            let b = [UInt8](hash)
            var i = 0
            while i < b.count {
                let rem = b.count - i
                let v0 = UInt32(b[i])
                let v1: UInt32 = rem > 1 ? UInt32(b[i + 1]) : 0
                let v2: UInt32 = rem > 2 ? UInt32(b[i + 2]) : 0
                let v3: UInt32 = rem > 3 ? UInt32(b[i + 3]) : 0
                let v4: UInt32 = rem > 4 ? UInt32(b[i + 4]) : 0
                out.append(alphabet[Int(v0 >> 3)])
                out.append(alphabet[Int(((v0 & 0x07) << 2) | (v1 >> 6))])
                if rem > 1 { out.append(alphabet[Int((v1 >> 1) & 0x1F)]) }
                if rem > 1 { out.append(alphabet[Int(((v1 & 0x01) << 4) | (v2 >> 4))]) }
                if rem > 2 { out.append(alphabet[Int(((v2 & 0x0F) << 1) | (v3 >> 7))]) }
                if rem > 3 { out.append(alphabet[Int((v3 >> 2) & 0x1F)]) }
                if rem > 3 { out.append(alphabet[Int(((v3 & 0x03) << 3) | (v4 >> 5))]) }
                if rem > 4 { out.append(alphabet[Int(v4 & 0x1F)]) }
                i += 5
            }
            return String(bytes: out, encoding: .utf8)
        }

        static func aumHash(fromText text: String) -> Data? {
            let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
            var vals: [UInt32] = []
            vals.reserveCapacity(text.count)
            for ch in text {
                guard let idx = alphabet.firstIndex(of: ch) else { return nil }
                vals.append(UInt32(alphabet.distance(from: alphabet.startIndex, to: idx)))
            }
            // 32 字节 → 52 个 base32 字符（末字符仅低 2 bit 有效，官方按解码长度校验）。
            guard vals.count == 52 else { return nil }
            var out = Data(capacity: 32)
            var i = 0
            while i < vals.count {
                let rem = vals.count - i
                let v0 = vals[i]
                let v1: UInt32 = rem > 1 ? vals[i + 1] : 0
                let v2: UInt32 = rem > 2 ? vals[i + 2] : 0
                let v3: UInt32 = rem > 3 ? vals[i + 3] : 0
                let v4: UInt32 = rem > 4 ? vals[i + 4] : 0
                let v5: UInt32 = rem > 5 ? vals[i + 5] : 0
                let v6: UInt32 = rem > 6 ? vals[i + 6] : 0
                let v7: UInt32 = rem > 7 ? vals[i + 7] : 0
                out.append(UInt8((v0 << 3) | (v1 >> 2)))
                if rem > 2 { out.append(UInt8(((v1 & 0x03) << 6) | (v2 << 1) | (v3 >> 4))) }
                if rem > 4 { out.append(UInt8(((v3 & 0x0F) << 4) | (v4 >> 1))) }
                if rem > 6 { out.append(UInt8(((v4 & 0x01) << 7) | (v5 << 2) | (v6 >> 3))) }
                if rem > 7 { out.append(UInt8(((v6 & 0x07) << 5) | v7)) }
                i += 8
            }
            guard out.count == 32 else { return nil }
            return out
        }

        // MARK: 模型（tka.Key / tka.State / tka.AUM / tka.NodeKeySignature）

        struct Key {
            var kind: UInt64
            var votes: UInt64
            var publicKey: Data
            var meta: [String: String]
            /// Key25519 的 KeyID 即公钥本身（tka.Key.ID）。
            var id: Data? { kind == key25519 ? publicKey : nil }
        }

        struct State {
            var lastAUMHash: Data?
            var disablementValues: [Data]
            var keys: [Key]
            var stateID1: UInt64
            var stateID2: UInt64

            func key(forKeyID keyID: Data) -> Key? {
                keys.first { $0.id == keyID }
            }
        }

        struct AUMSignature {
            var keyID: Data
            var signature: Data
        }

        struct AUM {
            var kind: UInt64
            var prevHash: Data?
            var key: Key?
            var keyID: Data?
            var state: State?
            var votes: UInt64?
            var meta: [String: String]?
            var signatures: [AUMSignature]
            var raw: Data

            var hash: Data { blake2s256(raw) }
            var sigHash: Data? { cborSansKey(raw, omitKey: 23).map(blake2s256) }
        }

        /// NKS 递归嵌套的引用盒（值类型不能自包含自身）。
        final class NKSBox {
            var value: NKS
            init(_ value: NKS) { self.value = value }
        }

        struct NKS {
            var kind: UInt64
            var pubkey: Data?
            var keyID: Data?
            var signature: Data?
            var nested: NKSBox?
            var nestedRaw: [UInt8]?
            var wrappingPubkey: Data?
            var raw: Data

            var sigHash: Data? { cborSansKey(raw, omitKey: 4).map(blake2s256) }

            /// 对齐 NodeKeySignature.wrappingPublic。
            func wrappingPublic() -> Data? {
                if let w = wrappingPubkey, !w.isEmpty { return w }
                if kind == sigRotation { return nested?.value.wrappingPublic() }
                return nil
            }

            /// 对齐 NodeKeySignature.authorizingKeyID。
            func authorizingKeyID() -> Data? {
                switch kind {
                case sigDirect, sigCredential:
                    guard let k = keyID, !k.isEmpty else { return nil }
                    return k
                case sigRotation:
                    return nested?.value.authorizingKeyID()
                default:
                    return nil
                }
            }
        }

        struct AuthorityState {
            var state: State
            var chain: [Data] // 原始 CBOR AUM 序列（genesis checkpoint 起）
            var head: Data { state.lastAUMHash ?? Data() }
            var headText: String { aumHashText(head) ?? "" }
        }

        // MARK: 解码

        static func decodeKey(_ v: CBORValue) -> Key? {
            guard let e = cborEntries(v),
                  let kind = entry(e, 1)?.uintValue,
                  let votes = entry(e, 2)?.uintValue,
                  let pub = entry(e, 3)?.bytesValue else { return nil }
            var meta: [String: String] = [:]
            if let m = entry(e, 12) {
                guard let me = cborEntries(m) else { return nil }
                for en in me {
                    guard let k = en.key.textValue, let val = en.value.textValue else { return nil }
                    meta[k] = val
                }
            }
            return Key(kind: kind, votes: votes, publicKey: pub, meta: meta)
        }

        static func decodeState(_ v: CBORValue) -> State? {
            guard let e = cborEntries(v) else { return nil }
            var last: Data?
            if let lv = entry(e, 1) {
                switch lv {
                case .null: last = nil
                case .bytes(let b): last = b
                default: return nil
                }
            }
            var disablement: [Data] = []
            if let dv = entry(e, 2) {
                switch dv {
                case .null: break
                case .array(let arr):
                    for el in arr {
                        guard let b = el.bytesValue else { return nil }
                        disablement.append(b)
                    }
                default: return nil
                }
            }
            var keys: [Key] = []
            if let kv = entry(e, 3) {
                switch kv {
                case .null: break
                case .array(let arr):
                    for el in arr {
                        guard let k = decodeKey(el) else { return nil }
                        keys.append(k)
                    }
                default: return nil
                }
            }
            return State(lastAUMHash: last, disablementValues: disablement, keys: keys,
                         stateID1: entry(e, 4)?.uintValue ?? 0,
                         stateID2: entry(e, 5)?.uintValue ?? 0)
        }

        static func decodeAUM(_ raw: Data) -> AUM? {
            var parser = CBORParser(bytes: [UInt8](raw))
            guard let top = parser.parseTop(), let e = cborEntries(top),
                  let kind = entry(e, 1)?.uintValue else { return nil }
            var prev: Data?
            if let pv = entry(e, 2) {
                switch pv {
                case .null: prev = nil
                case .bytes(let b): prev = b
                default: return nil
                }
            }
            var key: Key?
            if let kv = entry(e, 3) {
                guard let k = decodeKey(kv) else { return nil }
                key = k
            }
            var state: State?
            if let sv = entry(e, 5) {
                guard let s = decodeState(sv) else { return nil }
                state = s
            }
            var meta: [String: String]?
            if let mv = entry(e, 7) {
                guard let me = cborEntries(mv) else { return nil }
                var m: [String: String] = [:]
                for en in me {
                    guard let k = en.key.textValue, let val = en.value.textValue else { return nil }
                    m[k] = val
                }
                meta = m
            }
            var sigs: [AUMSignature] = []
            if let sv = entry(e, 23) {
                switch sv {
                case .null: break
                case .array(let arr):
                    for el in arr {
                        guard let se = cborEntries(el),
                              let kid = entry(se, 1)?.bytesValue,
                              let s = entry(se, 2)?.bytesValue else { return nil }
                        sigs.append(AUMSignature(keyID: kid, signature: s))
                    }
                default: return nil
                }
            }
            return AUM(kind: kind, prevHash: prev, key: key,
                       keyID: entry(e, 4)?.bytesValue, state: state,
                       votes: entry(e, 6)?.uintValue, meta: meta,
                       signatures: sigs, raw: raw)
        }

        static func decodeNKS(_ raw: Data, depth: Int = 0) -> NKS? {
            guard depth <= 16 else { return nil }
            var parser = CBORParser(bytes: [UInt8](raw))
            guard let top = parser.parseTop(), let e = cborEntries(top),
                  let kind = entry(e, 1)?.uintValue else { return nil }
            var nested: NKSBox?
            var nestedRaw: [UInt8]?
            if let ne = e.first(where: { $0.key.uintValue == 5 }) {
                nestedRaw = ne.valueRaw
                guard let n = decodeNKS(Data(ne.valueRaw), depth: depth + 1) else { return nil }
                nested = NKSBox(n)
            }
            return NKS(kind: kind,
                       pubkey: entry(e, 2)?.bytesValue,
                       keyID: entry(e, 3)?.bytesValue,
                       signature: entry(e, 4)?.bytesValue,
                       nested: nested, nestedRaw: nestedRaw,
                       wrappingPubkey: entry(e, 6)?.bytesValue,
                       raw: raw)
        }

        // MARK: 校验与状态应用（对齐 tka/aum.go StaticValidate、tka.go aumVerify、state.go applyVerifiedAUM）

        static func validateKey(_ k: Key) -> Bool {
            guard k.kind == key25519, k.votes >= 1, k.votes <= maxKeyVotes else { return false }
            var metaBytes = 0
            for (mk, mv) in k.meta { metaBytes += mk.utf8.count + mv.utf8.count }
            return metaBytes <= maxMetaBytes
        }

        static func validateCheckpointState(_ s: State) -> Bool {
            guard s.lastAUMHash == nil else { return false }
            guard !s.disablementValues.isEmpty, s.disablementValues.count <= maxDisablementValues else { return false }
            for (i, ds) in s.disablementValues.enumerated() {
                guard ds.count == 32 else { return false }
                for (j, ds2) in s.disablementValues.enumerated() where j > i {
                    guard ds != ds2 else { return false }
                }
            }
            guard !s.keys.isEmpty, s.keys.count <= maxKeys else { return false }
            for k in s.keys where !validateKey(k) { return false }
            for (i, k) in s.keys.enumerated() {
                guard let kid = k.id else { return false }
                for (j, k2) in s.keys.enumerated() where j > i {
                    guard k2.id != kid else { return false }
                }
            }
            return true
        }

        static func staticValidateAUM(_ a: AUM) -> Bool {
            if let k = a.key, !validateKey(k) { return false }
            if let p = a.prevHash, p.isEmpty { return false }
            for s in a.signatures where s.keyID.count != 32 || s.signature.count != 64 { return false }
            if let st = a.state, !validateCheckpointState(st) { return false }
            switch a.kind {
            case aumAddKey:
                guard a.key != nil, a.keyID == nil, a.state == nil, a.votes == nil, a.meta == nil else { return false }
            case aumRemoveKey:
                guard let kid = a.keyID, !kid.isEmpty, a.key == nil, a.state == nil, a.votes == nil, a.meta == nil else { return false }
            case aumUpdateKey:
                guard let kid = a.keyID, !kid.isEmpty, a.meta != nil || a.votes != nil,
                      a.key == nil, a.state == nil else { return false }
            case aumCheckpoint:
                guard a.state != nil, a.keyID == nil, a.key == nil, a.votes == nil, a.meta == nil else { return false }
            case aumNoOp:
                break
            default:
                break // 未知 kind：官方契约是忽略语义、仅推进 Head（见 aum.go）
            }
            return true
        }

        static func aumVerify(_ a: AUM, state: State, isGenesis: Bool) -> Bool {
            guard staticValidateAUM(a) else { return false }
            if !isGenesis {
                guard let prev = a.prevHash, let last = state.lastAUMHash, prev == last else { return false }
            }
            guard !a.signatures.isEmpty, let sigHash = a.sigHash else { return false }
            for sig in a.signatures {
                guard let key = state.key(forKeyID: sig.keyID),
                      ed25519Verify(publicKey: key.publicKey, message: sigHash, signature: sig.signature) else { return false }
            }
            if a.kind == aumRemoveKey, state.keys.count == 1,
               let kid = a.keyID, state.keys[0].id == kid { return false }
            return true
        }

        /// 已验签 AUM 的状态推进（调用方须先通过 aumVerify 与父哈希检查）。
        static func applyVerifiedAUM(_ state: State, _ a: AUM) -> State? {
            var out = state
            out.lastAUMHash = a.hash
            switch a.kind {
            case aumNoOp:
                return out
            case aumCheckpoint:
                guard let st = a.state else { return nil }
                guard st.stateID1 == state.stateID1, st.stateID2 == state.stateID2 else { return nil }
                var cp = st
                cp.lastAUMHash = a.hash
                return cp
            case aumAddKey:
                guard let k = a.key, let kid = k.id, state.key(forKeyID: kid) == nil else { return nil }
                out.keys.append(k)
                return out
            case aumUpdateKey:
                guard let kid = a.keyID, var k = state.key(forKeyID: kid) else { return nil }
                if let v = a.votes { k.votes = v }
                if let m = a.meta { k.meta = m }
                guard validateKey(k) else { return nil }
                for i in out.keys.indices where out.keys[i].id == kid { out.keys[i] = k }
                return out
            case aumRemoveKey:
                guard let kid = a.keyID,
                      let idx = out.keys.firstIndex(where: { $0.id == kid }) else { return nil }
                out.keys.remove(at: idx)
                return out
            default:
                return out
            }
        }

        /// genesis checkpoint 引导（对齐 tka.Bootstrap：签名由 checkpoint
        /// 自身 State 的密钥验证）。
        static func bootstrapAuthority(genesisRaw: Data) -> AuthorityState? {
            guard let genesis = decodeAUM(genesisRaw), genesis.kind == aumCheckpoint,
                  let st = genesis.state else { return nil }
            guard aumVerify(genesis, state: st, isGenesis: true) else { return nil }
            var state = st
            state.lastAUMHash = genesis.hash
            return AuthorityState(state: state, chain: [genesisRaw])
        }

        /// 线性 tracked 链应用：只接受 PrevAUMHash 恰等于当前 Head 的更新，
        /// 分叉直接拒绝（不存储分叉链、不做权重选择）。整批原子：任一失败
        /// 返回 nil，调用方不得落盘。
        static func applying(authority: AuthorityState, aumRaws: [Data]) -> AuthorityState? {
            var state = authority.state
            var chain = authority.chain
            for raw in aumRaws {
                guard let aum = decodeAUM(raw),
                      aumVerify(aum, state: state, isGenesis: false),
                      let next = applyVerifiedAUM(state, aum) else { return nil }
                state = next
                chain.append(raw)
            }
            return AuthorityState(state: state, chain: chain)
        }

        /// 从持久化链重放出 Authority（genesis 起逐个应用）。
        static func replay(chain: [Data]) -> AuthorityState? {
            guard let first = chain.first, var auth = bootstrapAuthority(genesisRaw: first) else { return nil }
            if chain.count > 1 {
                guard let advanced = applying(authority: auth, aumRaws: Array(chain.dropFirst())) else { return nil }
                auth = advanced
            }
            return auth
        }

        /// 同步提议的祖先序列（对齐 tka.Authority.SyncOffer 的线性链版本：
        /// checkpoint 哈希自新向旧、最后附 oldest）。
        static func syncOfferAncestors(chain: [Data]) -> [String] {
            guard let oldest = chain.first else { return [] }
            var out: [String] = []
            for raw in chain.reversed() {
                if raw == oldest { break }
                if let aum = decodeAUM(raw), aum.kind == aumCheckpoint,
                   let text = aumHashText(aum.hash) {
                    out.append(text)
                }
            }
            if let text = aumHashText(blake2s256(oldest)) { out.append(text) }
            return out
        }

        // MARK: NodeKeySignature 验证（对齐 tka.Authority.NodeKeyAuthorizedWithDetails 与 sig.go verifySignature）

        /// `authorizedPubkeyBinary` 为 key.NodePublic.MarshalBinary 结果
        /// （"np" 前缀 + 32B 原始公钥）；SigCredential 层级传 nil 跳过公钥匹配。
        static func verifyNKS(_ s: NKS, authorizedPubkeyBinary: Data?, verificationKey: Key) -> Bool {
            if s.kind != sigCredential {
                guard let authorizedPubkeyBinary, s.pubkey == authorizedPubkeyBinary else { return false }
            }
            guard let sigHash = s.sigHash, let signature = s.signature else { return false }
            switch s.kind {
            case sigRotation:
                guard let nested = s.nested?.value else { return false }
                guard let verifyPub = nested.wrappingPublic(), verifyPub.count == 32,
                      ed25519Verify(publicKey: verifyPub, message: sigHash, signature: signature) else { return false }
                let nestedAuthorized: Data? = nested.kind == sigCredential ? nil : nested.pubkey
                if nested.kind != sigCredential {
                    // nestedPub.UnmarshalBinary 要求 "np"+32B 形式。
                    guard let np = nested.pubkey, np.count == 34, np.first == 0x6E, np[1] == 0x70 else { return false }
                }
                return verifyNKS(nested, authorizedPubkeyBinary: nestedAuthorized, verificationKey: verificationKey)
            case sigDirect, sigCredential:
                guard s.nested == nil else { return false }
                guard verificationKey.kind == key25519, verificationKey.publicKey.count == 32 else { return false }
                return ed25519Verify(publicKey: verificationKey.publicKey, message: sigHash, signature: signature)
            default:
                return false
            }
        }

        static func nodeKeyAuthorized(nodePublicRaw: Data, nksRaw: Data, authority: AuthorityState) -> Bool {
            guard nodePublicRaw.count == 32,
                  let decoded = decodeNKS(nksRaw),
                  decoded.kind != sigCredential,
                  let kid = decoded.authorizingKeyID(),
                  let key = authority.state.key(forKeyID: kid) else { return false }
            var binary = Data("np".utf8)
            binary.append(nodePublicRaw)
            return verifyNKS(decoded, authorizedPubkeyBinary: binary, verificationKey: key)
        }

        /// 对齐 tka.ResignNKS（不做 >15 层旋转链裁剪）：旧签名仍授权同一
        /// 公钥时原样返回；否则建 SigRotation 外层签名（key 5 嵌套旧签名
        /// 的原始字节），用本机 NL 私钥签 SigHash。
        static func resignNKS(newNodePublicRaw: Data, oldNKSRaw: Data,
                              signer: Curve25519.Signing.PrivateKey) -> Data? {
            guard newNodePublicRaw.count == 32,
                  let old = decodeNKS(oldNKSRaw) else { return nil }
            var binary = Data("np".utf8)
            binary.append(newNodePublicRaw)
            if old.pubkey == binary { return oldNKSRaw }
            guard let nestedRaw = old.nestedRaw else { return nil }
            var sansSig: [UInt8] = []
            sansSig += encodeCBORHead(major: 5, length: 3)
            sansSig += encodeCBORUintKey(1) + encodeCBORUintKey(sigRotation)
            sansSig += encodeCBORUintKey(2) + encodeCBORBytes(binary)
            sansSig += encodeCBORUintKey(5) + nestedRaw
            guard let sig = try? signer.signature(for: blake2s256(Data(sansSig))) else { return nil }
            var full: [UInt8] = []
            full += encodeCBORHead(major: 5, length: 4)
            full += encodeCBORUintKey(1) + encodeCBORUintKey(sigRotation)
            full += encodeCBORUintKey(2) + encodeCBORBytes(binary)
            full += encodeCBORUintKey(4) + encodeCBORBytes(sig)
            full += encodeCBORUintKey(5) + nestedRaw
            return Data(full)
        }
    }
}

extension TSControlTypes.TKA.CBORValue {
    var uintValue: UInt64? {
        if case let .uint(u) = self { return u }
        return nil
    }
    var bytesValue: Data? {
        if case let .bytes(b) = self { return b }
        return nil
    }
    var textValue: String? {
        if case let .text(s) = self { return s }
        return nil
    }
}
