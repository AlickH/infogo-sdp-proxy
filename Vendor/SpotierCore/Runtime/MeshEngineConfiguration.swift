import Darwin
import Foundation

/// 启动一个 mesh 节点需要的全部参数。
///
/// 字段与官方 EasyTier 的客户端配置一一对应（`Profile.Proxy.schema` 的
/// easytier 字段经 `EasyTierEngine` 映射到这里）。
struct MeshEngineConfiguration: Equatable {
    /// MagicDNS 的固定解析地址（与官方一致），查询发到这里由内核接住。
    static let magicDNSResolver = "100.100.100.101"
    /// DNS 接管时用于匹配本 zone 的默认域名。
    static let defaultMagicDNSZone = "et.net"

    var networkName: String
    var networkSecret: String
    var instanceName: String?
    var virtualIPv4: String?
    var virtualIPv6: String?
    /// 启动时主动握手的 peer（`udp://host:port` / `tcp://host:port`）。
    var peers: [String]
    /// UDP 监听（`udp://0.0.0.0:11010`）；空表示不监听。
    var listeners: [String]
    /// NAT 后对外可达的地址（端口映射/公网地址），优先作为打洞候选。
    var mappedListeners: [String]
    /// 本机宣告给其他 peer 的网段（advertised-routes）。
    var advertisedRoutes: [String]
    /// 出口节点地址（虚拟 IP）。
    var exitNodes: [String]
    /// 是否允许别的 peer 把本机当出口节点。
    var enableExitNode: Bool
    var mtu: Int
    var disableP2P: Bool
    /// 只走 P2P，不使用出口节点。
    var p2pOnly: Bool
    var disableUDPHolePunching: Bool
    var disableTCPHolePunching: Bool
    var magicDNS: Bool
    var magicDNSZone: String
    /// NAT 探测用的 STUN 服务器（`udp://host:port`）。空 = 不探测。
    var stunServers: [String]
    /// IPv6 公网地址发现用的 STUN 服务器（官方 `stun_servers_v6`，
    /// 默认 `txt:stun-v6.easytier.cn`）；空 = 用内置默认集。
    var stunServersV6: [String]
    /// 官方 `--secure-mode`：用 Noise_XX 握手并按 peer session 加密数据面。
    var secureMode: Bool
    /// 固定 secure mode 的 X25519 私钥（base64）；空 = 每次启动随机生成。
    var secureModePrivateKey: String?
    /// 官方 `--enable-kcp-proxy`：把虚拟网内发往对端虚拟 IP 的 TCP 流
    /// 终结成本地 TCP，经 KCP 会话传输（对端不支持时回退普通 TCP）。
    var enableKCPProxy: Bool
    /// 官方 `--disable-kcp-input`：不接受其他节点经 KCP 代理发来的 TCP 流。
    var disableKCPInput: Bool
    /// 官方 `--disable-relay-kcp`：不替其它节点转发 KCP 段。
    var disableRelayKCP: Bool
    /// 官方 `-d` / `--dhcp`：未指定虚拟 IPv4 时按全网对齐网段并避冲突分配。
    var dhcp: Bool
    /// 官方 `--latency-first`：按全网延迟选择最优路径而非最少跳数。
    var latencyFirst: Bool
    /// 官方 `--encryption-algorithm`：`aes-gcm` / `aes-256-gcm` / `chacha20` / `none`。
    var encryptionAlgorithm: String
    /// 官方 `--disable-encryption`：关闭 legacy 数据面加密。
    var disableEncryption: Bool
    /// Secure Mode 可信对端静态公钥白名单（base64 或 hex 32B X25519 公钥；空 = 不启用 Pin）。
    var trustedPeerPublicKeys: [String]
    /// 官方 `--default-protocol`：直连候选排序中优先于 udp 的协议名（如 tcp）；空 = 不指定，仅 udp 优先。
    var defaultProtocol: String

    init(
        networkName: String,
        networkSecret: String,
        instanceName: String? = nil,
        virtualIPv4: String? = nil,
        virtualIPv6: String? = nil,
        peers: [String] = [],
        listeners: [String] = [],
        mappedListeners: [String] = [],
        advertisedRoutes: [String] = [],
        exitNodes: [String] = [],
        enableExitNode: Bool = false,
        mtu: Int = 1400,
        disableP2P: Bool = false,
        p2pOnly: Bool = false,
        disableUDPHolePunching: Bool = false,
        disableTCPHolePunching: Bool = false,
        magicDNS: Bool = false,
        magicDNSZone: String = "et.net",
        stunServers: [String] = [],
        stunServersV6: [String] = [],
        secureMode: Bool = false,
        secureModePrivateKey: String? = nil,
        enableKCPProxy: Bool = false,
        disableKCPInput: Bool = false,
        disableRelayKCP: Bool = false,
        dhcp: Bool = false,
        latencyFirst: Bool = false,
        encryptionAlgorithm: String = "aes-gcm",
        disableEncryption: Bool = false,
        trustedPeerPublicKeys: [String] = [],
        defaultProtocol: String = ""
    ) {
        self.networkName = networkName
        self.networkSecret = networkSecret
        self.instanceName = instanceName
        self.virtualIPv4 = virtualIPv4
        self.virtualIPv6 = virtualIPv6
        self.peers = peers
        self.listeners = listeners
        self.mappedListeners = mappedListeners
        self.advertisedRoutes = advertisedRoutes
        self.exitNodes = exitNodes
        self.enableExitNode = enableExitNode
        self.mtu = mtu
        self.disableP2P = disableP2P
        self.p2pOnly = p2pOnly
        self.disableUDPHolePunching = disableUDPHolePunching
        self.disableTCPHolePunching = disableTCPHolePunching
        self.magicDNS = magicDNS
        self.magicDNSZone = magicDNSZone
        self.stunServers = stunServers
        self.stunServersV6 = stunServersV6
        self.secureMode = secureMode
        self.secureModePrivateKey = secureModePrivateKey
        self.enableKCPProxy = enableKCPProxy
        self.disableKCPInput = disableKCPInput
        self.disableRelayKCP = disableRelayKCP
        self.dhcp = dhcp
        self.latencyFirst = latencyFirst
        self.encryptionAlgorithm = encryptionAlgorithm
        self.disableEncryption = disableEncryption
        self.trustedPeerPublicKeys = trustedPeerPublicKeys
        self.defaultProtocol = defaultProtocol
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
    }

    func validate() throws {
        guard !networkName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
            throw MeshEngineConfigurationError.emptyNetworkName
        }
        guard (576...9000).contains(mtu) else {
            throw MeshEngineConfigurationError.invalidMTU(mtu)
        }
        if !advertisedRoutes.isEmpty {
            for cidr in advertisedRoutes where MeshRouteTable.prefixLength(cidr) == nil {
                throw MeshEngineConfigurationError.invalidAdvertisedRoute(cidr)
            }
        }
        if let virtualIPv6 {
            let parts = virtualIPv6.split(separator: "/", maxSplits: 1).map(String.init)
            var address = in6_addr()
            let hostPart = parts.first ?? ""
            guard hostPart.withCString({ inet_pton(AF_INET6, $0, &address) }) == 1 else {
                throw MeshEngineConfigurationError.invalidVirtualIPv6(virtualIPv6)
            }
            if parts.count == 2 {
                guard let length = Int(parts[1]), (0...128).contains(length) else {
                    throw MeshEngineConfigurationError.invalidVirtualIPv6(virtualIPv6)
                }
            }
        }
    }
}

enum MeshEngineConfigurationError: Error, Equatable {
    case emptyNetworkName
    case invalidMTU(Int)
    case invalidAdvertisedRoute(String)
    case invalidVirtualIPv6(String)
}
