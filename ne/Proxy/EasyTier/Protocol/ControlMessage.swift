import Foundation

/// 控制面消息。
///
/// 握手与路由是明文（对端此时还没有会话密钥）；打洞候选和打洞探测
/// **必须**用会话密钥 AEAD 加密：它们要经过中继，中继不能伪造候选，
/// 否则可以把两个 peer 的流量引到自己这里。
enum ControlMessage: Equatable {
    case hello(Hello)
    case sessionOffer(Data)
    case sessionAnswer(Data)
    case routeUpdate(Data)
    case peerPing(UInt64)
    case peerPong(UInt64)
    case punch(Data)
    case punchCandidates(Data)

    struct Hello: Equatable {
        /// bit0 = 公共服务器（可做中继），bit1 = 愿意转发数据
        static let publicServerFlag: UInt16 = 1 << 0
        static let relayAvailableFlag: UInt16 = 1 << 1

        var hostname: String
        var virtualIPv4: String?
        var virtualIPv6: String?
        var publicKey: Data
        var version: String
        var flags: UInt16
        var natType: UInt8

        init(
            hostname: String,
            virtualIPv4: String?,
            virtualIPv6: String?,
            publicKey: Data,
            version: String,
            flags: UInt16 = 0,
            natType: UInt8 = 0
        ) {
            self.hostname = hostname
            self.virtualIPv4 = virtualIPv4
            self.virtualIPv6 = virtualIPv6
            self.publicKey = publicKey
            self.version = version
            self.flags = flags
            self.natType = natType
        }

        var isPublicServer: Bool { flags & Self.publicServerFlag != 0 }
        var relayAvailable: Bool { flags & Self.relayAvailableFlag != 0 }
    }
}
