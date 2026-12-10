import Foundation

/// WireGuard 8192 位防重放滑动窗口（对齐 RFC 6479 与 wireguard-go `replay.Filter`：
/// 128 个 64 位块，windowSize=(128-1)*64=8128 位）。
///
/// 相比 `ETWireGuard` 的 64 位窗口，8192 位窗口在高吞吐/深度乱序 UDP 环境下
/// 不会误杀正常到达的包。
struct WGReplayWindow: Sendable {
    private static let blockBitLog: UInt64 = 6        // 64 bits per word
    private static let blockBits: UInt64 = 64
    private static let ringBlocks: Int = 128          // 128 * 64 = 8192 bits (power of 2，与上游一致)
    private static let ringMask: UInt64 = UInt64(ringBlocks - 1)
    private static let windowSize: UInt64 = UInt64(ringBlocks - 1) * blockBits // 8128 bits guaranteed

    private var last: UInt64 = 0
    private var ring: [UInt64] = [UInt64](repeating: 0, count: ringBlocks)
    private var initialized = false

    mutating func reset() {
        last = 0
        initialized = false
        for i in 0..<Self.ringBlocks { ring[i] = 0 }
    }

    /// 校验并登记 counter。返回 true 表示新包放行，false 表示重放或过旧丢弃。
    mutating func accept(_ counter: UInt64) -> Bool {
        // WireGuard 规定 counter >= RejectAfterMessages 时拒绝
        if counter >= WGConstants.rejectAfterMessages {
            return false
        }
        if !initialized {
            initialized = true
            last = counter
            let idx = Int((counter >> Self.blockBitLog) & Self.ringMask)
            ring[idx] = 1 << (counter & (Self.blockBits - 1))
            return true
        }

        let currentBlock = counter >> Self.blockBitLog
        let lastBlock = last >> Self.blockBitLog

        if counter > last {
            let diff = currentBlock - lastBlock
            if diff >= UInt64(Self.ringBlocks) {
                for i in 0..<Self.ringBlocks { ring[i] = 0 }
            } else if diff > 0 {
                for i in 1...diff {
                    let clearIdx = Int((lastBlock &+ i) & Self.ringMask)
                    ring[clearIdx] = 0
                }
            }
            last = counter
            let idx = Int(currentBlock & Self.ringMask)
            ring[idx] |= 1 << (counter & (Self.blockBits - 1))
            return true
        }

        if last - counter > Self.windowSize {
            return false
        }

        let idx = Int(currentBlock & Self.ringMask)
        let bit: UInt64 = 1 << (counter & (Self.blockBits - 1))
        if (ring[idx] & bit) != 0 {
            return false
        }
        ring[idx] |= bit
        return true
    }
}

/// WireGuard 协议常量（严格对齐 wireguard-go `device/constants.go`）。
enum WGConstants {
    static let rekeyAfterMessages: UInt64 = 1 << 60
    static let rejectAfterMessages: UInt64 = UInt64.max - (1 << 13)
    static let rekeyAfterTime: TimeInterval = 120
    static let rekeyAttemptTime: TimeInterval = 90
    static let rekeyTimeout: TimeInterval = 5
    static let rejectAfterTime: TimeInterval = 180
    static let keepaliveTimeout: TimeInterval = 10
    static let cookieRefreshTime: TimeInterval = 120
    static let paddingMultiple = 16

    static let msgInitiation: UInt32 = 1
    static let msgResponse: UInt32 = 2
    static let msgCookieReply: UInt32 = 3
    static let msgTransport: UInt32 = 4

    /// Tailscale 握手重试标记（Type 小端 32 位字段最高位，对齐 tailscale/wireguard-go）。
    static let handshakeRetryMask: UInt32 = 1 << 31
    static let messageTypeMask: UInt32 = ~handshakeRetryMask

    /// NIST FIPS 203 ML-KEM-768 密钥与密文尺寸。
    static let kemEncapsulationKeySize = 1184
    static let kemCiphertextSize = 1088

    static let initiationSize = 148
    static let hybridInitiationSize = initiationSize + kemEncapsulationKeySize + 16 // 1348
    static let responseSize = 92
    static let hybridResponseSize = responseSize + kemCiphertextSize + 16           // 1196
    static let cookieReplySize = 64
    static let transportHeaderSize = 16
    static let minTransportSize = transportHeaderSize + 16 // empty keepalive + poly1305 tag
}
