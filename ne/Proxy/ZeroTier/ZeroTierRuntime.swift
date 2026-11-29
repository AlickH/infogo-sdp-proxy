import Foundation
import Tsbridge

/// ZeroTier 引擎的 Swift 封装。
///
/// 底层是 MPL-2.0 的 `github.com/metacubex/zerotier-go`（纯 Go 的 ZeroTier One
/// 节点引擎），并入 `Tsbridge.framework` 链接进扩展。数据面只搬裸 IP 包：
///
///   - `readOutboundPacket`（阻塞）→ NE 的 `packetFlow.writePackets`
///   - `deliverInboundPacket` ← NE 的 `packetFlow.readPackets`
///
/// ZeroTier 的虚拟网络是 L2；Go 侧的 `iplink` 已经处理 ARP/NDP，并把它适配成
/// 三层 IP 包，所以这里不需要再实现任何协议细节。
final class ZeroTierRuntime: ZeroTierTransport {
    private let lock = NSLock()
    private let startQueue = DispatchQueue(label: "zerotier.start")
    private var running = false
    private var generation: UInt64 = 0
    private var packetHandler: ((Data) -> Void)?

    /// 启动节点并加入网络。`configuration` 字段见 ztbridge.Start：
    /// network / stateDir / identitySecret / planetPath / primaryPort /
    /// tcpFallback / tcpFallbackRelay。
    func start(configuration: [String: Any],
               packetHandler: @escaping (Data) -> Void,
               completion: @escaping (Error?) -> Void) {
        guard JSONSerialization.isValidJSONObject(configuration),
              let data = try? JSONSerialization.data(withJSONObject: configuration),
              let json = String(data: data, encoding: .utf8) else {
            completion(ZeroTierError.invalidConfiguration)
            return
        }
        lock.lock()
        generation &+= 1
        let gen = generation
        self.packetHandler = packetHandler
        lock.unlock()

        startQueue.async {
            self.lock.lock()
            let stillValidBeforeStart = (self.generation == gen)
            self.lock.unlock()
            guard stillValidBeforeStart else {
                completion(ZeroTierError.notRunning)
                return
            }

            var error: NSError?
            if TsbridgeZerotierStart(json, &error) {
                self.lock.lock()
                let stillValid = (self.generation == gen)
                if stillValid {
                    self.running = true
                }
                self.lock.unlock()
                if !stillValid {
                    var stopErr: NSError?
                    _ = TsbridgeZerotierStop(&stopErr)
                    completion(ZeroTierError.notRunning)
                    return
                }
                self.startPump(generation: gen)
                completion(nil)
            } else {
                completion(error ?? ZeroTierError.startFailed)
            }
        }
    }

    /// 本机 → ZeroTier 的裸 IP 包。
    func deliverInboundPacket(_ packet: Data) -> Error? {
        var error: NSError?
        if TsbridgeZerotierDeliverInboundPacket(packet, &error) {
            return nil
        }
        return error ?? ZeroTierError.notRunning
    }

    /// 运行时状态 JSON（network / assigned / routes / mtu / peers / online）。
    func statusJSON() -> Data? {
        TsbridgeZerotierStatus().data(using: .utf8)
    }

    func stop() {
        lock.lock()
        generation &+= 1
        running = false
        lock.unlock()
        var error: NSError?
        _ = TsbridgeZerotierStop(&error)
    }

    private func startPump(generation gen: UInt64) {
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            while let self {
                self.lock.lock()
                let alive = self.running && self.generation == gen
                self.lock.unlock()
                if !alive { break }
                guard let packet = TsbridgeZerotierReadOutboundPacket() as Data? else { break }
                self.lock.lock()
                let stillAlive = self.running && self.generation == gen
                let handler = stillAlive ? self.packetHandler : nil
                self.lock.unlock()
                if !stillAlive { break }
                handler?(packet)
            }
        }
    }
}

enum ZeroTierError: LocalizedError {
    case invalidConfiguration
    case startFailed
    case notRunning

    var errorDescription: String? {
        switch self {
        case .invalidConfiguration: return "ZeroTier 配置不是合法的 JSON"
        case .startFailed: return "ZeroTier 启动失败"
        case .notRunning: return "ZeroTier 没有运行"
        }
    }
}


extension ZeroTierEngine {
    /// 生产环境的默认构造：注入真实的 Go 桥。
    convenience init(name: String) {
        self.init(name: name, transport: ZeroTierRuntime())
    }
}
