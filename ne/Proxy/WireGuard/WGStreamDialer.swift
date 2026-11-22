import Foundation
import Tsbridge

/// 把 WireGuard 的共享 netstack 当成流式拨号器。
///
/// Go 侧的 `WgDialTCP` 用的是同一台 WG device 上挂的 gVisor netstack
/// （见 tsbridge/wgdial.go）；这里只做 ProxyStream 适配与懒初始化。
///
/// 它不是「一个代理协议」：不参与 `DialerRegistry.byType` 的注册，只由
/// `MergedProvider` 在 WG 引擎建好后按节点名注册成自定义 dialer。这样
/// LocalProxyServer / MITM / dialer-proxy 链都能按名字找到它，而 TUN 路径
/// 仍然把包交给 WG 引擎。
final class WGStreamDialer: ProxyDialer, @unchecked Sendable {
    /// 不是按类型注册的协议。
    static var types: [String] { [] }
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool { false }

    let name: String
    private let handle: Int32
    private let localAddress: String
    private let dnsServers: [String]
    private let mtu: Int
    private let lock = NSLock()
    private var ready = false

    init(name: String, handle: Int32, localAddress: String,
         dnsServers: [String], mtu: Int) {
        self.name = name
        self.handle = handle
        self.localAddress = localAddress
        self.dnsServers = dnsServers
        self.mtu = mtu
    }

    /// ProxyDialer 要求；自定义注册不会走这条路径。
    required init(name: String, config: [String: String],
                  maps: [String: [String: String]]) {
        self.name = name
        self.handle = 0
        self.localAddress = ""
        self.dnsServers = []
        self.mtu = 1420
    }

    var upstreamServer: (host: String, port: UInt16)? { nil }

    func connect(host: String, port: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        let finish: @Sendable (Result<ProxyStream, Error>) -> Void = { result in
            queue.async { completion(result) }
        }
        do {
            try ensureReady()
        } catch {
            finish(.failure(error)); return
        }
        DispatchQueue.global(qos: .userInitiated).async { [handle] in
            var connection: Int64 = 0
            var nsError: NSError?
            let ok = TsbridgeWgDialTCP(handle, host, Int32(port), &connection, &nsError)
            guard ok else {
                let message = nsError?.localizedDescription ?? "WG netstack 拨号失败"
                finish(.failure(DialerError.transport(message)))
                return
            }
            finish(.success(WGStream(connection: connection)))
        }
    }

    private func ensureReady() throws {
        lock.lock(); defer { lock.unlock() }
        guard !ready else { return }
        guard !localAddress.isEmpty else {
            throw DialerError.badConfig("WG 节点没有可用的隧道地址，无法建立 netstack")
        }
        var nsError: NSError?
        let ok = TsbridgeWgDialSetup(handle, localAddress,
                                     dnsServers.joined(separator: ","),
                                     Int32(mtu), &nsError)
        guard ok else {
            throw DialerError.transport(nsError?.localizedDescription
                                        ?? "WG netstack 初始化失败")
        }
        ready = true
    }
}
