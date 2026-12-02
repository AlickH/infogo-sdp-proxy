import Foundation

/// 把原生 WireGuard 设备的共享 `WGNetstack` 暴露为流式拨号器（替代 gVisor netstack）。
final class WGStreamDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { [] }
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool { false }

    let name: String
    private let handle: Int32
    private let localAddress: String
    private let dnsServers: [String]
    private let mtu: Int

    init(name: String, handle: Int32, localAddress: String,
         dnsServers: [String], mtu: Int) {
        self.name = name
        self.handle = handle
        self.localAddress = localAddress
        self.dnsServers = dnsServers
        self.mtu = mtu
    }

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
        guard !localAddress.isEmpty else {
            finish(.failure(DialerError.badConfig("WG 节点没有可用的隧道地址，无法建立 netstack")))
            return
        }
        let stack: WGNetstack
        do {
            stack = try WGDeviceRegistry.shared.ensureNetstack(
                handle: handle,
                localAddress: localAddress,
                dnsServers: dnsServers,
                mtu: mtu
            )
        } catch {
            finish(.failure(DialerError.transport(error.localizedDescription)))
            return
        }
        stack.dialTCP(host: host, port: port) { result in
            switch result {
            case .success(let conn):
                finish(.success(WGStream(connection: conn)))
            case .failure(let err):
                finish(.failure(DialerError.transport(err.localizedDescription)))
            }
        }
    }
}
