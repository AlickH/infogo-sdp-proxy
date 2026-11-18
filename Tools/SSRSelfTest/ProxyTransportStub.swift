// SSR UDP 自检用的 ProxyTransport 最小替身。
//
// 为什么不用真的 ne/Proxy/Core/ProxyTransport.swift：SSR 的 UDP 数据报直接走
// `NWConnection(using: .udp)`，完全不经过 ProxyTransport；而真身现在牵着
// BoringTLS（mTLS / ECH / pinning）一整套 ObjC++ / BoringSSL，为一个 UDP 探针
// 把这条编译链拖进来没有必要。SSRDialer 的 TCP 拨号路径由
// scripts/run-ssr-auth-selftest.sh 用真实 ProxyTransport 覆盖。
//
// 这个文件只被 scripts/run-ssr-udp-selftest.sh 编译，不进 App/NE target。

import Foundation
import Network

/// 只占位：SSRDialer 的 `connect()` 以 `tls: nil` 调用 ProxyTransport，
/// 替身必须认得这个类型。
struct ProxyTLS {}

enum ProxyTransport {
    static func connect(server: String, port: UInt16, tls: ProxyTLS?,
                        queue: DispatchQueue,
                        completion: @escaping @Sendable (Result<NWConnection, Error>) -> Void) {
        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        let connection = NWConnection(
            host: NWEndpoint.Host(server),
            port: NWEndpoint.Port(rawValue: port)!,
            using: NWParameters(tls: nil, tcp: tcp))
        let once = OnceCallback(completion)
        connection.stateUpdateHandler = { state in
            switch state {
            case .ready:
                once.call(.success(connection))
            case .failed(let error):
                once.call(.failure(DialerError.transport("\(error)")))
            case .cancelled:
                once.call(.failure(DialerError.transport("连接被取消")))
            default:
                break
            }
        }
        connection.start(queue: queue)
    }
}

private final class OnceCallback: @unchecked Sendable {
    private let lock = NSLock()
    private var completion: (@Sendable (Result<NWConnection, Error>) -> Void)?

    init(_ completion: @escaping @Sendable (Result<NWConnection, Error>) -> Void) {
        self.completion = completion
    }

    func call(_ result: Result<NWConnection, Error>) {
        lock.lock()
        let callback = completion
        completion = nil
        lock.unlock()
        callback?(result)
    }
}
