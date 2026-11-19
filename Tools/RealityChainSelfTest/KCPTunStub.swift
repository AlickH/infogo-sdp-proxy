import Foundation

/// kcptun（`plugin: kcptun`）在 REALITY 链式自检里的编译替身。
///
/// `ShadowsocksDialer` 编译期需要 kcptun 客户端的类型，但 kcptun 路径会牵出
/// EasyTier/ETKCP 等与本自检无关的模块。本自检的前置 SS inbound 不配
/// `plugin: kcptun`，所以这里给最小桩：`isEnabled` 恒 false（kcptun 分支永不
/// 进入），真实实现见 ne/Proxy/KCPTun/。
struct KCPTunOptions {
    static func isEnabled(config: [String: String]) -> Bool { false }
    static func isExplicit(config: [String: String]) -> Bool { false }
    static func supportsSubscription(config: [String: String],
                                     maps: [String: [String: String]]) -> Bool {
        false
    }
    static func from(config: [String: String],
                     maps: [String: [String: String]]) throws -> KCPTunOptions {
        throw DialerError.badConfig("kcptun 在 REALITY 链式自检里是编译桩")
    }
}

final class KCPTunStream: ProxyStream, @unchecked Sendable {
    var onFailure: ((Error) -> Void)?

    init(options: KCPTunOptions, queue: DispatchQueue) {}

    func start(_ completion: @escaping (Error?) -> Void) {
        completion(DialerError.badConfig("kcptun 在 REALITY 链式自检里是编译桩"))
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        completion(DialerError.badConfig("kcptun 在 REALITY 链式自检里是编译桩"))
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        completion(nil, false,
                   DialerError.badConfig("kcptun 在 REALITY 链式自检里是编译桩"))
    }

    func finishSend() {}
    func cancel() {}
}
