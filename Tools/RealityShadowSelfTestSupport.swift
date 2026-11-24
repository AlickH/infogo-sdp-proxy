import Foundation

/// REALITY / ShadowTLS 在**不含 ObjC++ 实现**的自检探针里的编译替身。
///
/// 这些自检（VMess 传输/UDP、传输选项、ws headers 等）只验证自己的传输层，
/// 不跑 REALITY / ShadowTLS。生产代码（VLESS/VMess/Trojan/AnyTLS）在编译期
/// 需要这些类型；桩住它们只为让探针能编过，运行时一旦真的走进来就明确报错，
/// 不会静默成功。
///
/// 能链接真实实现的脚本不要包含本文件（会与 ObjC 实现重复定义）：
///   - 含 `RealityTLS.mm` + bridging header 的脚本用真实实现；
///   - `Tools/TransportOptsSelfTest/Support.swift` 曾自带一份同样的桩，
///     现已收敛到这里。

/// REALITY 的 TLS 流：真实实现在 ne/Proxy/Reality/RealityTLS.mm。
///
/// 这里把 plain 模式（Restls / ShadowTLS v2v3 用的）也桩掉：自检探针里
/// `ne/Proxy/Core/Restls.swift` 是真实实现（只依赖本类型的 plain hook 签名），
/// 所以签名必须与 `RealityTLS.h` 完全一致；运行时一旦真的走 plain 握手就明确
/// 报错，不会静默成功。
final class RealityTLSStream: @unchecked Sendable {
    var negotiatedALPN: String { "" }
    var serverRandom: Data? { nil }
    var plainHandshakeReceivedBytes: Data? { nil }
    var shadowHandshakeHMACInput: Data? { nil }
    var ready: Bool { false }
    var failureHandler: ((Error) -> Void)?

    /// 签名与 `RealityTLS.h` 的 designated initializer 对齐（shortId/alpn 可空）。
    init(host: String, port: UInt16, sni: String, publicKey: Data,
         shortId: Data?, alpn: [String]?) {}

    /// Restls 用的 plain 模式初始化器（`RealityTLS.h` 的 restls init）。
    init(host: String, port: UInt16, sni: String, alpn: [String],
         skipVerify: Bool,
         restlsSessionId: @escaping (Data, Data) -> Data,
         restlsFirstRecordMask: @escaping (Data) -> Data,
         restlsClientFinished: @escaping (Data) -> Void) {}

    /// JLS 用的 plain 模式初始化器（`RealityTLS.h` 的 jls init）。
    /// 链接真实 JLS.swift 的探针需要这个签名；运行时一旦真的走 JLS 握手就明确报错。
    init(host: String, port: UInt16, sni: String, alpn: [String],
         jlsClientHelloRandom: @escaping (Data) -> Data?,
         jlsServerHelloAuthenticator: @escaping (Data) -> Bool) {}

    /// 通用 TLS 1.3 客户端（`client-fingerprint: chrome`），对应
    /// `RealityTLS.h` 的 `init(host:port:sni:alpn:skipVerify:)`。
    /// 只编译 VLESS/Trojan 拨号器的探针需要这个签名；运行时若真走 chrome
    /// 握手会明确报错（探针不链接 RealityTLS.mm）。
    convenience init(host: String, port: UInt16, sni: String?, alpn: [String]?,
                     skipVerify: Bool) {
        self.init(host: host, port: port, sni: sni, alpn: alpn,
                  skipVerify: skipVerify, profile: "chrome")
    }

    /// 通用指纹（chrome / firefox-120 / safari-16 / …）。
    init(host: String, port: UInt16, sni: String?, alpn: [String]?,
         skipVerify: Bool, profile: String) {}

    func whenReady(_ handler: @escaping @Sendable (Error?) -> Void) {
        handler(DialerError.transport("REALITY/plain TLS 在自检探针里未实现"))
    }

    func sendBytes(_ data: Data, completion: @escaping (Error?) -> Void) {
        completion(DialerError.transport("REALITY/plain TLS 在自检探针里未实现"))
    }

    func receiveMaximumLength(
        _ maximumLength: UInt,
        completion: @escaping (Data?, Bool, Error?) -> Void) {
        completion(nil, false,
                   DialerError.transport("REALITY/plain TLS 在自检探针里未实现"))
    }

    func switchToRawReadAndTakeLeftover() -> Data { Data() }
    func switchToRawWrite() {}
    func decryptServerAppRecord(_ record: Data,
                                innerType: UnsafeMutablePointer<UInt8>?) -> Data? { nil }
    func finishSend() {}
    func cancel() {}
}

/// REALITY 握手完成后的字节流（真实实现在 ne/Proxy/Reality/RealityVision.swift）。
final class RealityTLSProxyStream: ProxyStream, @unchecked Sendable {
    var onFailure: ((Error) -> Void)?

    init(stream: RealityTLSStream, queue: DispatchQueue) {}

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        completion(DialerError.transport("REALITY 在自检探针里未实现"))
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        completion(nil, false, DialerError.transport("REALITY 在自检探针里未实现"))
    }

    func finishSend() {}
    func cancel() {}
}

/// REALITY over 前置 `ProxyStream`（链式拨号；真实实现在
/// ne/Proxy/Reality/RealityVision.swift）。探针不跑链式，桩住只为编译；
/// 运行时真的走进来就明确报错，不会静默成功。
final class RealityOverStream: ProxyStream, @unchecked Sendable {
    let tls: RealityTLSStream
    var onFailure: ((Error) -> Void)?

    static func connect(base: ProxyStream, sni: String, publicKey: Data,
                        shortId: Data?, alpn: [String]?,
                        queue: DispatchQueue,
                        completion: @escaping @Sendable
                        (Result<RealityOverStream, Error>) -> Void) {
        base.cancel()
        completion(.failure(DialerError.transport(
            "REALITY 链式拨号在自检探针里未实现")))
    }

    private init() {
        tls = RealityTLSStream(host: "", port: 0, sni: "", publicKey: Data(),
                               shortId: nil, alpn: nil)
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        completion(DialerError.transport("REALITY 链式拨号在自检探针里未实现"))
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        completion(nil, false,
                   DialerError.transport("REALITY 链式拨号在自检探针里未实现"))
    }

    func finishSend() {}
    func cancel() {}
}

/// vision 层（真实实现在 ne/Proxy/Reality/RealityVision.swift）。
final class RealityVision: ProxyStream, @unchecked Sendable {
    var onFailure: ((Error) -> Void)?

    init(inner: ProxyStream, switcher: RealityTLSStream, uuid: [UInt8],
         queue: DispatchQueue) {}

    func sendPrelude(completion: @escaping (Error?) -> Void) {
        completion(DialerError.transport("REALITY 在自检探针里未实现"))
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        completion(DialerError.transport("REALITY 在自检探针里未实现"))
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        completion(nil, false, DialerError.transport("REALITY 在自检探针里未实现"))
    }

    func finishSend() {}
    func cancel() {}
}

// MARK: - ShadowTLS

/// `shadow-tls-opts` 的解析结果。真实实现见 ne/Proxy/Core/ShadowTLS.swift；
/// 自检探针不链接那支实现（它依赖 RealityTLS.mm 的 plain 模式），这里桩住
/// 只为编译。配置里真的出现 shadow-tls-opts 时返回明确错误，不静默忽略。
struct ShadowTLSClientOptions: Sendable, Equatable {
    let host: String
    let password: String
    let version: Int
    let skipVerify: Bool

    struct Parsed {
        let options: ShadowTLSClientOptions?
        let error: String?
    }

    static func parse(config: [String: String],
                      maps: [String: [String: String]],
                      server: String) -> Parsed {
        guard let opts = maps["shadow-tls-opts"], !opts.isEmpty else {
            if config.bool("shadow-tls") {
                return Parsed(options: nil, error:
                    "shadow-tls 是平铺开关，不支持；请用 shadow-tls-opts"
                    + "（host/password/version=3/skip-cert-verify）")
            }
            return Parsed(options: nil, error: nil)
        }
        return Parsed(options: nil,
                      error: "ShadowTLS 在自检探针里未实现（需要链接 RealityTLS.mm）")
    }
}

/// ShadowTLS 流工厂（真实实现见 ne/Proxy/Core/ShadowTLS.swift）。
enum ShadowTLSStream {
    static func connect(host: String, port: UInt16, sni: String, password: String,
                        version: Int, skipVerify: Bool, queue: DispatchQueue,
                        completion: @escaping @Sendable
                        (Result<ProxyStream, Error>) -> Void) {
        completion(.failure(DialerError.transport(
            "ShadowTLS 在自检探针里未实现（需要链接 RealityTLS.mm）")))
    }
}
