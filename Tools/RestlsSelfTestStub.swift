import Foundation

/// Restls 类型在**不含真实 Restls.swift / RealityTLS.mm** 的自检探针里的编译替身。
///
/// VMessDialer 编译期需要 `RestlsClientOptions` / `RestlsStream`；那些只验证
/// 传输/UDP/HTTP obfs 的探针不链接 RESTLS 的真实实现（它依赖 RealityTLS.mm 的
/// plain 模式），用本文件桩住。配置里真的出现 `restls-opts` 时桩返回明确错误，
/// 不会静默按普通 TLS 连接，也不会假装支持。
///
/// 链接了 `ne/Proxy/Core/Restls.swift` 的探针**不要**包含本文件（类型重复定义）。

// MARK: - Restls

/// `restls-opts` 的解析结果。真实实现见 ne/Proxy/Core/Restls.swift（依赖
/// RealityTLS.mm 的 plain 模式三个 Restls hook）；自检探针不链接那支实现，
/// 这里桩住只为编译。配置里真的出现 restls-opts 时返回明确错误，不静默忽略。
struct RestlsClientOptions: Sendable, Equatable {
    let password: String
    let versionHint: String
    let scriptText: String

    struct Parsed {
        let options: RestlsClientOptions?
        let error: String?
    }

    static func parse(config: [String: String],
                      maps: [String: [String: String]],
                      server: String = "") -> Parsed {
        guard let opts = maps["restls-opts"], !opts.isEmpty else {
            if config.bool("restls") {
                return Parsed(options: nil, error:
                    "restls 是平铺开关，不支持；请用 restls-opts"
                    + "（password/version-hint/restls-script）")
            }
            return Parsed(options: nil, error: nil)
        }
        return Parsed(options: nil,
                      error: "Restls 在自检探针里未实现（需要链接 RealityTLS.mm）")
    }
}

/// Restls 流（真实实现见 ne/Proxy/Core/Restls.swift）。
final class RestlsStream: ProxyStream, @unchecked Sendable {
    var onFailure: ((Error) -> Void)?

    init(host: String, port: UInt16, sni: String, options: RestlsClientOptions,
         alpn: [String], skipVerify: Bool, queue: DispatchQueue,
         completion: @escaping @Sendable (Result<RestlsStream, Error>) -> Void) {
        completion(.failure(DialerError.transport(
            "Restls 在自检探针里未实现（需要链接 RealityTLS.mm）")))
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        completion(DialerError.transport("Restls 在自检探针里未实现"))
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        completion(nil, false, DialerError.transport("Restls 在自检探针里未实现"))
    }

    func finishSend() {}
    func cancel() {}
}
