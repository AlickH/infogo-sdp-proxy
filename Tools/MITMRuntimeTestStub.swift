// MITMRuntime 的最小桩：不跑 MITM 的探针只需要类型与成员存在。
//
// 这些探针链接 MergedProvider/LocalProxyServer，后者引用 MITM 运行时；
// 真正的 MITM 依赖 BoringSSL/HTTP/抓包一整片，这里用惰性桩避免把
// 无关依赖拖进探针。桩永远返回「未启用/不拦截」。
import Foundation

struct ConfigIssue: CustomStringConvertible {
    let description: String
    init(_ description: String) { self.description = description }
}

final class MITMRuntime {
    struct HostList {
        func shouldIntercept(host: String, port: UInt16) -> Bool { false }
        func shouldInterceptAnyPort(host: String) -> Bool { false }
    }

    struct Settings {
        var enabled = false
        var hostList = HostList()
        var hostname: [String] = []
        var autoQUICBlock = false
    }

    enum Decision {
        case intercept
        case passthrough(String)
    }

    final class TransactionStore {
        var totalCount: Int { 0 }
    }

    let mitm = Settings()
    let hostList = HostList()
    let transactions = TransactionStore()
    var caCertificatePath: String? { nil }
    let issues: [ConfigIssue] = []
    var isActive: Bool { false }
    var captureSessionDirectory: URL?
    var activeCaptureSession: String? { nil }

    init(cfg: [String: Any], ruleLines: [String], sessionsRoot: URL?,
         caDirectory: URL? = nil, skipUpstreamVerify: Bool = false,
         log: @escaping @Sendable (String) -> Void) {
        _ = (cfg, ruleLines, sessionsRoot, caDirectory, skipUpstreamVerify, log)
    }

    func startCaptureSession() -> String? { nil }
    func stopCaptureSession() {}
    func shouldIntercept(host: String, port: UInt16) -> Bool { false }
    func decideInterception(clientFD: Int32, host: String, port: UInt16) -> Decision {
        .passthrough("test stub")
    }
    func intercept(clientFD: Int32, host: String, port: UInt16,
                   dialUpstream: @escaping @Sendable (String, UInt16, String?)
                       async throws -> ProxyStream) async -> Bool { false }
}
