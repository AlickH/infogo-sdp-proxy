// MITMRuntime 的最小桩：本地代理测试不跑 MITM，只需要类型存在。
import Foundation

final class MITMRuntime {
    enum Decision {
        case passthrough(String)
    }
    func shouldIntercept(host: String, port: UInt16) -> Bool { false }
    func decideInterception(clientFD: Int32, host: String, port: UInt16) -> Decision {
        .passthrough("test stub")
    }
    func intercept(clientFD: Int32, host: String, port: UInt16,
                   dialUpstream: @escaping (String, UInt16, String?) async throws -> ProxyStream)
        async -> Bool { false }
}
