import Foundation
import FlameShared

/// SDP 登录 token 的续期。
///
/// ## 为什么必须在 NE
///
/// 续期只是「带旧 token 发两个 HTTP 请求，把新 token 写回」——不需要登录
/// 能力，也不需要 UI。它落在主 App 的后果是：主 App 一退出就不再续期，
/// token 到期后 SDP 节点全部失效，而隧道本身还在跑。这正是
/// docs/ARCHITECTURE.md 里「常驻逻辑必须在 NE」要避免的情况。
///
/// 主 App 保留登录与界面状态显示，但不再负责续期。
///
/// ## 出站不会回环
///
/// NE 进程在隧道之外，自身出站天然绕过自己的 TUN（与 LocalProxyServer
/// 的直连同一个道理），所以这里可以放心用普通 NWConnection。
final class TokenRefresher: @unchecked Sendable {
    static let shared = TokenRefresher()

    /// 与主 App 的会话检查同频：60 秒。
    ///
    /// 更快没有意义——服务端的 netStatus 本身按分钟粒度返回状态；更慢则有
    /// 可能在新 token 生效窗口之后才发现旧 token 失效。
    private static let interval: TimeInterval = 60

    private init() {}

    // MARK: - 调度

    /// 把周期续期交给共享调度器（注册幂等，重复调用不会产生双份 timer）。
    ///
    /// 参数保持改造前的值：首次延迟 5 秒，之后每 60 秒一次。
    func schedule(on scheduler: RefresherScheduler) {
        scheduler.register(name: "token", tag: "token", label: "续期",
                           interval: Self.interval, firstDelay: 5) { [weak self] in
            self?.tick()
        }
    }

    // MARK: - 续期

    private func tick() {
        Task {
            do {
                try await refreshOnce()
            } catch {
                // 服务端经常以 HTTP 428 + {"errcode":"21120055"} 返回过期，属于明确的 token 失效。
                let desc = String(describing: error)
                if desc.contains("21120055") {
                    SharedToken.markExpired(reason: "21120055")
                    Diag.log("token", "服务端判定 token 失效（HTTP/21120055），需要重新登录")
                } else {
                    // 普通网络抖动不清空 token，下一次 tick 会重试。
                    Diag.log("token", "续期失败：\(error.localizedDescription)")
                }
            }
        }
    }

    /// 读主 App 写的登录配置（sdp-config.json，扁平蛇形键）。
    private static func readLoginConfig() -> [String: String] {
        guard let path = SharedStore.fileURL("sdp-config.json")?.path,
              let data = FileManager.default.contents(atPath: path),
              let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else { return [:] }
        var out: [String: String] = [:]
        for (k, v) in obj {
            if let s = v as? String, !s.isEmpty { out[k] = s }
        }
        return out
    }

    /// 执行一次续期。可被主 App 之外的其他地方主动调用（如测试）。
    func refreshOnce() async throws {
        // ne-config.json 的 sdp 段只有 token / gateways / serverName 这些
        // 数据面需要的字段；serverBase 与 deviceId 是登录配置，在
        // sdp-config.json 里（主 App 写的扁平结构，键名蛇形）。
        guard let neCfg = SharedStore.readConfig(),
              let sdp = neCfg["sdp"] as? [String: Any] else {
            throw RefresherError.noSDPConfig
        }
        let login = Self.readLoginConfig()
        let serverBase = login["server_base"] ?? (sdp["serverBase"] as? String) ?? ""
        let deviceID = login["device_id"] ?? (sdp["deviceID"] as? String) ?? ""
        // token 以共享文件为准：主 App 登录后写这里，续期结果也写回这里。
        let token = SharedToken.read() ?? (sdp["token"] as? String) ?? ""
        guard !serverBase.isEmpty, !deviceID.isEmpty, !token.isEmpty else {
            throw RefresherError.incompleteConfig
        }

        let api = SDPApiClient(base: serverBase, token: token)

        // 1) netStatus：服务端可能顺带下发新 token
        let status = try await api.call(
            method: "POST",
            path: "/access/1.0/linux/json/device/netStatus",
            params: ["deviceId": deviceID])

        var latest = token
        if status.errCode == "0", let d = status.data as? [String: Any] {
            if let newToken = d["Token"] as? String, !newToken.isEmpty, newToken != token {
                latest = newToken
                SharedToken.write(newToken)
                Diag.log("token", "已续期")
            }
        }

        // 2) 用资源接口验证 token 是否被服务端接受。
        //    21120055 是服务端表达「token 无效」的错误码（与主 App 一致）。
        let probe = SDPApiClient(base: serverBase, token: latest)
        let res = try await probe.call(
            method: "POST",
            path: "/access/1.0/linux/json/ztpResource/list",
            params: ["deviceid": deviceID, "listType": "0", "queryStr": ""])

        if res.errCode == "21120055" {
            SharedToken.markExpired(reason: "21120055")
            Diag.log("token", "服务端判定 token 失效，需要重新登录")
            throw RefresherError.tokenExpired
        }
        // 只有服务端明确接受 token 才清除过期标记；500 等临时错误若也清除，
        // 会把之前 21120055 判定的失效状态抹掉，后续请求带着无效 token 继续跑。
        guard res.errCode == "0" else {
            Diag.log("token", "检查失败 errCode=\(res.errCode)，保留现有过期状态")
            return
        }
        SharedToken.clearExpired()
        Diag.log("token", "检查正常")
    }
}

enum RefresherError: LocalizedError {
    case noSDPConfig
    case incompleteConfig
    case tokenExpired

    var errorDescription: String? {
        switch self {
        case .noSDPConfig: return "配置里没有 sdp 段"
        case .incompleteConfig: return "serverBase / deviceID / token 不全"
        case .tokenExpired: return "token 已失效"
        }
    }
}
