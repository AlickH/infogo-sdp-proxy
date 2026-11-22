import Foundation
import Tsbridge

/// 验证 Swift 侧的 WG netstack 桥与 ProxyStream 适配：
/// 在真实 WG 服务端上建共享 device、拨 UDP，再用 `WGStream` 收发 echo。
///
/// 生产拨号是 TCP；这里用 UDP 是因为自检服务端（wg-selftest-server）只回显
/// UDP/ICMP。Swift↔Go 的 Read/Write/Close 适配与 TCP 完全相同。
@main
struct WGStreamSelfTest {
    private static var passed = 0
    private static var failed = 0

    private static func check(_ name: String, _ ok: Bool,
                              _ detail: @autoclosure () -> String = "") {
        if ok {
            passed += 1
            print("  PASS  \(name)")
        } else {
            failed += 1
            let extra = detail()
            print("  FAIL  \(name)\(extra.isEmpty ? "" : "：\(extra)")")
        }
    }

    static func main() {
        var args = CommandLine.arguments.dropFirst()
        var values: [String: String] = [:]
        while let key = args.popFirst() {
            guard key.hasPrefix("--"), let value = args.popFirst() else { continue }
            values[String(key.dropFirst(2))] = value
        }
        guard let privateKey = values["private-key"],
              let peerKey = values["peer-public-key"],
              let endpoint = values["endpoint"],
              let local = values["local"],
              let target = values["target"] else {
            print("用法: wg-stream-selftest --private-key .. --peer-public-key .. --endpoint .. --local .. --target host:port")
            exit(2)
        }
        let parts = target.split(separator: ":")
        guard parts.count == 2, let port = Int32(parts[1]) else {
            print("FAIL target")
            exit(2)
        }

        func hexKey(_ b64: String) -> String? {
            guard let data = Data(base64Encoded: b64), data.count == 32 else { return nil }
            return data.map { String(format: "%02x", $0) }.joined()
        }
        guard let priv = hexKey(privateKey), let pub = hexKey(peerKey) else {
            print("FAIL 密钥不是 32 字节 base64")
            exit(1)
        }

        let handle = TsbridgeWgNewDevice()
        let uapi = """
        private_key=\(priv)
        public_key=\(pub)
        endpoint=\(endpoint)
        persistent_keepalive_interval=1
        replace_allowed_ips=true
        allowed_ip=10.66.0.0/24
        """
        var nsError: NSError?
        guard TsbridgeWgStartOn(handle, uapi, &nsError) else {
            print("FAIL WgStartOn: \(nsError?.localizedDescription ?? "?")")
            exit(1)
        }
        check("WG 设备启动", true)

        guard TsbridgeWgDialSetup(handle, local, "", 1420, &nsError) else {
            print("FAIL WgDialSetup: \(nsError?.localizedDescription ?? "?")")
            exit(1)
        }
        check("netstack 初始化", true)

        var connection: Int64 = 0
        guard TsbridgeWgDialUDP(handle, String(parts[0]), port, &connection, &nsError) else {
            print("FAIL WgDialUDP: \(nsError?.localizedDescription ?? "?")")
            exit(1)
        }
        check("WgDialUDP 成功", connection > 0)

        let stream = WGStream(connection: connection)
        let payload = Data("hello-swift-wg-stream".utf8)
        let sem = DispatchSemaphore(value: 0)
        var reply: Data?
        var sendError: Error?
        stream.send(payload) { error in
            sendError = error
            guard error == nil else { sem.signal(); return }
            stream.receive(maximumLength: 256) { data, _, _ in
                reply = data
                sem.signal()
            }
        }
        let done = sem.wait(timeout: .now() + 10) == .success
        check("send/receive 完成", done)
        check("send 无错误", sendError == nil,
              sendError?.localizedDescription ?? "")
        check("echo 内容一致", reply == payload,
              "\(String(describing: reply.map { String(data: $0, encoding: .utf8) }))")

        stream.cancel()
        _ = TsbridgeWgStopOn(handle, &nsError)
        print("  \(passed) passed, \(failed) failed")
        if failed > 0 { exit(1) }
    }
}
