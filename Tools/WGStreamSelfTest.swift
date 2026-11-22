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

    /// 一次 receive；返回 (数据, 是否 EOF, 错误)。
    private static func receiveOnce(_ stream: WGStream, max: Int)
        -> (Data?, Bool, Error?) {
        let sem = DispatchSemaphore(value: 0)
        var data: Data?
        var done = false
        var failure: Error?
        stream.receive(maximumLength: max) { d, eof, error in
            data = d
            done = eof
            failure = error
            sem.signal()
        }
        guard sem.wait(timeout: .now() + 10) == .success else {
            return (nil, false, DialerError.transport("receive 超时"))
        }
        return (data, done, failure)
    }

    /// 一次 send → 读满 payload 的往返（TCP 是字节流，一次 Read 可能只返回一段）。
    private static func roundTrip(_ stream: WGStream,
                                  _ payload: Data) -> (Data?, Error?) {
        let sem = DispatchSemaphore(value: 0)
        var sendError: Error?
        stream.send(payload) { error in
            sendError = error
            sem.signal()
        }
        if sem.wait(timeout: .now() + 10) != .success {
            return (nil, DialerError.transport("send 超时"))
        }
        if let sendError { return (nil, sendError) }
        var reply = Data()
        while reply.count < payload.count {
            let (chunk, eof, error) = receiveOnce(stream, max: 65536)
            if let error { return (reply.isEmpty ? nil : reply, error) }
            guard let chunk, !chunk.isEmpty else {
                _ = eof
                break
            }
            reply.append(chunk)
        }
        return (reply, nil)
    }

    static func main() {
        var args = CommandLine.arguments.dropFirst()
        var values: [String: String] = [:]
        while let key = args.popFirst() {
            guard key.hasPrefix("--"), let value = args.popFirst() else { continue }
            values[String(key.dropFirst(2))] = value
        }
        let listenPort = Int(values["listen-port"] ?? "0") ?? 0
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
        let proto = values["protocol"] ?? "udp"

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
        listen_port=\(listenPort)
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
        if proto == "tcp" {
            guard TsbridgeWgDialTCP(handle, String(parts[0]), port, &connection, &nsError) else {
                print("FAIL WgDialTCP: \(nsError?.localizedDescription ?? "?")")
                exit(1)
            }
            check("WgDialTCP 成功", connection > 0)
        } else {
            guard TsbridgeWgDialUDP(handle, String(parts[0]), port, &connection, &nsError) else {
                print("FAIL WgDialUDP: \(nsError?.localizedDescription ?? "?")")
                exit(1)
            }
            check("WgDialUDP 成功", connection > 0)
        }

        let stream = WGStream(connection: connection)
        let sizes: [Int] = proto == "tcp" ? [64, 1200, 8192] : [21]
        for size in sizes {
            let payload = Data((0..<size).map { UInt8($0 % 251) })
            let (reply, error) = roundTrip(stream, payload)
            check("\(proto) \(size)B echo 一致", reply == payload,
                  "\(error?.localizedDescription ?? "len=\(reply?.count ?? -1)")")
        }

        if proto == "tcp" {
            stream.finishSend()
            var sawEOF = false
            for _ in 0..<8 {
                let (data, done, error) = receiveOnce(stream, max: 1024)
                if error != nil { break }
                if done || (data == nil) { sawEOF = true; break }
            }
            check("TCP 半关闭后读到 EOF", sawEOF)
        }

        stream.cancel()
        _ = TsbridgeWgStopOn(handle, &nsError)
        print("  \(passed) passed, \(failed) failed")
        if failed > 0 { exit(1) }
    }
}
