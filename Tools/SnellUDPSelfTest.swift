import Foundation
import Network

/// Snell UDP-over-TCP（CommandUDP）自检：真实 open-snell 服务端 + 本机 UDP echo。
@main
struct SnellUDPSelfTest {
    static func main() async {
        setvbuf(stdout, nil, _IONBF, 0)
        let env = ProcessInfo.processInfo.environment
        guard let port = env["SNELL_PORT"], let psk = env["SNELL_PSK"] else {
            print("FAIL 缺少 SNELL_PORT / SNELL_PSK"); exit(1)
        }
        let version = env["SNELL_VERSION"] ?? "3"
        let targetPort = env["SNELL_UDP_TARGET_PORT"] ?? "19999"
        let config: [String: String] = [
            "server": "127.0.0.1", "port": port, "psk": psk, "version": version,
        ]
        let dialer = SnellDialer(name: "snell-udp", config: config)
        guard let transport = dialer.udpTransport(host: "127.0.0.1",
                                                  port: UInt16(targetPort) ?? 19999,
                                                  queue: .global()) else {
            print("FAIL v\(version) 无法创建 UDP transport"); exit(1)
        }
        for size in [32, 1200, 8192] {
            var payload = Data()
            while payload.count < size { payload.append(UInt8(payload.count & 0xff)) }
            if let error = transport.send(payload, host: "127.0.0.1",
                                          port: UInt16(targetPort) ?? 19999) {
                print("FAIL v\(version) send: \(error)"); exit(1)
            }
            // 阻塞读；脚本用 timeout 兜底，避免把阻塞调用塞进 TaskGroup 后
            // 等待一个不会响应取消的任务。
            guard let reply = transport.receive() else {
                print("FAIL v\(version) receive 返回空"); exit(1)
            }
            if reply.payload != payload {
                print("FAIL v\(version) \(size)B 回显不一致：\(reply.payload.count) 字节")
                exit(1)
            }
        }
        transport.close()
        print("PASS snell v\(version) UDP-over-TCP 32/1200/8192B 回显一致")
        exit(0)
    }
}
