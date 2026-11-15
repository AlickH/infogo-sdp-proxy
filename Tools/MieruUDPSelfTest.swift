import Foundation
import Network

/// mieru UDP 自检：mihomo mieru inbound（TCP 传输）+ 本机 UDP echo。
/// 同时回归 TCP 路径，确认新增的 UDP associate 不影响 CONNECT。
@main
struct MieruUDPSelfTest {
    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        let env = ProcessInfo.processInfo.environment
        guard let portText = env["MIERU_PORT"], let port = UInt16(portText),
              let udpText = env["MIERU_UDP_TARGET_PORT"], let udpPort = UInt16(udpText),
              let tcpText = env["MIERU_TCP_TARGET_PORT"], let tcpPort = UInt16(tcpText),
              let user = env["MIERU_USER"], let password = env["MIERU_PASS"] else {
            print("FAIL 缺少 MIERU_PORT / MIERU_UDP_TARGET_PORT / MIERU_TCP_TARGET_PORT / MIERU_USER / MIERU_PASS")
            exit(1)
        }
        let config: [String: String] = [
            "server": "127.0.0.1",
            "port": portText,
            "username": user,
            "password": password,
            "transport": "TCP",
        ]
        guard MieruDialer.supports(config: config, maps: [:]) else {
            print("FAIL mieru supports() 拒绝了配置")
            exit(1)
        }
        let dialer = MieruDialer(name: "mieru-selftest", config: config)

        guard let transport = dialer.udpTransport(host: "127.0.0.1", port: udpPort,
                                                  queue: .global()) else {
            print("FAIL mieru UDP transport 创建失败")
            exit(1)
        }
        for size in [32, 1200, 8192] {
            var payload = Data()
            var seed = UInt8(size & 0xFF)
            for _ in 0..<size {
                payload.append(seed)
                seed = seed &* 13 &+ 5
            }
            if let error = transport.send(payload, host: "127.0.0.1", port: udpPort) {
                print("FAIL mieru UDP \(size)B 发送失败: \(error)")
                exit(1)
            }
            guard let reply = transport.receive() else {
                print("FAIL mieru UDP \(size)B 未收到回显")
                exit(1)
            }
            guard reply.payload == payload else {
                print("FAIL mieru UDP \(size)B 回显不一致（\(reply.payload.count)B）")
                exit(1)
            }
            guard reply.address == "127.0.0.1:\(udpPort)" else {
                print("FAIL mieru UDP 源地址错误: \(reply.address)")
                exit(1)
            }
        }
        transport.close()
        print("PASS mieru UDP 32/1200/8192B 回显一致（packet-over-stream）")

        // TCP 回归：同一条 mieru 实现仍能 CONNECT。
        do {
            let session = try MieruClient.connect(
                MieruClientConfig(server: "127.0.0.1", port: port, username: user,
                                  password: password),
                targetHost: "127.0.0.1", targetPort: tcpPort, timeout: 15)
            var payload = Data()
            for i in 0..<65536 { payload.append(UInt8(i & 0xFF)) }
            try session.writeApp(payload)
            var received = Data()
            while received.count < payload.count {
                guard let part = try session.readApp(max: payload.count - received.count) else {
                    print("FAIL mieru TCP 回归：对端提前关闭")
                    exit(1)
                }
                received.append(part)
            }
            guard received == payload else {
                print("FAIL mieru TCP 回归回显不一致")
                exit(1)
            }
            print("PASS mieru TCP 回归 65536B 回显一致")
        } catch {
            print("FAIL mieru TCP 回归: \(error)")
            exit(1)
        }
        exit(0)
    }
}
