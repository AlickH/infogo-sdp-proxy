import Foundation

/// NAT 类型探测自检。
///
/// 与本机 STUN/NAT 模拟器（`Tools/easytier_stun_sim.py`）配合：
/// 客户端从真实 UDP socket 发 STUN 请求，模拟器扮演多台服务器并按指定
/// NAT 行为决定映射地址和换址响应是否放行，最后断言分类结果。
///
/// 用法：
///   easytier-nat-selftest --servers 127.0.0.1:34780,127.0.0.2:34780,127.0.0.5:34780 \
///       --expect full-cone
@main
struct EasyTierNATSelfTest {
    static func main() async {
        var servers: [TransportEndpoint] = []
        var extraServer: TransportEndpoint?
        var expected = ""
        var args = Array(CommandLine.arguments.dropFirst())
        while !args.isEmpty {
            let arg = args.removeFirst()
            switch arg {
            case "--servers":
                servers = (args.first ?? "").split(separator: ",").compactMap {
                    let parts = $0.split(separator: ":")
                    guard parts.count == 2, let port = UInt16(parts[1]) else { return nil }
                    return TransportEndpoint(
                        scheme: "udp",
                        host: String(parts[0]),
                        port: port
                    )
                }
                if !args.isEmpty { args.removeFirst() }
            case "--extra-server":
                if let value = args.first {
                    let parts = value.split(separator: ":")
                    if parts.count == 2, let port = UInt16(parts[1]) {
                        extraServer = TransportEndpoint(
                            scheme: "udp",
                            host: String(parts[0]),
                            port: port
                        )
                    }
                    args.removeFirst()
                }
            case "--expect":
                expected = args.first ?? ""
                if !args.isEmpty { args.removeFirst() }
            default:
                break
            }
        }

        guard !servers.isEmpty, !expected.isEmpty else {
            print("usage: --servers host:port,... --expect <nat-type>")
            exit(2)
        }

        let socket: UDPSocket
        do {
            socket = try UDPSocket(port: 0, host: "127.0.0.1")
        } catch {
            print("FAIL bind: \(error)")
            exit(1)
        }
        defer { socket.closeSocket() }

        let detector = NATDetector(localPort: socket.localPort)
        let result = await detector.detect(
            socket: socket,
            servers: servers,
            extraServer: extraServer
        )

        let payload: [String: Any] = [
            "type": Int(result.type.rawValue),
            "label": result.type.label,
            "mapped": result.mappedEndpoints.map { "\($0.host):\($0.port)" },
            "public_ips": result.publicIPs,
            "predicted": result.predictedEndpoints.map { "\($0.host):\($0.port)" },
            "observations": result.observations.count,
            "local_ipv4": result.localIPv4 ?? ""
        ]
        if let data = try? JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys]),
           let text = String(data: data, encoding: .utf8) {
            print("RESULT \(text)")
        }
        if result.type.label == expected {
            print("PASS nat-type \(expected)")
            exit(0)
        }
        print("FAIL nat-type expected=\(expected) got=\(result.type.label)")
        exit(1)
    }
}
