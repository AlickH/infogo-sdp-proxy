import Foundation
import Darwin

/// `VLESSDialer.udpTransportOver` 自检：真实 Xray VLESS TLS 服务端
/// （xudp/mux.cool）+ 裸 TCP base + 本机 UDP echo。
@main
struct VLESSChainUDPTest {
    final class Base: ProxyStream, @unchecked Sendable {
        private let fd: Int32
        private let queue = DispatchQueue(label: "vless.chain.base")
        var onFailure: ((Error) -> Void)?
        init(fd: Int32) { self.fd = fd }
        func send(_ data: Data, completion: @escaping (Error?) -> Void) {
            queue.async {
                let sent = data.withUnsafeBytes { Darwin.send(self.fd, $0.baseAddress, $0.count, 0) }
                completion(sent == data.count ? nil : DialerError.transport("短写"))
            }
        }
        func receive(maximumLength: Int, completion: @escaping (Data?, Bool, Error?) -> Void) {
            DispatchQueue.global().async {
                var buf = [UInt8](repeating: 0, count: maximumLength)
                let n = Darwin.recv(self.fd, &buf, maximumLength, 0)
                if n <= 0 { completion(nil, true, nil) }
                else { completion(Data(buf[0..<n]), false, nil) }
            }
        }
        func finishSend() { shutdown(fd, SHUT_WR) }
        func cancel() { Darwin.close(fd) }
    }

    static func main() {
        guard CommandLine.arguments.count >= 5,
              let serverPort = UInt16(CommandLine.arguments[1]),
              let echoPort = UInt16(CommandLine.arguments[2]) else {
            print("用法: vless-chain-udp <server-port> <echo-port> <uuid> <sni>")
            exit(2)
        }
        let uuid = CommandLine.arguments[3]
        let sni = CommandLine.arguments[4]
        var config: [String: String] = [
            "server": "127.0.0.1", "port": "\(serverPort)",
            "uuid": uuid, "tls": "true", "skip-cert-verify": "true",
            "sni": sni, "xudp": "true", "network": "tcp",
        ]
        if let flow = ProcessInfo.processInfo.environment["VLESS_FLOW"],
           !flow.isEmpty {
            config["flow"] = flow
        }
        var maps: [String: [String: String]] = [:]
        let env = ProcessInfo.processInfo.environment
        if let pub = env["VLESS_REALITY_PUBKEY"], !pub.isEmpty {
            config["sni"] = env["VLESS_REALITY_SNI"] ?? sni
            maps["reality-opts"] = ["public-key": pub,
                                    "short-id": env["VLESS_REALITY_SHORTID"] ?? ""]
        }
        let dialer = VLESSDialer(name: "test", config: config, maps: maps)
        let sock = socket(AF_INET, SOCK_STREAM, 0)
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = serverPort.bigEndian
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr)
        var tv = timeval(tv_sec: 10, tv_usec: 0)
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        let rc = withUnsafePointer(to: &addr) { ptr -> Int32 in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(sock, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard rc == 0 else { print("FAIL connect"); exit(1) }
        let base = Base(fd: sock)
        guard let transport = dialer.udpTransportOver(
            base: base, host: "127.0.0.1", port: echoPort, queue: .global()) else {
            print("FAIL udpTransportOver")
            exit(1)
        }
        defer { transport.close() }
        let payload = Data("hello-vless-chain".utf8)
        if let error = transport.send(payload, host: "127.0.0.1", port: echoPort) {
            print("FAIL send: \(error.localizedDescription)")
            exit(1)
        }
        let sem = DispatchSemaphore(value: 0)
        final class Box: @unchecked Sendable { var reply: Data? }
        let box = Box()
        DispatchQueue.global().async {
            box.reply = transport.receive()?.payload
            sem.signal()
        }
        guard sem.wait(timeout: .now() + 10) == .success, box.reply == payload else {
            print("FAIL echo: \(String(describing: box.reply))")
            exit(1)
        }
        print("PASS vless chain UDP echo \(payload.count)B")
    }
}
