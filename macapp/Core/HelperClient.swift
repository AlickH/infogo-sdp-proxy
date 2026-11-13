import Foundation

/// UI 侧的 helper 客户端。
///
/// UI **不持有 NETunnelProviderManager**：那会让每次启动都去附着配置，
/// 系统据此重建扩展会话。这里只通过 Unix socket 查询状态 / 下发命令。
final class HelperClient: @unchecked Sendable {
    static let shared = HelperClient()
    private init() {}

    func send(_ req: HelperProtocol.Request, timeout: TimeInterval = 3) -> HelperProtocol.Response? {
        // 客户端可能先断开，写已关闭 socket 会收到 SIGPIPE 直接杀进程
        signal(SIGPIPE, SIG_IGN)
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        defer { close(fd) }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        HelperProtocol.socketPath.withCString { src in
            withUnsafeMutablePointer(to: &addr.sun_path) { dst in
                dst.withMemoryRebound(to: CChar.self, capacity: 104) {
                    _ = strncpy($0, src, 103)
                }
            }
        }
        let size = socklen_t(MemoryLayout<sockaddr_un>.size)
        guard withUnsafePointer(to: &addr, { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, size) }
        }) == 0 else { return nil }

        var tv = timeval(tv_sec: Int(timeout), tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        guard let out = HelperProtocol.encode(req) else { return nil }
        out.withUnsafeBytes { _ = Darwin.write(fd, $0.baseAddress, $0.count) }

        var buf = [UInt8](repeating: 0, count: 65536)
        var data = Data()
        while true {
            let n = read(fd, &buf, buf.count)
            if n <= 0 { break }
            data.append(contentsOf: buf[0..<n])
            if data.last == 0x0A { break }
        }
        return HelperProtocol.decodeResponse(data)
    }

    func isAlive() -> Bool {
        send(.init(command: .ping), timeout: 0.5)?.ok == true
    }
}
