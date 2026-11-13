import Foundation

/// 后台 helper：唯一持有 NETunnelProviderManager 会话的进程。
final class HelperDaemon: @unchecked Sendable {
    static let shared = HelperDaemon()

    private var listener: Int32 = -1
    private let queue = DispatchQueue(label: "sdp.helper.accept")
    private let vpn = VPNController.shared

    func run() {
        // 客户端可能在读到响应前断开；写已关闭 socket 会 SIGPIPE 杀掉进程，
        // launchd 的 KeepAlive 又会反复拉起，形成重启风暴（实测如此）。
        signal(SIGPIPE, SIG_IGN)
        log("启动 pid=\(ProcessInfo.processInfo.processIdentifier)")
        startListening()
        vpn.restore()
        dispatchMain()
    }

    private func startListening() {
        let path = HelperProtocol.socketPath
        try? FileManager.default.createDirectory(
            atPath: (path as NSString).deletingLastPathComponent,
            withIntermediateDirectories: true)
        unlink(path)

        listener = socket(AF_UNIX, SOCK_STREAM, 0)
        guard listener >= 0 else { log("socket 失败 errno=\(errno)"); exit(1) }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        path.withCString { src in
            withUnsafeMutablePointer(to: &addr.sun_path) { dst in
                dst.withMemoryRebound(to: CChar.self, capacity: 104) {
                    _ = strncpy($0, src, 103)
                }
            }
        }
        let size = socklen_t(MemoryLayout<sockaddr_un>.size)
        guard withUnsafePointer(to: &addr, { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(listener, $0, size) }
        }) == 0 else { log("bind 失败 errno=\(errno)"); exit(1) }

        chmod(path, 0o600)
        guard listen(listener, 16) == 0 else { log("listen 失败 errno=\(errno)"); exit(1) }
        log("监听 \(path)")

        queue.async { [weak self] in self?.acceptLoop() }
    }

    private func acceptLoop() {
        while true {
            let client = accept(listener, nil, nil)
            if client < 0 { continue }
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                self?.handle(client)
                close(client)
            }
        }
    }

    private func handle(_ fd: Int32) {
        var buf = [UInt8](repeating: 0, count: 65536)
        var data = Data()
        while true {
            let n = read(fd, &buf, buf.count)
            if n <= 0 { break }
            data.append(contentsOf: buf[0..<n])
            if data.last == 0x0A { break }
        }
        guard let req = HelperProtocol.decodeRequest(data) else {
            write(fd, HelperProtocol.Response(ok: false, error: "bad-request"))
            return
        }
        write(fd, process(req))
    }

    private func write(_ fd: Int32, _ resp: HelperProtocol.Response) {
        guard let data = HelperProtocol.encode(resp) else { return }
        data.withUnsafeBytes { _ = Darwin.write(fd, $0.baseAddress, $0.count) }
    }

    private func process(_ req: HelperProtocol.Request) -> HelperProtocol.Response {
        switch req.command {
        case .ping:
            return snapshot(detail: "pong")
        case .status:
            vpn.refreshStateSync()
            return snapshot()
        case .connect:
            vpn.setWanted(true)
            return snapshot()
        case .disconnect:
            vpn.setWanted(false)
            return snapshot()
        case .purge:
            vpn.purgeAll()
            return snapshot()
        case .applyFeatures:
            vpn.applyConfiguration((req.payload ?? [:]).mapValues(\.value))
            return snapshot()
        }
    }

    private func snapshot(detail: String? = nil) -> HelperProtocol.Response {
        HelperProtocol.Response(
            ok: true,
            connected: vpn.connected,
            statusText: vpn.statusText,
            rawStatus: vpn.rawStatusValue,
            detail: detail ?? (vpn.wanted ? "wanted" : "not-wanted"))
    }

    private func log(_ s: String) {
        let line = "\(ISO8601DateFormatter().string(from: Date())) [helper] \(s)\n"
        let path = "/tmp/sdp_helper.log"
        if let h = FileHandle(forWritingAtPath: path) {
            h.seekToEndOfFile(); h.write(Data(line.utf8)); h.closeFile()
        } else {
            try? Data(line.utf8).write(to: URL(fileURLWithPath: path))
        }
    }
}
