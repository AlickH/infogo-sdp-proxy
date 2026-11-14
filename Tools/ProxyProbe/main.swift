import Foundation
import Network

/// 用真实节点验证一个原生拨号器：拨号 → 发一个 HTTP 请求 → 读响应。
///
/// 用法（参数与 Clash 节点字段同名）：
///
///     ProxyProbe --type trojan --server 1.2.3.4 --port 443 \
///                --password xxx --sni a.example.com --skip-cert-verify true \
///                --url http://www.gstatic.com/generate_204
///
/// 退出码：0 = 打通并收到 HTTP 响应；1 = 拨号/读取失败。
///
/// 这是「每完成一个协议就上真实节点验证」的固定入口，不依赖 NE。

// MARK: - 参数

setvbuf(stdout, nil, _IONBF, 0)

var fields: [String: String] = [:]
var type = ""
var url = "http://www.gstatic.com/generate_204"
var timeout: Double = 20
/// 读到这么多就停；0 = 一直读到对端 EOF（用来看真实下载速度）
var maxBytes = 1024 * 1024
/// 拨号完成后延迟这么久再发请求（排查服务端对「头和数据分开到达」的时序敏感性）
var delayMs = 0

var args = Array(CommandLine.arguments.dropFirst())
func next(_ flag: String) -> String {
    guard !args.isEmpty else { fatalError("\(flag) 缺值") }
    return args.removeFirst()
}
while !args.isEmpty {
    let flag = args.removeFirst()
    switch flag {
    case "--type": type = next(flag)
    case "--url": url = next(flag)
    case "--timeout": timeout = Double(next(flag)) ?? timeout
    case "--max-bytes": maxBytes = Int(next(flag)) ?? maxBytes
    case "--delay-ms": delayMs = Int(next(flag)) ?? delayMs
    default:
        guard flag.hasPrefix("--") else { fatalError("未知参数 \(flag)") }
        fields[String(flag.dropFirst(2))] = next(flag)
    }
}
guard !type.isEmpty, let server = fields["server"] else {
    fatalError("至少需要 --type 与 --server")
}
guard let port = UInt16(fields["port"] ?? "0"), port > 0 else {
    fatalError("--port 无效")
}
guard let target = URLComponents(string: url),
      let host = target.host, !host.isEmpty else {
    fatalError("--url 无效：\(url)")
}
let targetPort = UInt16(target.port ?? (target.scheme == "https" ? 443 : 80))
_ = server

guard DialerRegistry.shared.register(policy: "probe", type: type, config: fields),
      let dialer = DialerRegistry.shared.dialer(for: "probe") else {
    fatalError("没有 \(type) 的原生实现")
}

let queue = DispatchQueue(label: "probe")
let done = DispatchSemaphore(value: 0)

func fail(_ msg: String) -> Never {
    print("FAIL \(msg)")
    exit(1)
}

nonisolated(unsafe) var totalBytes = 0
nonisolated(unsafe) var headerSeen = false
nonisolated(unsafe) var statusLine = ""
nonisolated(unsafe) var dialStart = 0.0
nonisolated(unsafe) var firstByteAt = 0.0
nonisolated(unsafe) var firstDataAt = 0.0

/// 读取循环：直到对端 EOF、出错或超时
final class Reader {
    let stream: ProxyStream
    var header = Data()
    init(stream: ProxyStream) { self.stream = stream }

    func start() {
        readNext()
    }

    private func readNext() {
        stream.receive(maximumLength: 64 * 1024) { [self] data, isDone, err in
            if let err {
                fail("读取失败：\(err.localizedDescription)")
            }
            if let data, !data.isEmpty {
                if firstDataAt == 0 { firstDataAt = ProcessInfo.processInfo.systemUptime }
                if !headerSeen {
                    header.append(data)
                    if let end = header.range(of: Data("\r\n\r\n".utf8)) {
                        headerSeen = true
                        let text = String(decoding: header[..<end.lowerBound], as: UTF8.self)
                        statusLine = text.components(separatedBy: "\r\n").first ?? ""
                        print("首包 \(statusLine)")
                    }
                }
                totalBytes += data.count
                if maxBytes > 0 && totalBytes >= maxBytes { finish(); return }
            }
            if isDone { finish(); return }
            readNext()
        }
    }

    private func finish() {
        let now = ProcessInfo.processInfo.systemUptime
        let ms = (now - dialStart) * 1000
        let firstByteMs = firstByteAt > 0 ? (firstByteAt - dialStart) * 1000 : -1
        var speed = ""
        if firstDataAt > 0, now > firstDataAt {
            let mb = Double(totalBytes) / 1024.0 / 1024.0
            speed = String(format: "  %.1f MB/s", mb / (now - firstDataAt))
        }
        print(String(format: "OK  %@  首字节 %.0fms  总耗时 %.0fms  收到 %d 字节%@",
                     statusLine as NSString, firstByteMs, ms, totalBytes, speed as NSString))
        exit(headerSeen ? 0 : 1)
    }
}

dialStart = ProcessInfo.processInfo.systemUptime
dialer.connect(host: host, port: targetPort, queue: queue) { result in
    switch result {
    case .failure(let e):
        fail("拨号失败：\(e.localizedDescription)")
    case .success(let stream):
        let ms = (ProcessInfo.processInfo.systemUptime - dialStart) * 1000
        print(String(format: "拨号完成 %.0fms", ms))
        let path = target.path.isEmpty ? "/" : target.path
        let query = target.query.map { "?\($0)" } ?? ""
        var req = "GET \(path)\(query) HTTP/1.1\r\nHost: \(host)\r\n"
        req += "User-Agent: curl/8.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        stream.onFailure = { e in fail("连接失败：\(e.localizedDescription)") }
        let start = { stream.send(Data(req.utf8)) { err in
            if let err { fail("发送请求失败：\(err.localizedDescription)") }
            firstByteAt = ProcessInfo.processInfo.systemUptime
            Reader(stream: stream).start()
        } }
        if delayMs > 0 {
            queue.asyncAfter(deadline: .now() + .milliseconds(delayMs)) { start() }
        } else {
            start()
        }
    }
}

queue.asyncAfter(deadline: .now() + timeout) {
    fail("超时（\(Int(timeout))s）未完成")
}
dispatchMain()
