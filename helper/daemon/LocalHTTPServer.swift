import Foundation
import Darwin
import FlameShared

public enum LocalHTTPRequestValidation: Equatable, Sendable {
    case allowed(path: String)
    case forbidden(reason: String)
    case methodNotAllowed
    case badRequest
}

public enum LocalHTTPValidator {
    public static let expectedHost = "\(FlameHelperConstants.httpHost):\(FlameHelperConstants.httpPort)"

    public static func validate(rawRequest: String) -> LocalHTTPRequestValidation {
        let lines = rawRequest.components(separatedBy: "\r\n")
        guard let requestLine = lines.first, !requestLine.isEmpty else {
            return .badRequest
        }
        let parts = requestLine.split(separator: " ", omittingEmptySubsequences: true)
        guard parts.count >= 2 else { return .badRequest }
        let method = String(parts[0]).uppercased()
        guard method == "GET" else { return .methodNotAllowed }

        let rawPath = String(parts[1])
        let path = rawPath.split(separator: "?", maxSplits: 1).first.map(String.init) ?? rawPath

        for line in lines.dropFirst() {
            if line.isEmpty { break }
            guard let colon = line.firstIndex(of: ":") else { continue }
            let name = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
            let value = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            if name == "origin" || name == "referer" {
                return .forbidden(reason: "cross-origin header rejected")
            }
            if name == "host" {
                if value.lowercased() != expectedHost {
                    return .forbidden(reason: "invalid host header")
                }
            }
        }
        return .allowed(path: path)
    }
}

#if !HELPER_ATTRIBUTION_STANDALONE_TEST
final class LocalHTTPServer: @unchecked Sendable {
    struct Handlers {
        let mappingJSON: @Sendable () -> Data
        let mappingJSONForPort: @Sendable (Int, String?) -> Data
        let statusJSON: @Sendable () -> Data
        let gatewayStatusJSON: @Sendable () -> Data
        let dhcpLeasesJSON: @Sendable () -> Data
        let logsData: @Sendable () -> Data

        init(
            mappingJSON: @escaping @Sendable () -> Data,
            mappingJSONForPort: @escaping @Sendable (Int, String?) -> Data,
            statusJSON: @escaping @Sendable () -> Data,
            gatewayStatusJSON: @escaping @Sendable () -> Data,
            dhcpLeasesJSON: @escaping @Sendable () -> Data,
            logsData: @escaping @Sendable () -> Data = { Data() }
        ) {
            self.mappingJSON = mappingJSON
            self.mappingJSONForPort = mappingJSONForPort
            self.statusJSON = statusJSON
            self.gatewayStatusJSON = gatewayStatusJSON
            self.dhcpLeasesJSON = dhcpLeasesJSON
            self.logsData = logsData
        }
    }

    private let handlers: Handlers
    private let acceptQueue = DispatchQueue(label: "com.alick.flame.helper.http.accept", qos: .userInitiated)
    private let workerQueue = DispatchQueue(label: "com.alick.flame.helper.http.worker", qos: .userInitiated, attributes: .concurrent)
    private var listenFD: Int32 = -1
    private var acceptSource: DispatchSourceRead?

    init(handlers: Handlers) {
        self.handlers = handlers
    }

    func start() -> Bool {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else {
            HelperLog.log(.error, "http", "tcp socket failed errno=\(errno)")
            return false
        }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = FlameHelperConstants.httpPort.bigEndian
        addr.sin_addr.s_addr = INADDR_LOOPBACK.bigEndian

        let bindRes = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                bind(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if bindRes < 0 {
            HelperLog.log(.error, "http", "tcp bind \(FlameHelperConstants.httpPort) failed errno=\(errno)")
            close(fd)
            return false
        }
        if listen(fd, 32) < 0 {
            HelperLog.log(.error, "http", "tcp listen failed errno=\(errno)")
            close(fd)
            return false
        }
        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 { _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK) }

        listenFD = fd
        let src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: acceptQueue)
        src.setEventHandler { [weak self] in
            self?.acceptLoop()
        }
        src.setCancelHandler {
            Darwin.close(fd)
        }
        src.resume()
        acceptSource = src
        return true
    }

    func stop() {
        acceptQueue.sync {
            let src = acceptSource
            acceptSource = nil
            listenFD = -1
            src?.cancel()
        }
    }

    private func acceptLoop() {
        while listenFD >= 0 {
            let clientFD = accept(listenFD, nil, nil)
            if clientFD < 0 {
                break
            }
            // macOS/BSD 上 accept() 返回的 clientFD 会继承 listenFD 的 O_NONBLOCK；
            // 必须清除 O_NONBLOCK，否则 SO_RCVTIMEO 失效且 read() 在对端刚建连尚未写完请求头时立刻返回 EAGAIN 导致空回复断连。
            let cflags = fcntl(clientFD, F_GETFL, 0)
            if cflags >= 0 && (cflags & O_NONBLOCK) != 0 {
                _ = fcntl(clientFD, F_SETFL, cflags & ~O_NONBLOCK)
            }
            let handlers = self.handlers
            workerQueue.async {
                Self.handleClient(fd: clientFD, handlers: handlers)
            }
        }
    }

    private static func handleClient(fd: Int32, handlers: Handlers) {
        defer { close(fd) }
        var rtv = timeval(tv_sec: 2, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rtv, socklen_t(MemoryLayout<timeval>.size))
        var stv = timeval(tv_sec: 2, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &stv, socklen_t(MemoryLayout<timeval>.size))

        var requestBytes: [UInt8] = []
        requestBytes.reserveCapacity(1024)
        var buf = [UInt8](repeating: 0, count: 2048)
        while requestBytes.count < 8192 {
            let r = read(fd, &buf, buf.count)
            if r < 0 {
                if errno == EINTR { continue }
                break
            }
            if r == 0 { break }
            requestBytes.append(contentsOf: buf[0..<r])
            if containsHeaderTerminator(requestBytes) { break }
        }
        guard !requestBytes.isEmpty else { return }
        let reqText = String(decoding: requestBytes, as: UTF8.self)

        switch LocalHTTPValidator.validate(rawRequest: reqText) {
        case .badRequest:
            writeResponse(fd: fd, status: "400 Bad Request", body: Data())
        case .methodNotAllowed:
            writeResponse(fd: fd, status: "405 Method Not Allowed", body: Data())
        case .forbidden:
            writeResponse(fd: fd, status: "403 Forbidden", body: Data())
        case .allowed(let path):
            switch path {
            case "/mapping", "/":
                if let q = Self.queryPortAndProto(from: reqText) {
                    writeResponse(fd: fd, status: "200 OK", body: handlers.mappingJSONForPort(q.port, q.proto))
                } else {
                    writeResponse(fd: fd, status: "200 OK", body: handlers.mappingJSON())
                }
            case "/status":
                writeResponse(fd: fd, status: "200 OK", body: handlers.statusJSON())
            case "/gateway/status":
                writeResponse(fd: fd, status: "200 OK", body: handlers.gatewayStatusJSON())
            case "/dhcp/leases":
                writeResponse(fd: fd, status: "200 OK", body: handlers.dhcpLeasesJSON())
            case "/logs":
                writeResponse(fd: fd, status: "200 OK", body: handlers.logsData(), contentType: "text/plain; charset=utf-8")
            default:
                writeResponse(fd: fd, status: "404 Not Found", body: Data())
            }
        }
    }

    /// 从请求行取 `?port=NNNN[&proto=tcp|udp]`；LocalHTTPValidator 只返回去掉 query 的 path，
    /// 所以这里单独解析原始请求行。
    private static func queryPortAndProto(from rawRequest: String) -> (port: Int, proto: String?)? {
        guard let firstLine = rawRequest.split(separator: "\r\n", maxSplits: 1,
                                               omittingEmptySubsequences: false).first else {
            return nil
        }
        let parts = firstLine.split(separator: " ", omittingEmptySubsequences: true)
        guard parts.count >= 2 else { return nil }
        let target = String(parts[1])
        guard let q = target.firstIndex(of: "?") else { return nil }
        let query = target[target.index(after: q)...]
        var port: Int?
        var proto: String?
        for item in query.split(separator: "&") {
            let kv = item.split(separator: "=", maxSplits: 1)
            guard kv.count == 2 else { continue }
            if kv[0] == "port" {
                port = Int(kv[1])
            } else if kv[0] == "proto" {
                let p = String(kv[1]).lowercased()
                if !p.isEmpty { proto = p }
            }
        }
        guard let port else { return nil }
        return (port, proto)
    }

    private static func containsHeaderTerminator(_ bytes: [UInt8]) -> Bool {
        let count = bytes.count
        guard count >= 4 else { return false }
        for i in 0...(count - 4) {
            if bytes[i] == 0x0D && bytes[i + 1] == 0x0A && bytes[i + 2] == 0x0D && bytes[i + 3] == 0x0A {
                return true
            }
        }
        return false
    }

    private static func writeResponse(
        fd: Int32,
        status: String,
        body: Data,
        contentType: String = "application/json"
    ) {
        let header = "HTTP/1.1 \(status)\r\nContent-Type: \(contentType)\r\nContent-Length: \(body.count)\r\nConnection: close\r\n\r\n"
        writeAll(fd: fd, data: Data(header.utf8))
        if !body.isEmpty {
            writeAll(fd: fd, data: body)
        }
    }

    private static func writeAll(fd: Int32, data: Data) {
        data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var sent = 0
            while sent < raw.count {
                let w = write(fd, base.advanced(by: sent), raw.count - sent)
                if w < 0 {
                    if errno == EINTR { continue }
                    break
                }
                if w == 0 { break }
                sent += w
            }
        }
    }
}
#endif
