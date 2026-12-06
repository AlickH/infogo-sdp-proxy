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
        let statusJSON: @Sendable () -> Data
        let gatewayStatusJSON: @Sendable () -> Data
        let dhcpLeasesJSON: @Sendable () -> Data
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
            fputs("FlameHelper: tcp socket failed errno=\(errno)\n", stderr)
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
            fputs("FlameHelper: tcp bind \(FlameHelperConstants.httpPort) failed errno=\(errno)\n", stderr)
            close(fd)
            return false
        }
        if listen(fd, 32) < 0 {
            fputs("FlameHelper: tcp listen failed errno=\(errno)\n", stderr)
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
        src.resume()
        acceptSource = src
        return true
    }

    func stop() {
        acceptQueue.sync {
            acceptSource?.cancel()
            acceptSource = nil
            if listenFD >= 0 {
                close(listenFD)
                listenFD = -1
            }
        }
    }

    private func acceptLoop() {
        while listenFD >= 0 {
            let clientFD = accept(listenFD, nil, nil)
            if clientFD < 0 {
                break
            }
            let handlers = self.handlers
            workerQueue.async {
                Self.handleClient(fd: clientFD, handlers: handlers)
            }
        }
    }

    private static func handleClient(fd: Int32, handlers: Handlers) {
        defer { close(fd) }
        var rtv = timeval(tv_sec: 1, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rtv, socklen_t(MemoryLayout<timeval>.size))

        var buf = [UInt8](repeating: 0, count: 4096)
        let r = read(fd, &buf, buf.count - 1)
        guard r > 0 else { return }
        let reqText = String(decoding: buf[0..<r], as: UTF8.self)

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
                writeResponse(fd: fd, status: "200 OK", body: handlers.mappingJSON())
            case "/status":
                writeResponse(fd: fd, status: "200 OK", body: handlers.statusJSON())
            case "/gateway/status":
                writeResponse(fd: fd, status: "200 OK", body: handlers.gatewayStatusJSON())
            case "/dhcp/leases":
                writeResponse(fd: fd, status: "200 OK", body: handlers.dhcpLeasesJSON())
            default:
                writeResponse(fd: fd, status: "404 Not Found", body: Data())
            }
        }
    }

    private static func writeResponse(fd: Int32, status: String, body: Data) {
        let header = "HTTP/1.1 \(status)\r\nContent-Type: application/json\r\nContent-Length: \(body.count)\r\nConnection: close\r\n\r\n"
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
                if w <= 0 { break }
                sent += w
            }
        }
    }
}
#endif
