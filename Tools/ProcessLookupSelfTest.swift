import Foundation
import Darwin
import Network

/// 自检替身：TrafficStatsStore 的接口标签只影响 UI，这里不需要真实接口。
final class PhysicalPath: @unchecked Sendable {
    static let shared = PhysicalPath()
    private init() {}
    var interface: NWInterface? { nil }
}

/// PROCESS 异步查询服务自检：用临时 HTTP helper 验证单端口请求、缓存、
/// 端口不存在与 helper 离线退避。不依赖 NE 或真实 FlameHelper。
private final class FakeHelper: @unchecked Sendable {
    private let listenFD: Int32
    let port: UInt16
    private let lock = NSLock()
    private var _requestCount = 0
    private var running = true

    var requestCount: Int {
        lock.lock(); defer { lock.unlock() }
        return _requestCount
    }

    init?() {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        var one: Int32 = 1
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = 0
        addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        let bound = withUnsafePointer(to: &addr) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                bind(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0, listen(fd, 8) == 0 else { close(fd); return nil }
        var actual = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        let named = withUnsafeMutablePointer(to: &actual) { p in
            p.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getsockname(fd, $0, &len)
            }
        }
        guard named == 0 else { close(fd); return nil }
        listenFD = fd
        port = UInt16(bigEndian: actual.sin_port)
        Thread.detachNewThread { [weak self] in self?.serve() }
    }

    func stop() {
        lock.lock(); running = false; lock.unlock()
        close(listenFD)
    }

    private func serve() {
        while true {
            lock.lock(); let alive = running; lock.unlock()
            guard alive else { return }
            let client = accept(listenFD, nil, nil)
            guard client >= 0 else { return }
            var request = [UInt8](repeating: 0, count: 1024)
            let n = read(client, &request, request.count - 1)
            guard n > 0 else { close(client); continue }
            let text = String(decoding: request[0..<n], as: UTF8.self)
            var body = "{}"
            if let q = text.range(of: "?port=") {
                let rest = text[q.upperBound...]
                let digits = rest.prefix { $0.isNumber }
                if digits == "12345" {
                    body = "{\"updatedAt\":1,\"port\":12345,\"pid\":4242,\"lastSeen\":1,"
                        + "\"name\":\"FakeProc\",\"path\":\"/tmp/FakeProc\"}"
                }
            }
            lock.lock(); _requestCount += 1; lock.unlock()
            let response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                + "Content-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n" + body
            _ = response.withCString { write(client, $0, strlen($0)) }
            close(client)
        }
    }
}

private final class Box<T>: @unchecked Sendable {
    var value: T?
}

@main
struct ProcessLookupSelfTest {
        private static var failures = 0
        private static func check(_ condition: Bool, _ name: String) {
        if condition {
            print("  PASS  \(name)")
        } else {
            print("  FAIL  \(name)")
            failures += 1
        }
    }

        private static func request(_ port: UInt16) -> HelperProcessLookup.ProcessInfo? {
        let sem = DispatchSemaphore(value: 0)
        let box = Box<HelperProcessLookup.ProcessInfo?>()
        HelperProcessLookup.request(sourcePort: port) { info in
            box.value = info
            sem.signal()
        }
        _ = sem.wait(timeout: .now() + 2)
        return box.value ?? nil
    }

    static func main() {
        guard let helper = FakeHelper() else {
            print("FAIL: 无法启动 FakeHelper")
            exit(1)
        }
        HelperProcessLookup.helperPortOverride = helper.port

        let first = request(12345)
        check(first?.name == "FakeProc" && first?.path == "/tmp/FakeProc", "单端口查询命中")
        check(helper.requestCount == 1, "首次查询只发一次 HTTP 请求")
        check(HelperProcessLookup.cached(sourcePort: 12345)?.name == "FakeProc", "命中后写入 5 秒端口缓存")
        _ = request(12345)
        check(helper.requestCount == 1, "缓存命中不再请求 helper")
        let missing = request(12346)
        check(missing == nil, "端口不存在返回 nil")
        check(helper.requestCount >= 2, "端口不存在时确实请求过 helper")

        helper.stop()
        let offline = request(12347)
        check(offline == nil, "helper 离线时返回 nil")
        check(!HelperProcessLookup.helperAvailable, "连接失败进入 5 秒离线退避")

        if failures == 0 {
            print("ALL PROCESS LOOKUP TESTS PASSED")
            exit(0)
        } else {
            print("\(failures) PROCESS LOOKUP TEST(S) FAILED")
            exit(1)
        }
    }
}
