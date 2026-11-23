import Foundation
import Network

/// TUIC v5 自检：本地 sing-box TUIC 服务端 + 127.0.0.1 TCP/UDP echo。
///
/// 覆盖：
///   - 新栈（SwiftQUIC）与旧栈（Network.framework）各跑一轮，便于对比；
///   - TCP 64B / 64KB / 1MB 回显与耗时；
///   - UDP associate 回显（DATAGRAM）。
/// 服务端地址固定 127.0.0.1，sni 故意配成 localhost：旧栈只有在 sni 等于
/// server 时才能工作，新栈则把它单独交给 TLS（独立 SNI）。
let tuicEchoHost = ProcessInfo.processInfo.environment["TUIC_TEST_ECHO_HOST"] ?? "127.0.0.1"
let tuicEchoPort = UInt16(ProcessInfo.processInfo.environment["TUIC_TEST_ECHO_PORT"] ?? "19999") ?? 19999
let tuicEchoUDPPort = UInt16(ProcessInfo.processInfo.environment["TUIC_TEST_ECHO_UDP_PORT"] ?? "") ?? tuicEchoPort

@main
struct TUICUDPSelfTest {
    static func main() async {
        setvbuf(stdout, nil, _IONBF, 0)
        let env = ProcessInfo.processInfo.environment
        guard let uuid = env["TUIC_TEST_UUID"], !uuid.isEmpty else {
            print("FAIL 缺少 TUIC_TEST_UUID"); exit(1)
        }
        let stack = env["TUIC_TEST_STACK"] ?? "swift"
        let config: [String: String] = [
            "server": env["TUIC_TEST_HOST"] ?? "127.0.0.1",
            "port": env["TUIC_TEST_PORT"] ?? "14520",
            "uuid": uuid,
            "password": "testpass",
            "skip-cert-verify": env["TUIC_TEST_SKIP_VERIFY"] ?? "true",
            "alpn": "h3",
            "sni": env["TUIC_TEST_SNI"] ?? "localhost",
            "quic-stack": stack,
        ]
        let dialer = TUICDialer(name: "tuic-selftest", config: config)
        print("==> TUIC stack=\(stack)")

        for size in [64, 64 * 1024, 1024 * 1024] {
            roundTrip(dialer, size: size)
        }
        await udpRoundTrip(dialer)
        print("PASS TUIC \(stack)")
        exit(0)
    }

    private static func roundTrip(_ dialer: TUICDialer, size: Int) {
        let start = DispatchTime.now().uptimeNanoseconds
        let stream = dialEcho(dialer)
        defer { stream.cancel() }
        var payload = Data(count: size)
        payload.withUnsafeMutableBytes { raw in
            for i in 0..<raw.count { raw[i] = UInt8((i &* 31 &+ 7) & 0xff) }
        }
        if let error = sendAll(stream, payload) {
            print("FAIL TCP \(size): 发送失败 \(error)"); exit(1)
        }
        guard let echoed = readExactly(stream, size) else {
            print("FAIL TCP \(size): 读回失败"); exit(1)
        }
        guard echoed == payload else {
            print("FAIL TCP \(size): 回显不一致"); exit(1)
        }
        let elapsed = Double(DispatchTime.now().uptimeNanoseconds - start) / 1_000_000_000
        print(String(format: "PASS TCP %d 字节 双向 %.3fs", size, elapsed))
    }

    private static func dialEcho(_ dialer: TUICDialer) -> ProxyStream {
        let semaphore = DispatchSemaphore(value: 0)
        let box = Box<Result<ProxyStream, Error>>()
        dialer.connect(host: tuicEchoHost, port: tuicEchoPort, queue: .global()) { result in
            box.set(result)
            semaphore.signal()
        }
        guard semaphore.wait(timeout: .now() + 15) == .success else {
            print("FAIL TCP: 拨号超时"); exit(1)
        }
        guard case .success(let stream)? = box.value else {
            print("FAIL TCP: \(String(describing: box.value))"); exit(1)
        }
        return stream
    }

    private static func udpRoundTrip(_ dialer: TUICDialer) async {
        guard let transport = dialer.udpTransport(host: tuicEchoHost, port: tuicEchoUDPPort,
                                                  queue: .global()) else {
            print("FAIL 无法创建 UDP transport"); exit(1)
        }
        let payload = Data("hello-tuic-udp".utf8)
        if let error = transport.send(payload, host: tuicEchoHost, port: tuicEchoUDPPort) {
            print("FAIL send: \(error)"); exit(1)
        }
        let result = await waitTimeout(seconds: 10) { transport.receive() }
        transport.close()
        guard let result else { print("FAIL receive 超时"); exit(1) }
        guard result.payload == payload else {
            print("FAIL payload \(result.payload.count) 字节"); exit(1)
        }
        print("PASS UDP 回显 from \(result.address)")
    }

    private static func sendAll(_ stream: ProxyStream, _ data: Data) -> Error? {
        let semaphore = DispatchSemaphore(value: 0)
        let box = Box<Error?>()
        stream.send(data) { error in box.set(error); semaphore.signal() }
        guard semaphore.wait(timeout: .now() + 30) == .success else {
            return DialerError.transport("发送超时")
        }
        return box.value ?? nil
    }

    private static func readExactly(_ stream: ProxyStream, _ size: Int) -> Data? {
        var out = Data()
        while out.count < size {
            let semaphore = DispatchSemaphore(value: 0)
            let box = Box<(Data?, Bool, Error?)>()
            stream.receive(maximumLength: size - out.count) { data, eof, error in
                box.set((data, eof, error))
                semaphore.signal()
            }
            guard semaphore.wait(timeout: .now() + 30) == .success,
                  let value = box.value else { return nil }
            if let error = value.2 { print("receive error: \(error)"); return nil }
            if let data = value.0 { out.append(data) }
            if value.1 && out.count < size { return nil }
        }
        return out
    }

    private static func waitTimeout<T>(seconds: UInt64,
                                       operation: @escaping () async -> T?) async -> T? {
        await withTaskGroup(of: T?.self) { group in
            group.addTask { await operation() }
            group.addTask {
                try? await Task.sleep(for: .seconds(seconds))
                return nil
            }
            let result = await group.next() ?? nil
            group.cancelAll()
            return result
        }
    }

    private final class Box<T>: @unchecked Sendable {
        private let lock = NSLock()
        private var stored: T?
        func set(_ value: T) { lock.lock(); stored = value; lock.unlock() }
        var value: T? { lock.lock(); defer { lock.unlock() }; return stored }
    }
}
