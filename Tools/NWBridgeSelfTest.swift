import Foundation
import Network

/// NWConnection ↔ fd 桥的自检。
///
/// 覆盖系统代理入口 MITM 的三个基础能力：
///
/// 1. 客户端数据能从 NWConnection 流到 fd（MITM 侧读得到）；
/// 2. fd 上的字节可以 `MSG_PEEK` 而不消费（接管裁决的前提）；
/// 3. `FDByteStream` 的收发。
@main
struct NWBridgeSelfTest {
    nonisolated(unsafe) static var passed = 0
    nonisolated(unsafe) static var failed = 0

    static func check(_ name: String, _ condition: Bool, _ detail: String = "") {
        if condition {
            passed += 1
            print("  PASS  \(name)")
        } else {
            failed += 1
            print("  FAIL  \(name)\(detail.isEmpty ? "" : "  — \(detail)")")
        }
    }

    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        print("== 回声源 ==")
        guard let server = EchoServer() else {
            print("  FAIL  启动回声源"); exit(1)
        }
        defer { server.stop() }
        check("回声源就绪 :\(server.port)", true)

        guard let client = connect(port: server.port) else {
            print("  FAIL  连接回声源"); exit(1)
        }
        check("NWConnection 已连接", true)

        guard let bridge = NWConnectionFD(client) else {
            print("  FAIL  创建 socketpair 桥"); exit(1)
        }
        defer { bridge.close() }
        check("socketpair 桥已创建", bridge.fd >= 0)

        print("== conn → fd ==")
        // 客户端侧（fd）写，服务器回声，数据应回到 fd
        writeAll(bridge.fd, Data("PING".utf8))
        check("fd → conn → 回声 → fd",
              readFully(bridge.fd, count: 4) == Data("PING".utf8))

        print("== MSG_PEEK 不消费 ==")
        writeAll(bridge.fd, Data("HELLO".utf8))
        // 等回声到达 fd（最多 2s）
        var peeked = Data()
        let deadline = Date().addingTimeInterval(2)
        while Date() < deadline {
            var buffer = [UInt8](repeating: 0, count: 16)
            let count = recv(bridge.fd, &buffer, buffer.count, MSG_PEEK | MSG_DONTWAIT)
            if count > 0 {
                peeked = Data(buffer[0..<count])
                break
            }
            usleep(10_000)
        }
        check("peek 看到完整首包", peeked == Data("HELLO".utf8),
              "\(peeked.count) 字节")
        check("peek 之后字节仍在",
              readFully(bridge.fd, count: 5) == Data("HELLO".utf8))

        print("== FDByteStream ==")
        let fdStream = FDByteStream(fd: bridge.fd)
        // @main 的 main() 运行在主线程；直接 `Task {}` 会继承 MainActor，
        // 主线程被 semaphore 阻塞时它永远不会执行。自检里一律用 detached。
        let sendSemaphore = DispatchSemaphore(value: 0)
        Task.detached {
            try? await fdStream.send(Data("DF".utf8))
            sendSemaphore.signal()
        }
        check("FDByteStream 发送未超时", sendSemaphore.wait(timeout: .now() + 5) == .success)
        let echoed = try? awaitReceive(fdStream)
        check("FDByteStream 收发", echoed == Data("DF".utf8),
              "\(String(describing: echoed))")

        print("== FDByteStream 多轮收发与 EOF ==")
        let fdStream2 = FDByteStream(fd: bridge.fd)
        let multiSem = DispatchSemaphore(value: 0)
        let multiBox = MITMBox2<Bool>()
        Task.detached {
            do {
                try await fdStream2.send(Data("MULTI-1".utf8))
                let got = try await fdStream2.receive(max: 4096)
                multiBox.value = (got == Data("MULTI-1".utf8))
            } catch {
                multiBox.value = false
            }
            multiSem.signal()
        }
        let multiOK = multiSem.wait(timeout: .now() + 5) == .success
        check("FDByteStream 多轮收发保序", multiOK && multiBox.value == true)

        bridge.close()
        let eofSem = DispatchSemaphore(value: 0)
        let eofBox = MITMBox2<Bool>()
        Task.detached {
            let afterClose = try? await fdStream2.receive(max: 4096)
            eofBox.value = (afterClose == nil || afterClose?.isEmpty == true)
            eofSem.signal()
        }
        let eofOK = eofSem.wait(timeout: .now() + 5) == .success
        check("FDByteStream 关闭后 receive 安全返回 EOF", eofOK && eofBox.value == true)

        print("")
        print(failed == 0 ? "全部通过（\(passed)）" : "失败 \(failed) / 通过 \(passed)")
        exit(failed == 0 ? 0 : 1)
    }

    final class MITMBox2<T>: @unchecked Sendable {
        var value: T?
    }

    // MARK: - 工具

    static func awaitReceive(_ stream: FDByteStream) throws -> Data? {
        let semaphore = DispatchSemaphore(value: 0)
        let box = MITMBox2<Data?>()
        Task.detached {
            box.value = try? await stream.receive(max: 4096)
            semaphore.signal()
        }
        _ = semaphore.wait(timeout: .now() + 5)
        return box.value ?? nil
    }

    static func connect(port: UInt16) -> NWConnection? {
        let connection = NWConnection(host: "127.0.0.1",
                                      port: NWEndpoint.Port(rawValue: port)!,
                                      using: .tcp)
        let semaphore = DispatchSemaphore(value: 0)
        let ready = MITMBox2<Bool>()
        connection.stateUpdateHandler = { state in
            switch state {
            case .ready:
                ready.value = true
                semaphore.signal()
            case .failed, .cancelled:
                semaphore.signal()
            default:
                break
            }
        }
        connection.start(queue: .global())
        _ = semaphore.wait(timeout: .now() + 5)
        return ready.value == true ? connection : nil
    }

    static func writeAll(_ fd: Int32, _ data: Data) {
        data.withUnsafeBytes { raw in
            guard var pointer = raw.baseAddress else { return }
            var remaining = raw.count
            while remaining > 0 {
                let written = write(fd, pointer, remaining)
                if written > 0 {
                    remaining -= written
                    pointer = pointer.advanced(by: written)
                } else if errno == EINTR {
                    continue
                } else {
                    return
                }
            }
        }
    }

    static func readFully(_ fd: Int32, count: Int, timeout: TimeInterval = 3) -> Data {
        var out = Data()
        let deadline = Date().addingTimeInterval(timeout)
        var buffer = [UInt8](repeating: 0, count: 4096)
        while out.count < count, Date() < deadline {
            var descriptor = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let remaining = Int32(max(0, deadline.timeIntervalSinceNow) * 1000)
            if poll(&descriptor, 1, remaining) <= 0 { continue }
            let got = recv(fd, &buffer, min(buffer.count, count - out.count), 0)
            if got > 0 { out.append(contentsOf: buffer[0..<got]) }
            else if got == 0 { break }
        }
        return out
    }
}

final class EchoServer: @unchecked Sendable {
    private let listener: NWListener
    private let lock = NSLock()
    private var connections: [NWConnection] = []
    private(set) var port: UInt16 = 0

    init?() {
        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        guard let listener = try? NWListener(using: params, on: .any) else { return nil }
        self.listener = listener

        let ready = DispatchSemaphore(value: 0)
        listener.stateUpdateHandler = { state in
            switch state {
            case .ready: ready.signal()
            case .failed: ready.signal()
            default: break
            }
        }
        listener.newConnectionHandler = { [weak self] connection in
            guard let self else { connection.cancel(); return }
            self.lock.lock()
            self.connections.append(connection)
            self.lock.unlock()
            connection.start(queue: .global())
            self.echo(connection)
        }
        listener.start(queue: .global())
        guard ready.wait(timeout: .now() + 5) == .success,
              let boundPort = listener.port?.rawValue else {
            listener.cancel()
            return nil
        }
        self.port = boundPort
    }

    private func echo(_ connection: NWConnection) {
        connection.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) {
            [weak self] data, _, isComplete, error in
            guard let self else { return }
            if let data, !data.isEmpty {
                connection.send(content: data, completion: .contentProcessed { _ in
                    self.echo(connection)
                })
            } else if error == nil && !isComplete {
                self.echo(connection)
            }
        }
    }

    func stop() {
        lock.lock()
        let snapshot = connections
        connections.removeAll()
        lock.unlock()
        for connection in snapshot { connection.cancel() }
        listener.cancel()
    }
}

// MARK: - 自检用的最小 ByteStream

/// 与 `macapp/Core/Streams.swift` 的协议一致（自检不引入 App 侧依赖）。
protocol ByteStream: AnyObject {
    func send(_ data: Data) async throws
    func receive(max: Int) async throws -> Data?
    func cancel()
}

extension ByteStream {
    func closeWrite() async {}
    func receive() async throws -> Data? { try await receive(max: 65536) }
}
