import Foundation

/// ShadowQuic 原生客户端自检：JLS 握手 + TCP connect + 任意字节数回显。
///
/// 用法：shadowquic-selftest <server> <serverPort> <user> <pass> <target> <targetPort> <bytes>
/// 退出码：0 成功；1 参数/连接失败；2 回显内容不一致；3 超时。
@main
struct ShadowQUICClientTest {
    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        let args = CommandLine.arguments
        guard args.count >= 8,
              UInt16(args[2]) != nil,
              let targetPort = UInt16(args[6]),
              let total = Int(args[7]), total >= 0 else {
            print("usage: shadowquic-selftest <server> <port> <user> <pass> <target> <targetPort> <bytes>")
            exit(1)
        }
        let config: [String: String] = [
            "server": args[1], "port": args[2],
            "username": args[3], "password": args[4],
            "sni": "localhost",
        ]
        guard ShadowQUICDialer.supports(config: config, maps: [:]) else {
            print("FAIL shadowquic supports() 拒绝了配置")
            exit(1)
        }
        let dialer = ShadowQUICDialer(name: "shadowquic-selftest", config: config)
        let queue = DispatchQueue(label: "shadowquic.selftest")
        let connected = DispatchSemaphore(value: 0)
        let box = Box<(ProxyStream?, Error?)>((nil, nil))
        dialer.connect(host: args[5], port: targetPort, queue: queue) { result in
            switch result {
            case .success(let stream): box.set((stream, nil))
            case .failure(let error): box.set((nil, error))
            }
            connected.signal()
        }
        if connected.wait(timeout: .now() + 20) == .timedOut {
            print("FAIL JLS/QUIC 握手超时")
            exit(3)
        }
        let (stream, error) = box.get
        if let error {
            print("FAIL 连接失败: \(error)")
            exit(1)
        }
        guard let stream else {
            print("FAIL 连接失败: 没有流")
            exit(1)
        }

        var payload = Data()
        payload.reserveCapacity(total)
        for i in 0..<total { payload.append(UInt8(i % 251)) }

        var received = Data()
        received.reserveCapacity(total)
        let done = DispatchSemaphore(value: 0)
        let result = Box<Error?>(nil)

        func readMore() {
            stream.receive(maximumLength: 65536) { data, eof, error in
                if let error {
                    result.set(error)
                    done.signal()
                    return
                }
                if let data { received.append(data) }
                if eof || received.count >= payload.count {
                    done.signal()
                    return
                }
                readMore()
            }
        }
        readMore()

        var offset = 0
        func sendMore() {
            if offset >= payload.count {
                stream.finishSend()
                return
            }
            let end = min(offset + 65536, payload.count)
            let chunk = payload.subdata(in: offset..<end)
            offset = end
            stream.send(chunk) { error in
                if let error {
                    result.set(error)
                    done.signal()
                    return
                }
                sendMore()
            }
        }
        sendMore()

        if done.wait(timeout: .now() + 60) == .timedOut {
            print("FAIL 回显超时（收到 \(received.count)/\(payload.count) 字节）")
            stream.cancel()
            exit(3)
        }
        if let error = result.get {
            print("FAIL 传输失败: \(error)")
            stream.cancel()
            exit(1)
        }
        guard received == payload else {
            print("FAIL 回显不一致（收到 \(received.count)/\(payload.count) 字节）")
            stream.cancel()
            exit(2)
        }
        stream.cancel()
        print("PASS shadowquic JLS + TCP \(payload.count)B 回显一致")
        exit(0)
    }
}

private final class Box<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var value: T

    init(_ value: T) { self.value = value }

    var get: T {
        lock.lock(); defer { lock.unlock() }
        return value
    }

    func set(_ newValue: T) {
        lock.lock(); value = newValue; lock.unlock()
    }
}
