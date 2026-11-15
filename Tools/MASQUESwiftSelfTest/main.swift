// MASQUEDialer / MASQUEUDPTransport 的 Swift 层自检。
//
// 用最小协议桩替代 ne/Proxy/Dialer.swift 里的 protocol（只为了让这个
// 自检能单独编译），直接编译真实的 ne/Proxy/MASQUEDialer.swift 和
// MASQUEC.mm，验证：
//   - supports() 对 h3-l4proxy 返回 true、对默认 CONNECT-IP 返回 false
//   - ProxyDialer.connect() → MASQUEProxyStream → HTTP/3 CONNECT TCP 回显
//   - udpTransport() → MASQUEUDPTransport → CONNECT-UDP 回显
//
// 用法与服务端见 scripts/run-masque-selftest.sh。

import Foundation

// ── 生产代码依赖的最小桩 ────────────────────────────────────────────────

protocol ProxyStream: AnyObject {
    func send(_ data: Data, completion: @escaping (Error?) -> Void)
    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void)
    func finishSend()
    func cancel()
    var onFailure: ((Error) -> Void)? { get set }
}

protocol ProxyDialer: AnyObject {
    static var types: [String] { get }
    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool
    init(name: String, config: [String: String], maps: [String: [String: String]])
    func connect(host: String, port: UInt16, queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void)
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport?
}

extension ProxyDialer {
    static func supports(config: [String: String],
                         maps: [String: [String: String]] = [:]) -> Bool { true }
    func udpTransport(host: String, port: UInt16,
                      queue: DispatchQueue) -> UDPFlowTransport? { nil }
}

enum DialerError: LocalizedError {
    case badConfig(String)
    case transport(String)
    case rejected(String)

    var errorDescription: String? {
        switch self {
        case .badConfig(let s): return "配置无效：\(s)"
        case .transport(let s): return "连接失败：\(s)"
        case .rejected(let s): return "代理拒绝：\(s)"
        }
    }
}

extension Dictionary where Key == String, Value == String {
    func bool(_ key: String) -> Bool {
        ["true", "1", "yes"].contains((self[key] ?? "").lowercased())
    }
}

protocol UDPFlowTransport: AnyObject {
    func send(_ payload: Data, host: String, port: UInt16) -> Error?
    func receive() -> (payload: Data, address: String)?
    func close()
}

enum Diag {
    static func log(_ tag: String, _ message: String) {
        NSLog("[\(tag)] \(message)")
    }
}

enum SDPDialerLog {
    static func log(_ s: String) { Diag.log("sdp", s) }
}

// ── 自检 ────────────────────────────────────────────────────────────────

final class TCPEchoTest: @unchecked Sendable {
    private let stream: ProxyStream
    private let total: Int
    private let done: DispatchSemaphore
    private var received = Data()
    private var sent = 0

    init(stream: ProxyStream, total: Int, done: DispatchSemaphore) {
        self.stream = stream
        self.total = total
        self.done = done
    }

    func start() {
        readNext()
        sendNext()
    }

    private func readNext() {
        stream.receive(maximumLength: 65536) { [self] data, eof, error in
            if let error {
                print("FAIL swift tcp receive: \(error.localizedDescription)")
                done.signal()
                return
            }
            if let data { received.append(data) }
            if eof {
                if received.count != total {
                    print("FAIL swift tcp length \(received.count) != \(total)")
                    done.signal()
                    return
                }
                let bytes = [UInt8](received)
                for i in 0..<total where bytes[i] != UInt8(i % 251) {
                    print("FAIL swift tcp payload mismatch at \(i)")
                    done.signal()
                    return
                }
                print("PASS swift ProxyDialer HTTP/3 CONNECT echo \(total) bytes")
                stream.cancel()
                done.signal()
                return
            }
            readNext()
        }
    }

    private func sendNext() {
        if sent >= total {
            stream.finishSend()
            return
        }
        let n = min(65536, total - sent)
        let start = sent
        var payload = Data(count: n)
        payload.withUnsafeMutableBytes { raw in
            let out = raw.bindMemory(to: UInt8.self)
            for i in 0..<n { out[i] = UInt8((start + i) % 251) }
        }
        sent += n
        stream.send(payload) { [self] error in
            if let error {
                print("FAIL swift tcp send: \(error.localizedDescription)")
                done.signal()
                return
            }
            sendNext()
        }
    }
}

let args = CommandLine.arguments
guard args.count >= 8 else {
    FileHandle.standardError.write(Data(
        "usage: masque-swift-selftest <server> <port> <serverPubB64> "
        .utf8))
    FileHandle.standardError.write(Data(
        "<clientPrivB64> <tcpPort> <udpPort> <totalBytes>\n".utf8))
    exit(1)
}

let server = args[1]
let port = UInt16(args[2]) ?? 0
let serverPublicKey = args[3]
let clientPrivateKey = args[4]
let tcpPort = UInt16(args[5]) ?? 0
let udpPort = UInt16(args[6]) ?? 0
let total = Int(args[7]) ?? 0

let config: [String: String] = [
    "server": server,
    "port": String(port),
    "private-key": clientPrivateKey,
    "public-key": serverPublicKey,
    "network": "h3-l4proxy",
    "udp": "true",
]
var l3Config = config
l3Config["network"] = ""

guard MASQUEDialer.supports(config: config) else {
    print("FAIL supports(h3-l4proxy) == false")
    exit(2)
}
guard !MASQUEDialer.supports(config: l3Config) else {
    print("FAIL supports(CONNECT-IP L3) == true（应交给 Go）")
    exit(2)
}
print("PASS supports: h3-l4proxy=true, CONNECT-IP L3=false")

let dialer = MASQUEDialer(name: "test", config: config, maps: [:])
let queue = DispatchQueue(label: "masque.swift.selftest")
let tcpDone = DispatchSemaphore(value: 0)

dialer.connect(host: "127.0.0.1", port: tcpPort, queue: queue) { result in
    switch result {
    case .failure(let error):
        print("FAIL swift tcp open: \(error.localizedDescription)")
        tcpDone.signal()
    case .success(let stream):
        TCPEchoTest(stream: stream, total: total, done: tcpDone).start()
    }
}

if tcpDone.wait(timeout: .now() + 30) == .timedOut {
    print("FAIL swift tcp timeout")
    exit(3)
}

guard let transport = dialer.udpTransport(host: "127.0.0.1", port: udpPort,
                                          queue: queue) else {
    print("FAIL udpTransport == nil")
    exit(2)
}
let payload = Data(repeating: 0x5A, count: 64)
if let error = transport.send(payload, host: "127.0.0.1", port: udpPort) {
    print("FAIL swift udp send: \(error.localizedDescription)")
    exit(2)
}
let udpDone = DispatchSemaphore(value: 0)
DispatchQueue.global().async {
    if let reply = transport.receive() {
        if reply.payload == payload {
            print("PASS swift MASQUEUDPTransport CONNECT-UDP echo 64 bytes")
        } else {
            print("FAIL swift udp payload mismatch \(reply.payload.count) bytes")
            exit(2)
        }
    } else {
        print("FAIL swift udp receive returned nil")
        exit(2)
    }
    transport.close()
    udpDone.signal()
}
if udpDone.wait(timeout: .now() + 20) == .timedOut {
    print("FAIL swift udp timeout")
    exit(3)
}

print("PASS masque swift dialer + udp transport")
exit(0)
