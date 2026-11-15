// VMessDialer（原生 VMess）自检。
//
// 用法：
//   vmess-selftest <server> <port> <uuid> <alterId> <cipher> \
//                  <targetHost> <targetPort> <totalBytes> [network] [ws-path|grpc-service]
//
// 通过 VMess 服务端连到本地 TCP echo，发 totalBytes 并逐字节比对回显。

import Foundation

/// SSRandom 在 ShadowsocksDialer.swift 里；自检只用到随机字节，这里给最小实现，
/// 避免把整条 Shadowsocks 运行时拖进来。
enum SSRandom {
    static func bytes(_ count: Int) -> Data {
        Data((0..<max(0, count)).map { _ in UInt8.random(in: 0...255) })
    }
}

// 生产代码依赖的最小桩（Dialer.swift 会带入整个注册表）
protocol UDPFlowTransport: AnyObject {
    func send(_ payload: Data, host: String, port: UInt16) -> Error?
    func receive() -> (payload: Data, address: String)?
    func close()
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

/// 旧认证请求头的固定向量（由 Go sing-vmess 的 Key/AlterId/CFB 实现生成）：
///   uuid   = b831381d-6324-4d53-ad4f-8cda48b30811
///   ts     = 1700000000
///   nonce  = 00..0f，key = 10..1f，responseHeader = 0x42，
///   option = ChunkStream，security = aes-128-gcm，目标 127.0.0.1:19101
func runVectorCheck() -> Bool {
    guard let uuid = VLESSUUID.bytes("b831381d-6324-4d53-ad4f-8cda48b30811") else {
        print("FAIL uuid"); return false
    }
    let cmdKey = VMessCrypto.commandKey(uuid: uuid)
    let alterKey = VMessCrypto.alterKey(uuid: uuid)
    let requestNonce = Data((0..<16).map { UInt8($0) })
    let requestKey = Data((0..<16).map { UInt8(0x10 + $0) })
    let address = V2RayAddress.encode(host: "127.0.0.1", port: 19101) ?? []
    let header = VMessDialer.requestHeader(
        requestNonce: requestNonce, requestKey: requestKey,
        responseHeader: 0x42, option: 0x01, security: .aes128gcm,
        paddingLength: 0, address: address)
    guard let wire = VMessDialer.legacyHandshake(
        cmdKey: cmdKey, uuid: uuid, header: header, timestamp: 1_700_000_000) else {
        print("FAIL legacyHandshake"); return false
    }
    func hex(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }
    let expectedKey = "b50d916ac0cec067981af8e5f38a758f"
    let expectedAlter = "5a07183412d5980a72ac845d5568d17d"
    let expectedWire = "56e8c2bc23bffa8fcc79da1aea97bcaa"
        + "18f036e9be34286ce571390b9e2b86b06695bd191c0d89bf2f"
        + "3eed1acc9fc9fdf16e906f2a8c0f2b24cba41c558e40d9b5"
    var ok = true
    func check(_ name: String, _ got: String, _ want: String) {
        if got == want { print("  PASS  \(name)") }
        else { print("  FAIL  \(name)：got \(got) want \(want)"); ok = false }
    }
    check("cmdKey", hex(cmdKey), expectedKey)
    check("alterKey", hex(alterKey), expectedAlter)
    check("旧认证握手逐字节", hex(wire), expectedWire)
    return ok
}

let args = CommandLine.arguments
if args.count >= 2 && args[1] == "--vector" {
    exit(runVectorCheck() ? 0 : 2)
}
guard args.count >= 9 else {
    FileHandle.standardError.write(Data(
        ("usage: vmess-selftest <server> <port> <uuid> <alterId> <cipher> "
         + "<targetHost> <targetPort> <totalBytes>\n").utf8))
    exit(1)
}

// 可选：network [tcp/ws/grpc] 与对应参数（ws-path / grpc-service-name）
let config: [String: String] = {
    var c: [String: String] = [
        "server": args[1], "port": args[2], "uuid": args[3],
        "alterId": args[4], "cipher": args[5],
    ]
    if args.count > 9, !args[9].isEmpty { c["network"] = args[9] }
    if args.count > 10, !args[10].isEmpty {
        if (c["network"] ?? "tcp") == "grpc" {
            c["grpc-service-name"] = args[10]
        } else if (c["network"] ?? "tcp") == "ws" {
            c["ws-path"] = args[10]
        }
    }
    return c
}()
guard VMessDialer.supports(config: config) else {
    print("FAIL VMessDialer.supports == false")
    exit(2)
}
let dialer = VMessDialer(name: "vmess-selftest", config: config, maps: [:])
let targetHost = args[6]
let targetPort = UInt16(args[7]) ?? 0
let total = Int(args[8]) ?? 0
let queue = DispatchQueue(label: "vmess.selftest")

final class VMessTest: @unchecked Sendable {
    private let stream: ProxyStream
    private let total: Int
    private let done = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var received = Data()
    private var sent = 0
    private var verified = false
    private var failure: String?

    init(stream: ProxyStream, total: Int) {
        self.stream = stream
        self.total = total
    }

    func start() {
        readNext()
        sendNext()
    }

    func wait() -> String? {
        _ = done.wait(timeout: .now() + 60)
        lock.lock(); defer { lock.unlock() }
        return failure
    }

    private func fail(_ message: String) {
        lock.lock()
        if failure == nil { failure = message }
        lock.unlock()
        stream.cancel()
        done.signal()
    }

    private func readNext() {
        stream.receive(maximumLength: 65536) { [weak self] data, eof, error in
            guard let self else { return }
            if let error {
                self.fail("receive: \(error.localizedDescription)")
                return
            }
            self.lock.lock()
            if let data { self.received.append(data) }
            let count = self.received.count
            self.lock.unlock()
            if count > self.total {
                self.fail("回显超过 \(self.total)B")
                return
            }
            if count == self.total && !self.verified {
                self.verified = true
                self.lock.lock()
                let bytes = [UInt8](self.received)
                self.lock.unlock()
                for i in 0..<self.total where bytes[i] != UInt8((i * 7 + 11) % 251) {
                    self.fail("第 \(i) 字节不一致")
                    return
                }
                print("PASS VMess echo \(self.total)B "
                    + "(alterId=\(config["alterId"]!)/\(config["cipher"]!)/"
                    + "\(config["network"] ?? "tcp"))")
                self.stream.cancel()
                self.done.signal()
                return
            }
            if eof {
                self.fail("提前 EOF，只收到 \(count)B")
                return
            }
            self.readNext()
        }
    }

    private func sendNext() {
        if sent >= total { return }
        let n = min(32768, total - sent)
        let start = sent
        var payload = Data(count: n)
        payload.withUnsafeMutableBytes { raw in
            let out = raw.bindMemory(to: UInt8.self)
            for i in 0..<n { out[i] = UInt8(((start + i) * 7 + 11) % 251) }
        }
        sent += n
        stream.send(payload) { [weak self] error in
            guard let self else { return }
            if let error {
                self.fail("send: \(error.localizedDescription)")
                return
            }
            self.sendNext()
        }
    }
}

final class RunnerSlot: @unchecked Sendable {
    private let lock = NSLock()
    private var value: VMessTest?
    func set(_ runner: VMessTest) { lock.lock(); value = runner; lock.unlock() }
    var get: VMessTest? { lock.lock(); defer { lock.unlock() }; return value }
}

let slot = RunnerSlot()
dialer.connect(host: targetHost, port: targetPort, queue: queue) { result in
    switch result {
    case .failure(let error):
        print("FAIL connect: \(error.localizedDescription)")
        exit(2)
    case .success(let stream):
        let runner = VMessTest(stream: stream, total: total)
        slot.set(runner)
        runner.start()
    }
}
while slot.get == nil { usleep(1000) }
if let failure = slot.get!.wait() {
    print("FAIL \(failure)")
    exit(2)
}
exit(0)
