import Foundation

setvbuf(stdout, nil, _IONBF, 0)

/// #import "RealityTLS.h"
/// 原生 REALITY / VLESS / vision 客户端自检（需要本机 xray REALITY 服务端）。
///
/// 用法：
///   reality-selftest <port> <sni> <publicKeyBase64URL> <shortIdHex> <uuid>
///                   <flow:vision|none> <targetHost> <targetPort> <bytes> [serverHost]
///
/// 覆盖：自写 TLS 1.3 握手 + REALITY 认证（session_id、临时证书 pin）、
/// VLESS 请求/响应头、vision 封帧（含 Direct 切换）、N 字节回显校验。

func selftestFail(_ message: String) -> Never {
    print("FAIL \(message)")
    exit(1)
}

func base64URLDecode(_ text: String) -> [UInt8]? {
    var s = text.replacingOccurrences(of: "-", with: "+")
        .replacingOccurrences(of: "_", with: "/")
    while s.count % 4 != 0 { s += "=" }
    return Data(base64Encoded: s).map { [UInt8]($0) }
}

func hexDecode(_ text: String) -> [UInt8]? {
    let t = text.trimmingCharacters(in: .whitespaces)
    guard t.count % 2 == 0 else { return nil }
    var out: [UInt8] = []
    var i = t.startIndex
    while i < t.endIndex {
        let j = t.index(i, offsetBy: 2)
        guard let byte = UInt8(t[i..<j], radix: 16) else { return nil }
        out.append(byte)
        i = j
    }
    return out
}

final class RealitySelfTest {
    let serverHost: String
    let serverPort: UInt16
    let sni: String
    let publicKey: [UInt8]
    let shortId: [UInt8]
    let uuid: [UInt8]
    let vision: Bool
    let targetHost: String
    let targetPort: UInt16
    let size: Int
    /// records 模式：把载荷切成一条条完整的 TLS 应用数据记录发送，
    /// 用来触发并验证 vision 的 Direct（绕过外层 TLS）切换。
    let records: Bool

    let queue = DispatchQueue(label: "reality.selftest")
    let started = Date()
    var payload: [UInt8] = []
    /// 记录模式下目标回显的是帧化后的字节流
    var expectedEcho: [UInt8] = []
    /// records 模式下目标先发来的伪造 ServerHello 不属于回显内容，前 127 字节跳过
    var skipInitial = 0
    var skipped = 0
    var recordsStarted = false
    var received = 0
    var firstMismatch = -1
    var mismatched = false
    let done = DispatchSemaphore(value: 0)
    var stream: RealityTLSStream!
    var visionLayer: RealityVision?
    var body: ProxyStream!

    init(args: [String]) {
        guard args.count >= 10,
              let serverPort = UInt16(args[1]),
              let publicKey = base64URLDecode(args[3]),
              let shortId = hexDecode(args[4]),
              let uuid = VLESSUUID.bytes(args[5]),
              let targetPort = UInt16(args[8]),
              let size = Int(args[9]) else {
            print("usage: reality-selftest <port> <sni> <publicKey> <shortId> <uuid> <vision|none> <host> <port> <bytes> [serverHost]")
            exit(2)
        }
        self.serverPort = serverPort
        self.sni = args[2]
        self.publicKey = publicKey
        self.shortId = shortId
        self.uuid = uuid
        self.vision = args[6].lowercased() == "vision"
        self.targetHost = args[7]
        self.targetPort = targetPort
        self.size = size
        self.serverHost = args.count > 10 ? args[10] : "127.0.0.1"
        self.records = args.count > 11 && args[11] == "records"
        if self.records { self.skipInitial = 127 + 4101 }
    }

    func run() {
        print("=== 原生 REALITY 自检 server=\(serverHost):\(serverPort) sni=\(sni) vision=\(vision) target=\(targetHost):\(targetPort) size=\(size) ===")
        guard let header = VLESSRequest.encode(uuid: uuid, command: 0x01,
                                               host: targetHost, port: targetPort,
                                               addons: vision ? VLESSAddons.vision : VLESSAddons.none) else {
            selftestFail("请求头编码失败")
        }
        stream = RealityTLSStream(host: serverHost, port: serverPort, sni: sni,
                                  publicKey: Data(publicKey), shortId: Data(shortId),
                                  alpn: ["h2", "http/1.1"])
        stream.failureHandler = { error in
            selftestFail("连接失败：\(error.localizedDescription)")
        }
        let adapter = RealityTLSProxyStream(stream: stream, queue: queue)
        if vision {
            let stripped = VLESSStream(inner: adapter)
            let layer = RealityVision(inner: stripped, switcher: stream, uuid: uuid, queue: queue)
            layer.onFailure = { error in
                selftestFail("vision 失败：\(error.localizedDescription)")
            }
            visionLayer = layer
            body = layer
            stream.sendBytes(Data(header)) { error in
                if let error { selftestFail("请求头发送失败：\(error.localizedDescription)") }
                layer.sendPrelude { error in
                    if let error { selftestFail("prelude 发送失败：\(error.localizedDescription)") }
                }
            }
        } else {
            body = VLESSStream(inner: adapter)
            stream.sendBytes(Data(header)) { error in
                if let error { selftestFail("请求头发送失败：\(error.localizedDescription)") }
            }
        }

        payload = (0..<size).map { UInt8(($0 * 31 + 7) & 0xff) }
        print("mode=\(records ? "records(Direct)" : "stream")")
        queue.async { self.pump() }
        if !records {
            send(Data(payload)) { error in
                if let error { selftestFail("载荷发送失败：\(error.localizedDescription)") }
                let ms = Int(Date().timeIntervalSince(self.started) * 1000)
                print("sent \(self.size) bytes in \(ms) ms, alpn=\(self.stream.negotiatedALPN)")
            }
        }
        if done.wait(timeout: .now() + 180) == .timedOut {
            selftestFail("超时（已收 \(received)/\(size)）")
        }
        let elapsed = Date().timeIntervalSince(started)
        guard !mismatched else { selftestFail("回显内容不一致") }
        print(String(format: "PASS %.2f MB/s（%.3f s）",
                     Double(size) / elapsed / 1_000_000, elapsed))
        exit(0)
    }

    /// 把 payload 切成 ≤4096 字节的完整 TLS 应用数据记录，逐条发送。
    func sendRecords() {
        let body = payload
        var offset = 0
        var count = 0
        let group = DispatchGroup()
        while offset < body.count {
            let end = min(offset + 4096, body.count)
            let chunk = Array(body[offset..<end])
            offset = end
            var record: [UInt8] = [0x17, 0x03, 0x03,
                                   UInt8((chunk.count >> 8) & 0xff),
                                   UInt8(chunk.count & 0xff)]
            record += chunk
            expectedEcho += record
            count += 1
            group.enter()
            send(Data(record)) { error in
                if let error { selftestFail("记录发送失败：\(error.localizedDescription)") }
                group.leave()
            }
        }
        let ms = Int(Date().timeIntervalSince(started) * 1000)
        print("sent \(count) app-data records in \(ms) ms, alpn=\(stream.negotiatedALPN)")
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        if let layer = visionLayer {
            layer.send(data, completion: completion)
        } else {
            body.send(data, completion: completion)
        }
    }

    func receive(maxLength: Int, completion: @escaping (Data?, Bool, Error?) -> Void) {
        body.receive(maximumLength: maxLength, completion: completion)
    }

    func pump() {
        receive(maxLength: 65536) { data, eof, error in
            self.queue.async {
                if let error {
                    selftestFail("接收失败（已收 \(self.received)）：\(error.localizedDescription)")
                }
                if let data, !data.isEmpty {
                    var bytes = [UInt8](data)
                    if self.skipped < self.skipInitial {
                        let n = min(self.skipInitial - self.skipped, bytes.count)
                        self.skipped += n
                        bytes.removeFirst(n)
                    }
                    let expected = self.records ? self.expectedEcho : self.payload
                    for (index, byte) in bytes.enumerated() {
                        let expect = expected[(self.received + index) % expected.count]
                        if byte != expect {
                            if self.firstMismatch < 0 {
                                self.firstMismatch = self.received + index
                                print("first mismatch at \(self.firstMismatch): got=\(String(format: "%02x", byte)) want=\(String(format: "%02x", expect))")
                            }
                            self.mismatched = true
                        }
                    }
                    self.received += bytes.count
                    if self.records, !self.recordsStarted, self.skipped > 0 {
                        self.recordsStarted = true
                        self.sendRecords()
                    }
                }
                if self.received >= self.size {
                    self.done.signal()
                    return
                }
                if eof {
                    selftestFail("对端提前 EOF（已收 \(self.received)/\(self.size)）")
                }
                self.pump()
            }
        }
    }
}

RealitySelfTest(args: CommandLine.arguments).run()
