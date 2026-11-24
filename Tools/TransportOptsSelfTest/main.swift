import Foundation

setvbuf(stdout, nil, _IONBF, 0)

/// 传输层选项自检探针。
///
/// 直接链接 `ne/Proxy` 里的真实实现（WebSocket / GRPCTransport / TransportLayer /
/// VLESSDialer / VMessDialer）与 `macapp/Core` 的 ProfileYAML，所以「YAML →
/// Profile.Proxy.maps → 线上字节」整条链路都被覆盖。
///
/// 用法：
///   transport-opts-probe ws <yaml> <name> <host> <port> <sizes 逗号分隔>
///   transport-opts-probe ws-neg <yaml> <name> <host> <port>     连接必须失败
///   transport-opts-probe ws-options <yaml> <name>               打印解析出的 ws 选项
///   transport-opts-probe ws-request <yaml> <name> <earlyBytes>  打印 Upgrade 请求
///   transport-opts-probe supports                               静态判定矩阵
///   transport-opts-probe grpc <yaml> <name> <payloadBytes>      连 h2c 服务端回显
///   transport-opts-probe grpc-ping <yaml> <name> <payloadBytes> 等 PING 后再回显
///   transport-opts-probe grpc-ping-timeout <yaml> <name> <waitSec>
///                                                              服务端不回 ACK，必须失败

private final class Counter: @unchecked Sendable {
    var value = 0
}
private let failures = Counter()

private func out(_ s: String) {
    FileHandle.standardError.write(Data((s + "\n").utf8))
}

private func fail(_ message: String) -> Never {
    out("FAIL \(message)")
    exit(1)
}

private final class Box<T>: @unchecked Sendable {
    var value: T?
}

/// 并发收集开流结果（池化用例）。
private final class ResultCollector: @unchecked Sendable {
    private let lock = NSLock()
    private var items: [Result<ProxyStream, Error>] = []
    func append(_ result: Result<ProxyStream, Error>) {
        lock.lock(); items.append(result); lock.unlock()
    }
    var all: [Result<ProxyStream, Error>] {
        lock.lock(); defer { lock.unlock() }; return items
    }
}

private func dice(_ size: Int, seed: UInt8) -> Data {
    var data = Data(capacity: size)
    var state = seed
    for _ in 0..<size {
        data.append(state)
        state = state &* 13 &+ 7
    }
    return data
}

private func loadProxy(_ yamlPath: String, _ name: String) -> Profile.Proxy {
    guard let text = try? String(contentsOfFile: yamlPath, encoding: .utf8) else {
        fail("读不到 YAML：\(yamlPath)")
    }
    let profile = ProfileYAML.parse(text)
    guard let proxy = profile.proxies.first(where: { $0.name == name }) else {
        fail("YAML 里没有节点 \(name)（实际：\(profile.proxies.map(\.name))）")
    }
    return proxy
}

private func makeDialer(_ proxy: Profile.Proxy) -> ProxyDialer {
    switch proxy.type.lowercased() {
    case "vless":
        return VLESSDialer(name: proxy.name, config: proxy.fields, maps: proxy.maps)
    case "vmess":
        return VMessDialer(name: proxy.name, config: proxy.fields, maps: proxy.maps)
    default:
        fail("探针只支持 vless/vmess，实际 type=\(proxy.type)")
    }
}

private func connect(_ dialer: ProxyDialer, host: String, port: UInt16,
                     queue: DispatchQueue) -> Result<ProxyStream, Error> {
    let sem = DispatchSemaphore(value: 0)
    let box = Box<Result<ProxyStream, Error>>()
    dialer.connect(host: host, port: port, queue: queue) { result in
        box.value = result
        sem.signal()
    }
    guard sem.wait(timeout: .now() + 20) == .success, let result = box.value else {
        return .failure(DialerError.transport("连接超时"))
    }
    return result
}

// MARK: - ws 端到端

private func runWSCases(yaml: String, name: String, host: String, port: UInt16,
                        sizes: [Int]) {
    let proxy = loadProxy(yaml, name)
    let dialer = makeDialer(proxy)
    let queue = DispatchQueue(label: "ws-probe")
    switch connect(dialer, host: host, port: port, queue: queue) {
    case .failure(let error):
        fail("连接失败：\(error.localizedDescription)")
    case .success(let stream):
        for size in sizes {
            let payload = dice(size, seed: UInt8(truncatingIfNeeded: size))
            stream.send(payload) { error in
                if let error { out("FAIL 发送 \(size)B：\(error)") }
            }
            let sem = DispatchSemaphore(value: 0)
            let box = Box<Result<Data?, Error>>()
            StreamRead.exactly(stream: stream, size) { result in
                box.value = result
                sem.signal()
            }
            guard sem.wait(timeout: .now() + 20) == .success else {
                fail("\(size)B 回显超时")
            }
            switch box.value {
            case .success(.some(let echoed)) where echoed == payload:
                out("PASS \(proxy.type) ws headers \(size)B 回显一致")
            case .success(.some(let echoed)):
                fail("\(size)B 回显不一致（拿到 \(echoed.count)B）")
            case .success(.none):
                fail("\(size)B 连接被对端关闭")
            case .failure(let error):
                fail("\(size)B 读取失败：\(error)")
            case nil:
                fail("\(size)B 没有回调")
            }
        }
        stream.cancel()
    }
}

private func runWSNegative(yaml: String, name: String, host: String, port: UInt16) {
    let proxy = loadProxy(yaml, name)
    let dialer = makeDialer(proxy)
    let queue = DispatchQueue(label: "ws-neg-probe")
    switch connect(dialer, host: host, port: port, queue: queue) {
    case .success:
        fail("缺少必需 header 的连接竟然成功了（校验代理没拦住）")
    case .failure(let error):
        out("PASS 缺少 header 的连接被拒绝：\(error.localizedDescription)")
    }
}

private func runWSOptions(yaml: String, name: String) {
    let proxy = loadProxy(yaml, name)
    let options = WebSocketOptions.make(config: proxy.fields, maps: proxy.maps,
                                        server: proxy.fields["server"] ?? "",
                                        sni: proxy.fields["sni"] ?? "")
    out("PATH=\(options.path)")
    out("HOST=\(options.host)")
    out("EARLY_MAX=\(options.maxEarlyData)")
    out("EARLY_HEADER=\(options.earlyDataHeaderName)")
    for (header, value) in options.headers {
        out("HEADER \(header)=\(value)")
    }
    if let error = options.validationError { out("VALIDATION_ERROR=\(error)") }
}

private func runWSRequest(yaml: String, name: String, earlyBytes: Int) {
    let proxy = loadProxy(yaml, name)
    let options = WebSocketOptions.make(config: proxy.fields, maps: proxy.maps,
                                        server: proxy.fields["server"] ?? "",
                                        sni: proxy.fields["sni"] ?? "")
    let request = WebSocket.makeRequest(options: options, key: "dGVzdC1rZXk=",
                                        earlyData: dice(earlyBytes, seed: 1))
    out(String(data: request, encoding: .utf8) ?? "")
}

// MARK: - supports 矩阵

private func runSupports() {
    func supports(_ type: String, _ config: [String: String],
                  _ maps: [String: [String: String]]) -> Bool {
        switch type {
        case "vless": return VLESSDialer.supports(config: config, maps: maps)
        case "vmess": return VMessDialer.supports(config: config, maps: maps)
        default: return false
        }
    }
    func check(_ label: String, _ ok: Bool, _ detail: @autoclosure () -> String = "") {
        if ok {
            out("PASS \(label)")
        } else {
            failures.value += 1
            let extra = detail()
            out("FAIL \(label)\(extra.isEmpty ? "" : "：\(extra)")")
        }
    }
    let base = ["server": "127.0.0.1", "port": "443",
                "uuid": "b831381d-6324-4d53-ad4f-8cda48b30811"]
    var vmessWS = base
    vmessWS["network"] = "ws"
    let wsHeaders = ["ws-opts": ["path": "/p", "headers.Host": "a.example.com",
                                 "headers.X-Foo": "b"]]
    check("vmess ws-opts.headers 支持", supports("vmess", vmessWS, wsHeaders))
    check("vless ws-opts.headers 支持", supports("vless", vmessWS, wsHeaders))
    var vlessWS = base
    vlessWS["network"] = "ws"
    check("vless ws-opts.headers 支持（显式 uuid）", supports("vless", vlessWS, wsHeaders))
    check("vmess ws 允许改 Host 的 early data header 名",
          supports("vmess", vmessWS,
                   ["ws-opts": ["path": "/p", "max-early-data": "2048",
                                "early-data-header-name": "Sec-WebSocket-Protocol"]]))
    check("vmess ws max-early-data 为负 → 拒绝",
          !supports("vmess", vmessWS, ["ws-opts": ["max-early-data": "-1"]]))
    check("vmess ws header 值含换行 → 拒绝",
          !supports("vmess", vmessWS,
                    ["ws-opts": ["headers.X": "a\r\nb"]]))
    var vmessTCP = base
    vmessTCP["network"] = "tcp"
    check("vmess tcp 带 early data → 拒绝",
          !supports("vmess", vmessTCP, ["ws-opts": ["max-early-data": "2048"]]))
    var vlessTCP = base
    vlessTCP["network"] = "tcp"
    check("vless tcp 带 early data → 拒绝",
          !supports("vless", vlessTCP, ["ws-opts": ["max-early-data": "2048"]]))
    check("vless ws 带 early data → 支持",
          supports("vless", vlessWS, ["ws-opts": ["max-early-data": "2048"]]))
    var vlessHU = base
    vlessHU["network"] = "httpupgrade"
    check("vless httpupgrade 带 early data → 拒绝（该传输未实现）",
          !supports("vless", vlessHU, ["ws-opts": ["max-early-data": "2048"]]))

    var grpc = base
    grpc["network"] = "grpc"
    check("vmess grpc-user-agent 支持",
          supports("vmess", grpc, ["grpc-opts": ["grpc-user-agent": "x/1.0"]]))
    check("vless grpc-opts grpc-user-agent 支持",
          supports("vless", grpc, ["grpc-opts": ["grpc-user-agent": "x/1.0"]]))
    check("vmess grpc ping-interval 支持",
          supports("vmess", grpc, ["grpc-opts": ["ping-interval": "30"]]))
    check("vmess grpc max-connections=4 → 支持（连接池）",
          supports("vmess", grpc, ["grpc-opts": ["max-connections": "4"]]))
    check("vless grpc min-streams=2 → 支持（连接池）",
          supports("vless", grpc, ["grpc-opts": ["min-streams": "2"]]))
    check("vless grpc max-streams=8 → 支持（连接池）",
          supports("vless", grpc, ["grpc-opts": ["max-streams": "8"]]))
    check("vmess grpc 三个 pool 参数组合 → 支持",
          supports("vmess", grpc, ["grpc-opts": ["max-connections": "2",
                                                  "min-streams": "2",
                                                  "max-streams": "4"]]))
    check("vmess grpc max-connections=0 → 支持（视为未设）",
          supports("vmess", grpc, ["grpc-opts": ["max-connections": "0"]])
          && !GRPCOptions.make(config: grpc, maps: ["grpc-opts": ["max-connections": "0"]]).poolingRequested)
    check("vmess grpc max-connections=-1 → 拒绝",
          !supports("vmess", grpc, ["grpc-opts": ["max-connections": "-1"]]))
    check("vmess grpc max-streams=0 → 支持（视为未设）",
          supports("vmess", grpc, ["grpc-opts": ["max-streams": "0"]])
          && !GRPCOptions.make(config: grpc, maps: ["grpc-opts": ["max-streams": "0"]]).poolingRequested)
    check("vmess grpc min-streams=3 > max-streams=2 → 拒绝",
          !supports("vmess", grpc, ["grpc-opts": ["min-streams": "3",
                                                  "max-streams": "2"]]))
    check("vmess grpc min-streams=-1 → 拒绝",
          !supports("vmess", grpc, ["grpc-opts": ["min-streams": "-1"]]))
    check("vmess grpc max-connections=abc → 拒绝",
          !supports("vmess", grpc, ["grpc-opts": ["max-connections": "abc"]]))
    var vlessReality = base
    vlessReality["network"] = "grpc"
    vlessReality["server"] = "127.0.0.1"
    check("vless REALITY + grpc 连接池 → 拒绝（REALITY 未接池）",
          !supports("vless", vlessReality,
                    ["reality-opts": ["public-key": String(repeating: "A", count: 43),
                                      "short-id": "0123"],
                     "grpc-opts": ["max-connections": "1"]]))
    check("vmess grpc ping-interval 非数字 → 拒绝",
          !supports("vmess", grpc, ["grpc-opts": ["ping-interval": "abc"]]))

    var xhttp = base
    xhttp["network"] = "xhttp"
    check("vless xhttp-opts.headers 支持（任意头 + Host 覆盖）",
          supports("vless", xhttp,
                   ["xhttp-opts": ["headers.Host": "a",
                                   "headers.X-Test": "1"]]))
    check("vless xhttp-opts.headers 值含 CRLF → 拒绝",
          !supports("vless", xhttp,
                    ["xhttp-opts": ["headers.X-Test": "a\r\nb"]]))
    check("vless xhttp 未实现字段（x-padding-bytes）→ 拒绝",
          !supports("vless", xhttp,
                    ["xhttp-opts": ["x-padding-bytes": "100"]]))
    check("vless xhttp 未实现字段（download-settings.path）→ 拒绝",
          !supports("vless", xhttp,
                    ["xhttp-opts": ["download-settings.path": "/d"]]))
    check("vless xhttp xmux（reuse-settings.max-connections）→ 支持",
          supports("vless", xhttp,
                   ["xhttp-opts": ["reuse-settings.max-connections": "2"]]))
    check("vless xhttp xmux 非法值（max-concurrency=1-2）→ 拒绝",
          !supports("vless", xhttp,
                    ["xhttp-opts": ["reuse-settings.max-concurrency": "1-2"]]))
    var xhttpReality = xhttp
    xhttpReality["tls"] = "true"
    xhttpReality["sni"] = "a.com"
    check("vless xhttp REALITY + xmux → 拒绝",
          !supports("vless", xhttpReality,
                    ["reality-opts": ["public-key": String(repeating: "A", count: 43),
                                      "short-id": "0123"],
                     "xhttp-opts": ["reuse-settings.max-connections": "1"]]))

    // grpcBaseKey：等长不同 ECH / 客户端证书必须产生不同 key，相同配置保持一致。
    let echA = ProxyTLS(serverName: "a.example.com", skipVerify: false, alpn: ["h2"],
                        echConfigList: Data([0x00, 0x04, 0xAA, 0xBB, 0xCC, 0xDD]))
    let echB = ProxyTLS(serverName: "a.example.com", skipVerify: false, alpn: ["h2"],
                        echConfigList: Data([0x00, 0x04, 0x11, 0x22, 0x33, 0x44]))
    let echASame = ProxyTLS(serverName: "a.example.com", skipVerify: false, alpn: ["h2"],
                            echConfigList: Data([0x00, 0x04, 0xAA, 0xBB, 0xCC, 0xDD]))
    let keyEchA = TransportLayer.grpcBaseKey(server: "1.2.3.4", port: 443, tls: echA)
    let keyEchB = TransportLayer.grpcBaseKey(server: "1.2.3.4", port: 443, tls: echB)
    let keyEchASame = TransportLayer.grpcBaseKey(server: "1.2.3.4", port: 443, tls: echASame)
    check("grpcBaseKey 等长不同 echConfigList 生成不同 key 且相同内容一致",
          keyEchA != keyEchB && keyEchA == keyEchASame,
          "echA=\(keyEchA) echB=\(keyEchB)")

    let certA = ProxyTLS(serverName: "a.example.com", skipVerify: false, alpn: ["h2"],
                         clientCertificatePEM: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----")
    let certB = ProxyTLS(serverName: "a.example.com", skipVerify: false, alpn: ["h2"],
                         clientCertificatePEM: "-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----")
    let certASame = ProxyTLS(serverName: "a.example.com", skipVerify: false, alpn: ["h2"],
                             clientCertificatePEM: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----")
    let keyCertA = TransportLayer.grpcBaseKey(server: "1.2.3.4", port: 443, tls: certA)
    let keyCertB = TransportLayer.grpcBaseKey(server: "1.2.3.4", port: 443, tls: certB)
    let keyCertASame = TransportLayer.grpcBaseKey(server: "1.2.3.4", port: 443, tls: certASame)
    check("grpcBaseKey 等长不同 clientCertificatePEM 生成不同 key 且相同内容一致",
          keyCertA != keyCertB && keyCertA == keyCertASame,
          "certA=\(keyCertA) certB=\(keyCertB)")

    // GRPCTransport HPACK 7-bit 前缀整数编码（126/127/128/300B）与 8 字节 GOAWAY
    let s126 = String(repeating: "a", count: 126)
    let s127 = String(repeating: "b", count: 127)
    let s128 = String(repeating: "c", count: 128)
    let s300 = String(repeating: "d", count: 300)
    var enc126 = Data(); HTTP2Stream.appendHPACKString(s126, to: &enc126)
    var enc127 = Data(); HTTP2Stream.appendHPACKString(s127, to: &enc127)
    var enc128 = Data(); HTTP2Stream.appendHPACKString(s128, to: &enc128)
    var enc300 = Data(); HTTP2Stream.appendHPACKString(s300, to: &enc300)
    check("HPACK 7-bit 整数 126B 保持单字节前缀 0x7e",
          enc126.count == 1 + 126 && enc126[0] == 0x7e)
    check("HPACK 7-bit 整数 127B 编码为 [0x7f, 0x00]",
          enc127.count == 2 + 127 && enc127[0] == 0x7f && enc127[1] == 0x00)
    check("HPACK 7-bit 整数 128B 编码为 [0x7f, 0x01]",
          enc128.count == 2 + 128 && enc128[0] == 0x7f && enc128[1] == 0x01)
    check("HPACK 7-bit 整数 300B 编码为 [0x7f, 0xad, 0x01]",
          enc300.count == 3 + 300 && enc300[0] == 0x7f && enc300[1] == 0xad && enc300[2] == 0x01)
    let hSingle = HTTP2Stream.headersPayload(path: "/\(s127)/Tun", host: "h", scheme: "http",
                                             method: "POST", headers: [("user-agent", s300)])
    let hPool = GRPCPoolConnection.headerBlock([( "user-agent", s300 ), (":path", "/\(s128)/Tun")])
    check("HTTP2Stream.headersPayload 与 GRPCPoolConnection.headerBlock 支持 >=127B/300B header",
          !hSingle.isEmpty && !hPool.isEmpty)
    let goaway = GRPCPoolConnection.goawayPayload()
    check("GRPCPoolConnection.goawayPayload 长度=8 且 ErrorCode=NO_ERROR(0)",
          goaway.count == 8 && goaway.suffix(4) == Data([0, 0, 0, 0]),
          "len=\(goaway.count)")

    // T-09: H2Options 逗号多 host 拆分
    let h2Multi = H2Options.make(config: [:], maps: ["h2-opts": ["host": "a.example.com, b.example.com", "path": "p"]],
                                 server: "1.2.3.4", sni: "sni.example.com")
    check("H2Options 逗号多 host 取首个有效项", h2Multi.host == "a.example.com" && h2Multi.path == "/p",
          "host=\(h2Multi.host) path=\(h2Multi.path)")

    // T-09: HTTP2Stream 内存 mock（.raw 16000 帧不死锁 / 非 200 报错 / 远端半关闭不杀写侧 / cancel 排空）
    final class MockH2Pipe: ProxyStream, @unchecked Sendable {
        var onFailure: ((Error) -> Void)?
        private let lock = NSLock()
        private var inbound: [Data] = []
        private var pendingRecv: ((Data?, Bool, Error?) -> Void)?
        var onSend: ((Data) -> Void)?
        var closed = false

        func feed(_ data: Data) {
            lock.lock()
            if let cb = pendingRecv {
                pendingRecv = nil
                lock.unlock()
                cb(data, false, nil)
                return
            }
            inbound.append(data)
            lock.unlock()
        }

        func send(_ data: Data, completion: @escaping (Error?) -> Void) {
            onSend?(data)
            completion(nil)
        }
        func receive(maximumLength: Int, completion: @escaping (Data?, Bool, Error?) -> Void) {
            lock.lock()
            if !inbound.isEmpty {
                let d = inbound.removeFirst()
                lock.unlock()
                completion(d, false, nil)
                return
            }
            pendingRecv = completion
            lock.unlock()
        }
        func finishSend() {}
        func cancel() {
            lock.lock(); closed = true; let cb = pendingRecv; pendingRecv = nil; lock.unlock()
            cb?(nil, true, nil)
        }
    }

    func makeH2Frame(type: UInt8, flags: UInt8, sid: UInt32, payload: Data) -> Data {
        var out = Data(capacity: 9 + payload.count)
        let len = payload.count
        out.append(UInt8((len >> 16) & 0xff))
        out.append(UInt8((len >> 8) & 0xff))
        out.append(UInt8(len & 0xff))
        out.append(type); out.append(flags)
        out.append(UInt8((sid >> 24) & 0x7f))
        out.append(UInt8((sid >> 16) & 0xff))
        out.append(UInt8((sid >> 8) & 0xff))
        out.append(UInt8(sid & 0xff))
        out.append(payload)
        return out
    }

    // T-09a: .raw H2 连续发 16,000 个 1B 帧，不因旧 n+5 窗口虚扣而死锁
    do {
        let pipe = MockH2Pipe()
        let q = DispatchQueue(label: "t09.raw.16k")
        let openSem = DispatchSemaphore(value: 0)
        let streamBox = Box<ProxyStream>()
        H2Stream.open(conn: pipe, path: "/h2", host: "h.test", scheme: "http", queue: q) { res in
            if case .success(let s) = res { streamBox.value = s }
            openSem.signal()
        }
        _ = openSem.wait(timeout: .now() + 2)
        if let s = streamBox.value {
            let doneSem = DispatchSemaphore(value: 0)
            let countBox = Counter()
            let total = 16000
            let oneByte = Data([0x41])
            q.async {
                for _ in 0..<total {
                    s.send(oneByte) { err in
                        if err == nil {
                            countBox.value += 1
                            if countBox.value == total { doneSem.signal() }
                        }
                    }
                }
            }
            let ok = doneSem.wait(timeout: .now() + 3) == .success
            check("H2 .raw 连续发 16,000 个 1B 帧不死锁（窗口按真实 body.count 扣减）",
                  ok && countBox.value == total, "sent=\(countBox.value)/\(total)")
            q.sync { s.cancel() }
        } else {
            check("H2 .raw 16k open", false)
        }
    }

    // T-09b: 首个响应 HEADERS :status=404 明确报错
    do {
        let pipe = MockH2Pipe()
        let q = DispatchQueue(label: "t09.status.404")
        let openSem = DispatchSemaphore(value: 0)
        let streamBox = Box<ProxyStream>()
        H2Stream.open(conn: pipe, path: "/bad", host: "h.test", scheme: "http", queue: q) { res in
            if case .success(let s) = res { streamBox.value = s }
            openSem.signal()
        }
        _ = openSem.wait(timeout: .now() + 2)
        if let s = streamBox.value {
            let errSem = DispatchSemaphore(value: 0)
            let errBox = Box<Error>()
            q.async {
                s.receive(maximumLength: 1024) { _, _, err in
                    errBox.value = err
                    errSem.signal()
                }
            }
            // HPACK indexed :status=404 is 0x8d (static index 13)
            pipe.feed(makeH2Frame(type: 0x1, flags: 0x4, sid: 1, payload: Data([0x8d])))
            let got = errSem.wait(timeout: .now() + 2) == .success && errBox.value != nil
            check("HTTP2Stream 响应 :status=404 明确报错",
                  got && (errBox.value?.localizedDescription.contains("404") ?? false),
                  "err=\(String(describing: errBox.value))")
            q.sync { s.cancel() }
        }
    }

    // T-09c: 远端先发 END_STREAM 半关闭读侧，本端仍可继续 send() 写完
    do {
        let pipe = MockH2Pipe()
        let q = DispatchQueue(label: "t09.halfclose")
        let openSem = DispatchSemaphore(value: 0)
        let streamBox = Box<ProxyStream>()
        H2Stream.open(conn: pipe, path: "/hc", host: "h.test", scheme: "http", queue: q) { res in
            if case .success(let s) = res { streamBox.value = s }
            openSem.signal()
        }
        _ = openSem.wait(timeout: .now() + 2)
        if let s = streamBox.value {
            let eofSem = DispatchSemaphore(value: 0)
            let eofFlag = Counter()
            q.async {
                s.receive(maximumLength: 1024) { _, done, err in
                    if done && err == nil { eofFlag.value = 1 }
                    eofSem.signal()
                }
            }
            // :status=200 + END_STREAM
            pipe.feed(makeH2Frame(type: 0x1, flags: 0x5, sid: 1, payload: Data([0x88])))
            _ = eofSem.wait(timeout: .now() + 2)
            let sendSem = DispatchSemaphore(value: 0)
            let sendErr = Box<Error>()
            q.async {
                s.send(Data("after-remote-eof".utf8)) { err in
                    sendErr.value = err
                    sendSem.signal()
                }
            }
            let sendOk = sendSem.wait(timeout: .now() + 2) == .success && sendErr.value == nil
            check("HTTP2Stream 远端 END_STREAM 后本端仍可继续 send()",
                  eofFlag.value == 1 && sendOk,
                  "eof=\(eofFlag.value) sendErr=\(String(describing: sendErr.value))")
            q.sync { s.cancel() }
        }
    }

    // T-10: WebSocket 路径规范化 / CRLF 校验 / 去重 / 响应校验 / EarlyData / cancel / HTTPUpgrade
    do {
        let normOpts = WebSocketOptions.make(
            config: [:], maps: ["ws-opts": ["path": "sub/path"]],
            server: "s.test", sni: "s.test")
        check("WebSocketOptions 无前导 / 自动补 /", normOpts.path == "/sub/path", normOpts.path)

        let crlfPath = WebSocketOptions(path: "/a\r\nX: 1", host: "h", headers: [],
                                        maxEarlyData: 0, earlyDataHeaderName: "")
        let spacePath = WebSocketOptions(path: "/a b", host: "h", headers: [],
                                         maxEarlyData: 0, earlyDataHeaderName: "")
        let crlfHost = WebSocketOptions(path: "/", host: "h\r\nX: 1", headers: [],
                                        maxEarlyData: 0, earlyDataHeaderName: "")
        check("WebSocketOptions 拒绝 path/host 含 CRLF 或 path 含空格",
              crlfPath.validationError != nil && spacePath.validationError != nil && crlfHost.validationError != nil)

        let dupOpts = WebSocketOptions(
            path: "/ws", host: "h.test",
            headers: [("Connection", "keep-alive"), ("Upgrade", "h2c"),
                      ("Sec-WebSocket-Key", "evil"), ("X-Keep", "ok")],
            maxEarlyData: 0, earlyDataHeaderName: "")
        let reqText = String(data: WebSocket.makeRequest(options: dupOpts, key: "dGVzdC1rZXk=", earlyData: Data()),
                             encoding: .utf8) ?? ""
        check("WebSocket.makeRequest 过滤重复 Connection/Upgrade/Sec-WebSocket-* 头",
              !reqText.contains("keep-alive") && !reqText.contains("h2c")
              && !reqText.contains("evil") && reqText.contains("X-Keep: ok"))

        let key = "dGhlIHNhbXBsZSBub25jZQ=="
        let validAccept = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        let badResp = Data("HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: \(validAccept)\r\n\r\n".utf8)
        let goodResp = Data("HTTP/1.1 101 Switching Protocols\r\nUpgrade: WebSocket\r\nConnection: keep-alive, Upgrade\r\nSec-WebSocket-Accept: \(validAccept)\r\n\r\n".utf8)
        var badRejected = false
        do { try WebSocket.validateHandshake(head: badResp, key: key) } catch { badRejected = true }
        var goodAccepted = false
        do { try WebSocket.validateHandshake(head: goodResp, key: key); goodAccepted = true } catch {}
        check("WebSocket.validateHandshake 校验 Upgrade 与 Connection 头",
              badRejected && goodAccepted)

        // EarlyData: receive() 先于 send() 不抢先发空握手，cancel() 排空 pending receive
        let edPipe = MockH2Pipe()
        let edSentCount = Counter()
        edPipe.onSend = { _ in edSentCount.value += 1 }
        let edOpts = WebSocketOptions(path: "/ed", host: "h.test", headers: [],
                                      maxEarlyData: 2048, earlyDataHeaderName: "Sec-WebSocket-Protocol")
        let edStream = WebSocketEarlyDataStream(inner: edPipe, options: edOpts, queue: .global())
        let cancelSem = DispatchSemaphore(value: 0)
        let cancelErr = Box<Error>()
        edStream.receive(maximumLength: 1024) { _, _, err in
            cancelErr.value = err
            cancelSem.signal()
        }
        Thread.sleep(forTimeInterval: 0.05)
        let noPrematureSend = (edSentCount.value == 0)
        edStream.cancel()
        let cancelCalled = cancelSem.wait(timeout: .now() + 1) == .success && cancelErr.value != nil
        check("WebSocketEarlyDataStream receive 不抢先空早发且 cancel 排空",
              noPrematureSend && cancelCalled,
              "sent=\(edSentCount.value) cancelCalled=\(cancelCalled)")

        // 共享 v2ray-http-upgrade 与 fast-open 往返
        let huPipe = MockH2Pipe()
        let huSent = Box<Data>(); huSent.value = Data()
        huPipe.onSend = { d in
            var cur = huSent.value ?? Data(); cur.append(d); huSent.value = cur
            if (huSent.value?.count ?? 0) > 0 {
                huPipe.feed(Data("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nRAW-OK".utf8))
            }
        }
        let huOpts = WebSocketOptions.make(
            config: [:],
            maps: ["ws-opts": ["path": "up", "v2ray-http-upgrade": "true",
                               "v2ray-http-upgrade-fast-open": "true"]],
            server: "h.test", sni: "h.test")
        let huOpenSem = DispatchSemaphore(value: 0)
        let huBox = Box<ProxyStream>()
        WebSocket.open(conn: huPipe, options: huOpts, queue: .global()) { res in
            if case .success(let s) = res { huBox.value = s }
            huOpenSem.signal()
        }
        _ = huOpenSem.wait(timeout: .now() + 1)
        if let huStream = huBox.value {
            let sSem = DispatchSemaphore(value: 0)
            huStream.send(Data("FIRST".utf8)) { _ in sSem.signal() }
            _ = sSem.wait(timeout: .now() + 1)
            let rSem = DispatchSemaphore(value: 0)
            let rData = Box<Data>()
            huStream.receive(maximumLength: 64) { d, _, _ in rData.value = d; rSem.signal() }
            _ = rSem.wait(timeout: .now() + 1)
            let wireStr = String(data: huSent.value ?? Data(), encoding: .utf8) ?? ""
            check("WebSocket 共享 v2ray-http-upgrade-fast-open 首包随发且透传裸流",
                  huOpts.httpUpgrade && huOpts.httpUpgradeFastOpen
                  && wireStr.contains("GET /up HTTP/1.1\r\n")
                  && !wireStr.contains("Sec-WebSocket-Key")
                  && wireStr.hasSuffix("\r\n\r\nFIRST")
                  && rData.value == Data("RAW-OK".utf8),
                  "got=\(String(data: rData.value ?? Data(), encoding: .utf8) ?? "nil")")
        } else {
            check("WebSocket 共享 httpupgrade 打开", false)
        }
    }
}

// MARK: - gRPC 传输（h2c 服务端）

private func connectGRPC(_ proxy: Profile.Proxy,
                         queue: DispatchQueue) -> ProxyStream {
    let host = proxy.fields["server"] ?? ""
    let port = UInt16(proxy.fields["port"] ?? "") ?? 0
    let sem = DispatchSemaphore(value: 0)
    let connBox = Box<ProbeTCPStream>()
    ProbeTCPStream.connect(host: host, port: port, queue: queue) { result in
        if case .success(let stream) = result { connBox.value = stream }
        sem.signal()
    }
    guard sem.wait(timeout: .now() + 10) == .success, let base = connBox.value else {
        fail("连不上 gRPC 服务端 \(host):\(port)")
    }
    let wrapped = Box<Result<ProxyStream, Error>>()
    TransportLayer.wrap(conn: base, config: proxy.fields, maps: proxy.maps,
                        server: host, sni: "", scheme: "http", queue: queue) { result in
        wrapped.value = result
        sem.signal()
    }
    guard sem.wait(timeout: .now() + 10) == .success, let result = wrapped.value else {
        fail("gRPC 传输层包装超时")
    }
    switch result {
    case .failure(let error):
        fail("gRPC 传输层失败：\(error.localizedDescription)")
    case .success(let stream):
        return stream
    }
}

/// 读一条以 `\n` 结尾的文本消息（META / PING 通知）。
///
/// HTTP2Stream 在 gRPC framing 下已经把每条消息的 5 字节头与 Hunk 前缀剥掉，
/// 对上层是连续字节流；所以测试服务端在文本消息末尾加 `\n` 作为分隔。
private func readTextMessage(_ stream: ProxyStream,
                            timeout: TimeInterval = 20) -> String? {
    let deadline = Date().addingTimeInterval(timeout)
    var buffer = Data()
    while buffer.count < 4096 {
        let sem = DispatchSemaphore(value: 0)
        let box = Box<Result<Data?, Error>>()
        StreamRead.exactly(stream: stream, 1) { result in
            box.value = result
            sem.signal()
        }
        let remaining = deadline.timeIntervalSinceNow
        guard remaining > 0, sem.wait(timeout: .now() + remaining) == .success else {
            return nil
        }
        switch box.value {
        case .success(.some(let byte)):
            if byte.first == 0x0A {
                return String(data: buffer, encoding: .utf8)
            }
            buffer.append(byte)
        default:
            return nil
        }
    }
    return nil
}

private func sendMessage(_ stream: ProxyStream, _ data: Data) -> Error? {
    let sem = DispatchSemaphore(value: 0)
    let box = Box<Error?>()
    stream.send(data) { error in
        box.value = error
        sem.signal()
    }
    _ = sem.wait(timeout: .now() + 10)
    guard let result = box.value else {
        return DialerError.transport("发送没有回调")
    }
    return result
}

private func runGRPC(yaml: String, name: String, payloadSize: Int) {
    let proxy = loadProxy(yaml, name)
    let queue = DispatchQueue(label: "grpc-probe")
    let stream = connectGRPC(proxy, queue: queue)
    guard let meta = readTextMessage(stream) else { fail("没有收到服务端 META 消息") }
    guard let expectedUA = proxy.fields["expected-user-agent"] else {
        fail("YAML 缺 expected-user-agent（探针用来校验服务端看到的 UA）")
    }
    if meta.contains("user-agent=\(expectedUA)") {
        out("PASS gRPC 服务端收到的 User-Agent = \(expectedUA)")
    } else {
        fail("User-Agent 不符：服务端回显 \(meta)，期望 \(expectedUA)")
    }
    let payload = dice(payloadSize, seed: 9)
    if let error = sendMessage(stream, payload) {
        fail("发送失败：\(error)")
    }
    let sem = DispatchSemaphore(value: 0)
    let box = Box<Result<Data?, Error>>()
    StreamRead.exactly(stream: stream, payloadSize) { result in
        box.value = result
        sem.signal()
    }
    guard sem.wait(timeout: .now() + 20) == .success else { fail("回显超时") }
    switch box.value {
    case .success(.some(let echoed)) where echoed == payload:
        out("PASS gRPC h2c \(payloadSize)B 回显一致")
    case .success(.some(let echoed)):
        fail("回显不一致（\(echoed.count)B vs \(payloadSize)B）")
    case .success(.none):
        fail("等回显时连接被关闭")
    case .failure(let error):
        fail("读回显失败：\(error)")
    case nil:
        fail("读回显没有回调")
    }
    stream.cancel()
}

private func runGRPCPing(yaml: String, name: String, payloadSize: Int) {
    let proxy = loadProxy(yaml, name)
    let queue = DispatchQueue(label: "grpc-ping-probe")
    let stream = connectGRPC(proxy, queue: queue)
    guard let meta = readTextMessage(stream) else { fail("没有收到服务端 META 消息") }
    out("PASS gRPC ping 用例已建立连接（\(meta)）")
    guard let ping = readTextMessage(stream, timeout: 25) else {
        fail("25 秒内没有收到服务端关于 PING 的通知")
    }
    guard ping.hasPrefix("PING ") else {
        fail("服务端消息不是 PING 通知：\(ping)")
    }
    out("PASS 空闲时发出了 HTTP/2 PING（服务端看到：\(ping)）")
    let payload = dice(payloadSize, seed: 11)
    if let error = sendMessage(stream, payload) {
        fail("发送失败：\(error)")
    }
    let sem = DispatchSemaphore(value: 0)
    let box = Box<Result<Data?, Error>>()
    StreamRead.exactly(stream: stream, payloadSize) { result in
        box.value = result
        sem.signal()
    }
    guard sem.wait(timeout: .now() + 20) == .success else { fail("回显超时") }
    switch box.value {
    case .success(.some(let echoed)) where echoed == payload:
        out("PASS gRPC ping 之后 \(payloadSize)B 回显一致")
    default:
        fail("ping 之后的回显不一致")
    }
    stream.cancel()
}

private func runGRPCPingTimeout(yaml: String, name: String, waitSeconds: Int) {
    let proxy = loadProxy(yaml, name)
    let queue = DispatchQueue(label: "grpc-ping-timeout-probe")
    let stream = connectGRPC(proxy, queue: queue)
    guard let meta = readTextMessage(stream) else { fail("没有收到服务端 META 消息") }
    out("INFO 已连接（\(meta)），等待 ping 超时")
    let sem = DispatchSemaphore(value: 0)
    let box = Box<Result<Data?, Error>>()
    StreamRead.exactly(stream: stream, 1) { result in
        box.value = result
        sem.signal()
    }
    guard sem.wait(timeout: .now() + Double(waitSeconds)) == .success else {
        fail("\(waitSeconds) 秒内 ping 没有超时失败（连接静默挂着）")
    }
    if case .failure(let error) = box.value {
        let text = error.localizedDescription
        guard text.lowercased().contains("ping") else {
            fail("失败原因不是 ping 超时：\(text)")
        }
        out("PASS 服务端不回 PING ACK 时明确断流：\(text)")
    } else {
        fail("期望 ping 超时失败，实际拿到数据/EOF")
    }
}

// MARK: - gun 连接池

private func readExact(_ stream: ProxyStream, _ size: Int) -> Data? {
    let sem = DispatchSemaphore(value: 0)
    let box = Box<Result<Data?, Error>>()
    StreamRead.exactly(stream: stream, size) { result in
        box.value = result
        sem.signal()
    }
    guard sem.wait(timeout: .now() + 20) == .success else { return nil }
    switch box.value {
    case .success(.some(let data)): return data
    default: return nil
    }
}

private func printPoolOptions(yaml: String, name: String) {
    let proxy = loadProxy(yaml, name)
    let options = GRPCOptions.make(config: proxy.fields, maps: proxy.maps)
    out("POOLING=\(options.poolingRequested)")
    out("MAX_CONNECTIONS=\(options.maxConnections)")
    out("MIN_STREAMS=\(options.minStreams)")
    out("MAX_STREAMS=\(options.maxStreams)")
    out("REJECTION=\(options.rejection ?? "")")
    out("POOLING_ENABLED=\(TransportLayer.grpcPoolingEnabled(config: proxy.fields, maps: proxy.maps))")
}

private func printPoolSupports(yaml: String, name: String) {
    let proxy = loadProxy(yaml, name)
    let supported: Bool
    switch proxy.type.lowercased() {
    case "vless": supported = VLESSDialer.supports(config: proxy.fields, maps: proxy.maps)
    case "vmess": supported = VMessDialer.supports(config: proxy.fields, maps: proxy.maps)
    default: supported = false
    }
    let options = GRPCOptions.make(config: proxy.fields, maps: proxy.maps)
    out("SUPPORTS=\(supported)")
    out("REJECTION=\(options.rejection ?? "")")
    if !supported {
        // 再跑一次 connect，把明确错误打印出来（注册失败/非法参数的可读原因）。
        let dialer = makeDialer(proxy)
        let queue = DispatchQueue(label: "pool-supports")
        switch connect(dialer, host: "127.0.0.1", port: 1, queue: queue) {
        case .failure(let error): out("CONNECT_ERROR=\(error.localizedDescription)")
        case .success: out("CONNECT_ERROR=(unexpected success)")
        }
    }
}

/// 传输层池化：直接对 Go h2c 服务端开 N 条并发 gRPC stream。
private func runPoolTransport(yaml: String, name: String, concurrency: Int,
                              payloadSize: Int) {
    let proxy = loadProxy(yaml, name)
    guard let host = proxy.fields["server"],
          let port = UInt16(proxy.fields["port"] ?? "") else {
        fail("pool-transport 需要 server/port")
    }
    var config = proxy.fields
    config["network"] = "grpc"
    let queue = DispatchQueue(label: "pool-transport")
    let base = GRPCBaseFactory(
        key: TransportLayer.grpcBaseKey(server: host, port: port, tls: nil),
        open: { baseQueue, done in
            ProxyTransport.connectStream(server: host, port: port, tls: nil,
                                         queue: baseQueue, completion: done)
        })
    let collector = ResultCollector()
    let sem = DispatchSemaphore(value: 0)
    for _ in 0..<concurrency {
        TransportLayer.openPooledGRPC(
            config: config, maps: proxy.maps, server: host, sni: "",
            scheme: "http", base: base, queue: queue
        ) { result in
            collector.append(result)
            sem.signal()
        }
    }
    for _ in 0..<concurrency {
        guard sem.wait(timeout: .now() + 20) == .success else {
            fail("连接池开流超时（\(concurrency) 条）")
        }
    }
    var streams: [ProxyStream] = []
    for result in collector.all {
        switch result {
        case .success(let stream): streams.append(stream)
        case .failure(let error): fail("连接池开流失败：\(error.localizedDescription)")
        }
    }
    let expectedUA = proxy.fields["expected-user-agent"] ?? "grpc-swift/1.0"
    for (index, stream) in streams.enumerated() {
        guard let meta = readTextMessage(stream) else {
            fail("stream #\(index) 没有收到 META")
        }
        guard meta.contains("user-agent=\(expectedUA)") else {
            fail("stream #\(index) 的 UA 不符：\(meta)")
        }
        let payload = dice(payloadSize, seed: UInt8(truncatingIfNeeded: index + 7))
        if let error = sendMessage(stream, payload) {
            fail("stream #\(index) 发送失败：\(error)")
        }
        guard let echoed = readExact(stream, payloadSize), echoed == payload else {
            fail("stream #\(index) 回显不一致")
        }
    }
    out("PASS 池化传输层 \(concurrency) 条并发 stream 全部回显一致（UA 覆盖生效）")
    for stream in streams { stream.cancel() }
    Thread.sleep(forTimeInterval: 0.2)
    TransportLayer.closeAllGRPCPools()
}

/// 传输层池化：顺序开 N 条 stream 并保持打开（min-streams 语义观测用）。
private func runPoolSequential(yaml: String, name: String, count: Int,
                               payloadSize: Int) {
    let proxy = loadProxy(yaml, name)
    guard let host = proxy.fields["server"],
          let port = UInt16(proxy.fields["port"] ?? "") else {
        fail("pool-seq 需要 server/port")
    }
    var config = proxy.fields
    config["network"] = "grpc"
    let queue = DispatchQueue(label: "pool-seq")
    let base = GRPCBaseFactory(
        key: TransportLayer.grpcBaseKey(server: host, port: port, tls: nil),
        open: { baseQueue, done in
            ProxyTransport.connectStream(server: host, port: port, tls: nil,
                                         queue: baseQueue, completion: done)
        })
    var streams: [ProxyStream] = []
    for index in 0..<count {
        let sem = DispatchSemaphore(value: 0)
        let box = Box<Result<ProxyStream, Error>>()
        TransportLayer.openPooledGRPC(
            config: config, maps: proxy.maps, server: host, sni: "",
            scheme: "http", base: base, queue: queue
        ) { result in
            box.value = result
            sem.signal()
        }
        guard sem.wait(timeout: .now() + 20) == .success, let result = box.value else {
            fail("pool-seq 第 \(index) 条开流超时")
        }
        switch result {
        case .failure(let error): fail("pool-seq 第 \(index) 条开流失败：\(error)")
        case .success(let stream):
            guard readTextMessage(stream) != nil else { fail("pool-seq 第 \(index) 条没有 META") }
            streams.append(stream)
        }
    }
    out("PASS 顺序打开 \(count) 条 stream 并保持（用于 min-streams 计数断言）")
    for stream in streams { stream.cancel() }
    Thread.sleep(forTimeInterval: 0.2)
    TransportLayer.closeAllGRPCPools()
}

/// 真实协议（VLESS）池化：N 条并发 proxied 连接同时回显。
private func runPoolProtocol(yaml: String, name: String, concurrency: Int,
                             targetHost: String, targetPort: UInt16,
                             payloadSize: Int) {
    let proxy = loadProxy(yaml, name)
    let dialer = makeDialer(proxy)
    let queue = DispatchQueue(label: "pool-protocol")
    let collector = ResultCollector()
    let sem = DispatchSemaphore(value: 0)
    for _ in 0..<concurrency {
        dialer.connect(host: targetHost, port: targetPort, queue: queue) { result in
            collector.append(result)
            sem.signal()
        }
    }
    for _ in 0..<concurrency {
        guard sem.wait(timeout: .now() + 25) == .success else {
            fail("VLESS 池化并发连接超时（\(concurrency) 条）")
        }
    }
    var streams: [ProxyStream] = []
    for result in collector.all {
        switch result {
        case .success(let stream): streams.append(stream)
        case .failure(let error): fail("VLESS 池化连接失败：\(error.localizedDescription)")
        }
    }
    for (index, stream) in streams.enumerated() {
        let payload = dice(payloadSize, seed: UInt8(truncatingIfNeeded: index + 1))
        if let error = sendMessage(stream, payload) {
            fail("VLESS 池化 stream #\(index) 发送失败：\(error)")
        }
        guard let echoed = readExact(stream, payloadSize), echoed == payload else {
            fail("VLESS 池化 stream #\(index) 回显不一致")
        }
    }
    out("PASS VLESS 真实协议 \(concurrency) 条并发连接全部回显一致")
    for stream in streams { stream.cancel() }
    Thread.sleep(forTimeInterval: 0.2)
    TransportLayer.closeAllGRPCPools()
}

/// 真实协议（VLESS）池化自愈：首条连接回显→关闭→等对端/池清理→再拨号回显。
private func runPoolRecover(yaml: String, name: String, targetHost: String,
                            targetPort: UInt16, payloadSize: Int, waitMs: Int) {
    let proxy = loadProxy(yaml, name)
    let dialer = makeDialer(proxy)
    let queue = DispatchQueue(label: "pool-recover")
    for round in 1...2 {
        switch connect(dialer, host: targetHost, port: targetPort, queue: queue) {
        case .failure(let error):
            fail("自愈用例第 \(round) 次连接失败：\(error.localizedDescription)")
        case .success(let stream):
            let payload = dice(payloadSize, seed: UInt8(round))
            if let error = sendMessage(stream, payload) {
                fail("自愈用例第 \(round) 次发送失败：\(error)")
            }
            guard let echoed = readExact(stream, payloadSize), echoed == payload else {
                fail("自愈用例第 \(round) 次回显不一致")
            }
            out("PASS 自愈用例第 \(round) 次回显一致")
            stream.cancel()
        }
        if round == 1 { Thread.sleep(forTimeInterval: Double(waitMs) / 1000.0) }
    }
    Thread.sleep(forTimeInterval: 0.2)
    TransportLayer.closeAllGRPCPools()
}

/// 传输层池化自愈：开一条→回显→关闭→等 waitMs（服务端 idle-close 会断开）
/// →再开一条→回显。服务端日志应出现两条 TCP 连接。
private func runPoolTransportRecover(yaml: String, name: String,
                                     payloadSize: Int, waitMs: Int) {
    let proxy = loadProxy(yaml, name)
    guard let host = proxy.fields["server"],
          let port = UInt16(proxy.fields["port"] ?? "") else {
        fail("pool-transport-recover 需要 server/port")
    }
    var config = proxy.fields
    config["network"] = "grpc"
    let queue = DispatchQueue(label: "pool-recover-transport")
    let base = GRPCBaseFactory(
        key: TransportLayer.grpcBaseKey(server: host, port: port, tls: nil),
        open: { baseQueue, done in
            ProxyTransport.connectStream(server: host, port: port, tls: nil,
                                         queue: baseQueue, completion: done)
        })
    for round in 1...2 {
        let sem = DispatchSemaphore(value: 0)
        let box = Box<Result<ProxyStream, Error>>()
        TransportLayer.openPooledGRPC(
            config: config, maps: proxy.maps, server: host, sni: "",
            scheme: "http", base: base, queue: queue
        ) { result in
            box.value = result
            sem.signal()
        }
        guard sem.wait(timeout: .now() + 20) == .success, let result = box.value else {
            fail("自愈用例第 \(round) 次开流超时")
        }
        switch result {
        case .failure(let error):
            fail("自愈用例第 \(round) 次开流失败：\(error.localizedDescription)")
        case .success(let stream):
            guard readTextMessage(stream) != nil else {
                fail("自愈用例第 \(round) 次没有 META")
            }
            let payload = dice(payloadSize, seed: UInt8(round))
            if let error = sendMessage(stream, payload) {
                fail("自愈用例第 \(round) 次发送失败：\(error)")
            }
            guard let echoed = readExact(stream, payloadSize), echoed == payload else {
                fail("自愈用例第 \(round) 次回显不一致")
            }
            out("PASS 自愈用例第 \(round) 次回显一致")
            stream.cancel()
        }
        if round == 1 { Thread.sleep(forTimeInterval: Double(waitMs) / 1000.0) }
    }
    Thread.sleep(forTimeInterval: 0.2)
    TransportLayer.closeAllGRPCPools()
}

/// 某个协议（VMess 等）遇到合法 pool 配置时的当前行为：
/// 已接线 → RESULT=ok；未接线但明确报错 → RESULT=explicit_error；静默成功不可接受。
private func runPoolWiringCheck(yaml: String, name: String,
                                targetHost: String, targetPort: UInt16) {
    let proxy = loadProxy(yaml, name)
    let dialer = makeDialer(proxy)
    let queue = DispatchQueue(label: "pool-wiring")
    switch connect(dialer, host: targetHost, port: targetPort, queue: queue) {
    case .success(let stream):
        out("RESULT=ok")
        stream.cancel()
    case .failure(let error):
        let text = error.localizedDescription
        if text.contains("没有接入连接池") || text.contains("连接池路径") {
            out("RESULT=explicit_error")
        } else {
            out("RESULT=error")
        }
        out("ERROR=\(text)")
    }
}

// MARK: - 入口



private let arguments = CommandLine.arguments
guard arguments.count >= 2 else {
    fail("用法见文件头")
}
switch arguments[1] {
case "ws" where arguments.count >= 7:
    let sizes = arguments[6].split(separator: ",").compactMap { Int($0) }
    runWSCases(yaml: arguments[2], name: arguments[3], host: arguments[4],
               port: UInt16(arguments[5]) ?? 0, sizes: sizes)
case "ws-neg" where arguments.count >= 6:
    runWSNegative(yaml: arguments[2], name: arguments[3], host: arguments[4],
                  port: UInt16(arguments[5]) ?? 0)
case "ws-options" where arguments.count >= 4:
    runWSOptions(yaml: arguments[2], name: arguments[3])
case "ws-request" where arguments.count >= 5:
    runWSRequest(yaml: arguments[2], name: arguments[3],
                 earlyBytes: Int(arguments[4]) ?? 0)
case "supports":
    runSupports()
case "grpc" where arguments.count >= 5:
    runGRPC(yaml: arguments[2], name: arguments[3],
            payloadSize: Int(arguments[4]) ?? 0)
case "grpc-ping" where arguments.count >= 5:
    runGRPCPing(yaml: arguments[2], name: arguments[3],
                payloadSize: Int(arguments[4]) ?? 0)
case "grpc-ping-timeout" where arguments.count >= 5:
    runGRPCPingTimeout(yaml: arguments[2], name: arguments[3],
                       waitSeconds: Int(arguments[4]) ?? 20)
case "pool-options" where arguments.count >= 4:
    printPoolOptions(yaml: arguments[2], name: arguments[3])
case "pool-supports" where arguments.count >= 4:
    printPoolSupports(yaml: arguments[2], name: arguments[3])
case "pool-transport" where arguments.count >= 6:
    runPoolTransport(yaml: arguments[2], name: arguments[3],
                     concurrency: Int(arguments[4]) ?? 1,
                     payloadSize: Int(arguments[5]) ?? 0)
case "pool-seq" where arguments.count >= 6:
    runPoolSequential(yaml: arguments[2], name: arguments[3],
                      count: Int(arguments[4]) ?? 1,
                      payloadSize: Int(arguments[5]) ?? 0)
case "pool-protocol" where arguments.count >= 8:
    runPoolProtocol(yaml: arguments[2], name: arguments[3],
                    concurrency: Int(arguments[4]) ?? 1,
                    targetHost: arguments[5],
                    targetPort: UInt16(arguments[6]) ?? 0,
                    payloadSize: Int(arguments[7]) ?? 0)
case "pool-transport-recover" where arguments.count >= 6:
    runPoolTransportRecover(yaml: arguments[2], name: arguments[3],
                            payloadSize: Int(arguments[4]) ?? 0,
                            waitMs: Int(arguments[5]) ?? 3000)
case "pool-wiring-check" where arguments.count >= 6:
    runPoolWiringCheck(yaml: arguments[2], name: arguments[3],
                       targetHost: arguments[4],
                       targetPort: UInt16(arguments[5]) ?? 0)
case "pool-recover" where arguments.count >= 8:
    runPoolRecover(yaml: arguments[2], name: arguments[3],
                   targetHost: arguments[4],
                   targetPort: UInt16(arguments[5]) ?? 0,
                   payloadSize: Int(arguments[6]) ?? 0,
                   waitMs: Int(arguments[7]) ?? 3000)
default:
    fail("未知模式或参数不足：\(arguments)")
}

if failures.value > 0 {
    out("\n\(failures.value) 项失败")
    exit(1)
}
