// VMessDialer（原生 VMess）自检。
//
// 用法：
//   vmess-selftest <server> <port> <uuid> <alterId> <cipher> \
//                  <targetHost> <targetPort> <totalBytes> [network] [ws-path|grpc-service]
//   vmess-selftest --udp <server> <port> <uuid> <alterId> <cipher> \
//                  <targetHost> <targetPort> <size> <plain|xudp> [network] [ws-path|grpc-service]
//   vmess-selftest --vector
//   vmess-selftest --http <server> <port> <uuid> <alterId> <cipher> \
//                  <targetHost> <targetPort> <totalBytes> <path> [method] [host] [headers]
//   vmess-selftest --variants    （supports() 接受/拒绝语义）
//
// TCP：通过 VMess 服务端连到本地 TCP echo，发 totalBytes 并逐字节比对回显。
// HTTP：`network: http` 的 HTTP/1.1 obfs；path/method/host 来自 http-opts，
//      headers 用 `Name: value; Name2: value2` 给出（内部拍平成 headers.<Name>）。
// UDP：取 VMessDialer.udpTransport（CommandUDP 或 xudp），向本地 UDP echo
//      连发两条 size 字节的数据报，逐字节比对回包并检查回包地址与端口。

import Foundation

/// SSRandom 在 ShadowsocksDialer.swift 里；自检只用到随机字节，这里给最小实现，
/// 避免把整条 Shadowsocks 运行时拖进来。
enum SSRandom {
    static func bytes(_ count: Int) -> Data {
        Data((0..<max(0, count)).map { _ in UInt8.random(in: 0...255) })
    }
}

// 生产代码依赖的最小桩（Dialer.swift 会带入整个注册表）
final class ChainBase: ProxyStream, @unchecked Sendable {
    private let fd: Int32
    private let queue = DispatchQueue(label: "vmess.chain.base")
    var onFailure: ((Error) -> Void)?
    init(fd: Int32) { self.fd = fd }
    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        queue.async {
            let sent = data.withUnsafeBytes {
                Darwin.send(self.fd, $0.baseAddress, $0.count, 0)
            }
            completion(sent == data.count ? nil : DialerError.transport("短写"))
        }
    }
    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        DispatchQueue.global().async {
            var buf = [UInt8](repeating: 0, count: maximumLength)
            let n = Darwin.recv(self.fd, &buf, maximumLength, 0)
            if n <= 0 { completion(nil, true, nil) }
            else { completion(Data(buf[0..<n]), false, nil) }
        }
    }
    func finishSend() { shutdown(fd, SHUT_WR) }
    func cancel() { Darwin.close(fd) }
}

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

/// supports() 语义：真正支持的配置接受，未实现的 UDP 形态明确拒绝
///（不能因为节点写了 packet-addr/xudp/mux 就静默按别的方式握手）。
func runVariantCheck() -> Bool {
    let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"
    let base: [String: String] = [
        "server": "127.0.0.1", "port": "1", "uuid": uuid,
        "alterId": "0", "cipher": "auto",
    ]
    var ok = true
    func check(_ name: String, _ config: [String: String],
               maps: [String: [String: String]] = [:], want: Bool) {
        let got = VMessDialer.supports(config: config, maps: maps)
        if got == want {
            print("  PASS  \(name) supports=\(got)")
        } else {
            print("  FAIL  \(name) supports=\(got)，期望 \(want)")
            ok = false
        }
    }
    check("基础配置（CommandUDP）", base, want: true)
    var xudp = base; xudp["xudp"] = "true"
    check("xudp=true（CommandMux）", xudp, want: true)
    var encodingXUDP = base; encodingXUDP["packet-encoding"] = "xudp"
    check("packet-encoding=xudp", encodingXUDP, want: true)
    var unknown = base; unknown["packet-encoding"] = "something-else"
    check("未知 packet-encoding（mihomo 也忽略）", unknown, want: true)
    var packetAddr = base; packetAddr["packet-addr"] = "true"
    check("packet-addr 明确拒绝", packetAddr, want: false)
    var encodingPacketAddr = base; encodingPacketAddr["packet-encoding"] = "packetaddr"
    check("packet-encoding=packetaddr 明确拒绝", encodingPacketAddr, want: false)
    var encodingPacket = base; encodingPacket["packet-encoding"] = "packet"
    check("packet-encoding=packet 明确拒绝", encodingPacket, want: false)
    var mux = base; mux["mux"] = "true"
    check("mux（sing-mux）继续拒绝", mux, want: false)
    var xudpAndPacketAddr = base
    xudpAndPacketAddr["xudp"] = "true"
    xudpAndPacketAddr["packet-addr"] = "true"
    check("xudp 与 packet-addr 同时出现（mihomo 按 xudp）",
          xudpAndPacketAddr, want: true)
    check("reality-opts 修饰器拒绝", base,
          maps: ["reality-opts": ["public-key": "x"]], want: false)
    var http = base; http["network"] = "http"
    check("network=http（HTTP/1.1 obfs）", http, want: true)
    check("network=http + http-opts", http,
          maps: ["http-opts": ["method": "POST", "path": "/post",
                               "host": "post.example",
                               "headers.X-Test": "hello"]], want: true)
    check("network=http + http-opts.method 含 CRLF 拒绝", http,
          maps: ["http-opts": ["method": "GET\r\nX-Evil: 1"]], want: false)
    var httpHeaderCRLF = base; httpHeaderCRLF["network"] = "http"
    check("network=http + http-opts.headers 含 CRLF 拒绝", httpHeaderCRLF,
          maps: ["http-opts": ["headers.X-Test": "a\r\nX-Evil: 1"]], want: false)

    // UDP 的承载传输：h2 必须 TLS（ALPN h2），httpupgrade/http 无 TLS 也可；
    // CommandUDP 与 xudp 都走同一条 openTunnel + 传输层路径，注册期语义相同。
    var h2 = base; h2["network"] = "h2"
    check("network=h2 缺 tls 拒绝（UDP 同理）", h2, want: false)
    var h2TLS = h2; h2TLS["tls"] = "true"
    check("network=h2 + tls（UDP over h2）", h2TLS, want: true)
    var h2XUDP = h2TLS; h2XUDP["xudp"] = "true"
    check("network=h2 + tls + xudp", h2XUDP, want: true)
    var hu = base; hu["network"] = "httpupgrade"
    check("network=httpupgrade（UDP over httpupgrade）", hu, want: true)
    var huXUDP = hu; huXUDP["xudp"] = "true"
    check("network=httpupgrade + xudp", huXUDP, want: true)
    var httpXUDP = http; httpXUDP["xudp"] = "true"
    check("network=http + xudp（UDP over HTTP/1.1 obfs）", httpXUDP, want: true)

#if VMESS_RESTLS_REAL
    // Restls：与 ShadowTLS 一样取代外层 TLS，额外要求 tls:true，且与
    // ShadowTLS/REALITY/mTLS·ECH·pinning/mKCP/Mekya/gRPC 连接池互斥。
    // 只有链接了真实 Restls.swift + RealityTLS.mm 的探针（本文件用
    // -D VMESS_RESTLS_REAL 编译）才跑这一组；其余探针用桩，见 #else。
    let restlsMaps: [String: [String: String]] = [
        "restls-opts": ["password": "restls-pass", "version-hint": "tls13"],
    ]
    let realityKey = String(repeating: "A", count: 43)  // 32 字节 X25519 公钥的 base64url
    var restls = base
    restls["tls"] = "true"
    restls["sni"] = "mask.example.com"
    check("restls-opts（tls13 + tls:true）", restls, maps: restlsMaps, want: true)
    var restlsNoTLS = restls
    restlsNoTLS.removeValue(forKey: "tls")
    check("restls 缺 tls:true 拒绝", restlsNoTLS, maps: restlsMaps, want: false)
    check("restls version-hint=tls12 拒绝", restls,
          maps: ["restls-opts": ["password": "p", "version-hint": "tls12"]],
          want: false)
    check("restls 缺 version-hint 拒绝", restls,
          maps: ["restls-opts": ["password": "p"]], want: false)
    check("restls 缺 password 拒绝", restls,
          maps: ["restls-opts": ["version-hint": "tls13"]], want: false)
    check("restls 非法 restls-script 拒绝", restls,
          maps: ["restls-opts": ["password": "p", "version-hint": "tls13",
                                 "restls-script": "bogus"]], want: false)
    var shadowCombo = restlsMaps
    shadowCombo["shadow-tls-opts"] = ["host": "mask.example.com",
                                      "password": "shadow-pass", "version": "3"]
    check("restls + shadow-tls-opts 互斥", restls, maps: shadowCombo, want: false)
    var realityCombo = restlsMaps
    realityCombo["reality-opts"] = ["public-key": realityKey, "short-id": ""]
    check("restls + reality-opts 互斥", restls, maps: realityCombo, want: false)
    var pinning = restls
    pinning["fingerprint"] = String(repeating: "a", count: 64)
    check("restls + 证书 pinning 拒绝", pinning, maps: restlsMaps, want: false)
    var restlsKCP = restls; restlsKCP["network"] = "kcp"
    check("restls + network=kcp 拒绝", restlsKCP, maps: restlsMaps, want: false)
    var restlsMekya = restls; restlsMekya["network"] = "mekya"
    check("restls + network=mekya 拒绝", restlsMekya, maps: restlsMaps, want: false)
    var restlsGRPC = restls; restlsGRPC["network"] = "grpc"
    var grpcPool = restlsMaps
    grpcPool["grpc-opts"] = ["max-connections": "2"]
    check("restls + gRPC 连接池拒绝", restlsGRPC, maps: grpcPool, want: false)
    var restlsChrome = restls; restlsChrome["client-fingerprint"] = "chrome"
    check("restls + client-fingerprint=chrome 接受", restlsChrome,
          maps: restlsMaps, want: true)
    var restlsFirefox = restls; restlsFirefox["client-fingerprint"] = "firefox"
    check("restls + client-fingerprint=firefox 拒绝", restlsFirefox,
          maps: restlsMaps, want: false)
    var restlsWS = restls; restlsWS["network"] = "ws"
    check("restls + network=ws 接受", restlsWS, maps: restlsMaps, want: true)
    var restlsHU = restls; restlsHU["network"] = "httpupgrade"
    check("restls + network=httpupgrade 接受", restlsHU, maps: restlsMaps, want: true)
    var restlsH2 = restls; restlsH2["network"] = "h2"
    check("restls + network=h2 接受", restlsH2, maps: restlsMaps, want: true)
    var restlsHTTP = restls; restlsHTTP["network"] = "http"
    check("restls + network=http 接受", restlsHTTP, maps: restlsMaps, want: true)
    var restlsMux = restls; restlsMux["mux"] = "true"
    check("restls + mux 拒绝", restlsMux, maps: restlsMaps, want: false)
#else
    // 未链接真实 Restls 实现的探针（VMess 传输/UDP/HTTP obfs 自检）：
    // 桩在配置阶段就明确拒绝 restls-opts，不会静默按普通 TLS 连接。
    var restlsStub = base
    restlsStub["tls"] = "true"
    check("restls-opts 在桩探针里明确拒绝", restlsStub,
          maps: ["restls-opts": ["password": "p", "version-hint": "tls13"]],
          want: false)
#endif
    return ok
}

/// 建立连接后跑一次「发 total 字节、逐字节校验回显」的流测试。
func runStreamProbe(dialer: VMessDialer, targetHost: String, targetPort: UInt16,
                    total: Int, label: String) -> Int32 {
    let queue = DispatchQueue(label: "vmess.selftest")
    let slot = RunnerSlot()
    dialer.connect(host: targetHost, port: targetPort, queue: queue) { result in
        switch result {
        case .failure(let error):
            print("FAIL connect: \(error.localizedDescription)")
            exit(2)
        case .success(let stream):
            let runner = VMessTest(stream: stream, total: total, label: label)
            slot.set(runner)
            runner.start()
        }
    }
    while slot.get == nil { usleep(1000) }
    if let failure = slot.get!.wait() {
        print("FAIL \(failure)")
        return 2
    }
    return 0
}

/// 自检用：环境变量给出 `restls-opts`（真实 Restls 服务端的 VMess E2E）。
///
///   VMESS_RESTLS_PASSWORD  必填；没有时返回空 maps（普通 TLS 用例不变）
///   VMESS_RESTLS_VERSION   version-hint，缺省 tls13
///   VMESS_RESTLS_SCRIPT    restls-script，缺省用 mihomo 的默认脚本
///
/// 生产 Profile 由 ProfileYAML 解析出同样的 `restls-opts` map；这里只是让
/// 自检探针不必依赖 Profile 解析器。
func probeMaps() -> [String: [String: String]] {
    let env = ProcessInfo.processInfo.environment
    guard let password = env["VMESS_RESTLS_PASSWORD"], !password.isEmpty else {
        return [:]
    }
    var opts: [String: String] = ["password": password]
    let version = env["VMESS_RESTLS_VERSION"] ?? "tls13"
    if !version.isEmpty { opts["version-hint"] = version }
    if let script = env["VMESS_RESTLS_SCRIPT"], !script.isEmpty {
        opts["restls-script"] = script
    }
    return ["restls-opts": opts]
}

/// `--expect-fail`：负向用例。连接/握手必须在 25s 内明确失败；成功或挂死
/// 都算 FAIL，避免「静默降级/一直等」被误判成通过。
final class ExpectFailBox: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: Result<Void, Error>?
    func set(_ result: Result<Void, Error>) { lock.lock(); stored = result; lock.unlock() }
    var value: Result<Void, Error>? { lock.lock(); defer { lock.unlock() }; return stored }
}

func runExpectFailProbe(_ args: [String]) -> Int32 {
    guard args.count >= 7 else {
        print("FAIL usage: --expect-fail <server> <port> <uuid> <alterId> <cipher> "
            + "<targetHost> <targetPort> [network] [transport]")
        return 1
    }
    let server = args[0], portText = args[1], uuid = args[2]
    let alterId = args[3], cipher = args[4]
    let targetHost = args[5]
    guard let targetPort = UInt16(args[6]), targetPort > 0 else {
        print("FAIL 参数：targetPort 非法")
        return 1
    }
    let network = args.count > 7 ? args[7] : ""
    let transport = args.count > 8 ? args[8] : ""
    let config = makeConfig(server: server, port: portText, uuid: uuid,
                            alterId: alterId, cipher: cipher, xudpMode: false,
                            network: network, transport: transport)
    let maps = probeMaps()
    // supports=false 时注册期就拒绝；仍然走一次 connect 只为拿到 VMessDialer
    // init 里的明确错误文本（configError），让负向断言能校验失败原因。
    let dialer = VMessDialer(name: "vmess-expect-fail", config: config, maps: maps)
    let queue = DispatchQueue(label: "vmess.expectfail")
    let semaphore = DispatchSemaphore(value: 0)
    let box = ExpectFailBox()
    dialer.connect(host: targetHost, port: targetPort, queue: queue) { result in
        switch result {
        case .failure(let error):
            box.set(.failure(error))
        case .success(let stream):
            stream.cancel()
            box.set(.success(()))
        }
        semaphore.signal()
    }
    guard semaphore.wait(timeout: .now() + 25) == .success else {
        print("FAIL 负向用例挂死（25s 内既没连上也没报错）")
        return 1
    }
    switch box.value {
    case .success:
        print("FAIL 负向用例竟然连接成功")
        return 1
    case .failure(let error):
        print("PASS 负向用例按预期失败")
        print("EXPECTED_FAILURE=\(error.localizedDescription)")
        return 0
    case .none:
        print("FAIL 负向用例没有结果")
        return 1
    }
}

/// `--http`：VMess `network: http`（HTTP/1.1 obfs）探针。
/// 可选参数对应 http-opts：path / method / host / headers。
func runHTTPProbe(_ args: [String]) -> Int32 {
    guard args.count >= 8 else {
        print("FAIL usage: --http <server> <port> <uuid> <alterId> <cipher> "
            + "<targetHost> <targetPort> <totalBytes> <path> [method] [host] [headers]")
        return 1
    }
    let server = args[0], portText = args[1], uuid = args[2]
    let alterId = args[3], cipher = args[4]
    let targetHost = args[5]
    guard let targetPort = UInt16(args[6]), targetPort > 0,
          let total = Int(args[7]), total > 0 else {
        print("FAIL 参数：targetPort 或 totalBytes 非法")
        return 1
    }
    let path = args.count > 8 && !args[8].isEmpty ? args[8] : "/"
    let method = args.count > 9 && !args[9].isEmpty ? args[9] : "GET"
    let host = args.count > 10 ? args[10] : ""
    let headerSpec = args.count > 11 ? args[11] : ""

    var config: [String: String] = [
        "server": server, "port": portText, "uuid": uuid,
        "alterId": alterId, "cipher": cipher, "network": "http",
    ]
    var opts: [String: String] = ["path": path, "method": method]
    if !host.isEmpty { opts["host"] = host }
    for pair in headerSpec.split(separator: ";") {
        guard let colon = pair.firstIndex(of: ":") else { continue }
        let name = pair[..<colon].trimmingCharacters(in: .whitespaces)
        let value = pair[pair.index(after: colon)...]
            .trimmingCharacters(in: .whitespaces)
        guard !name.isEmpty else { continue }
        // Profile 的 maps 只有两层，http-opts.headers 被拍平成 headers.<Name>。
        opts["headers.\(name)"] = value
    }
    let maps = ["http-opts": opts]
    guard VMessDialer.supports(config: config, maps: maps) else {
        print("FAIL VMessDialer.supports == false（network=http 未被接受）")
        return 2
    }
    let dialer = VMessDialer(name: "vmess-http-selftest", config: config, maps: maps)
    let label = "network=http alterId=\(alterId)/\(cipher) path=\(path) "
        + "method=\(method) host=\(host.isEmpty ? "-" : host)"
    return runStreamProbe(dialer: dialer, targetHost: targetHost,
                          targetPort: targetPort, total: total, label: label)
}

let args = CommandLine.arguments
if args.count >= 2 && args[1] == "--vector" {
    exit(runVectorCheck() ? 0 : 2)
}
if args.count >= 2 && args[1] == "--variants" {
    exit(runVariantCheck() ? 0 : 2)
}
if args.count >= 2 && args[1] == "--http" {
    exit(runHTTPProbe(Array(args.dropFirst(2))))
}
if args.count >= 2 && args[1] == "--expect-fail" {
    exit(runExpectFailProbe(Array(args.dropFirst(2))))
}
if args.count >= 2 && args[1] == "--udp" {
    exit(runUDPProbe(Array(args.dropFirst(2))))
}
/// 从位置参数（args[0...]）组一份 VMess 配置：
/// server port uuid alterId cipher [mode] [network] [transport]。
func makeConfig(server: String, port: String, uuid: String, alterId: String,
                cipher: String, xudpMode: Bool, network: String,
                transport: String) -> [String: String] {
    var c: [String: String] = [
        "server": server, "port": port, "uuid": uuid,
        "alterId": alterId, "cipher": cipher,
    ]
    if xudpMode { c["xudp"] = "true" }
    if !network.isEmpty { c["network"] = network }
    if !transport.isEmpty {
        if network == "grpc" {
            c["grpc-service-name"] = transport
        } else if network == "ws" {
            c["ws-path"] = transport
        } else if network == "h2" {
            c["h2-path"] = transport
        } else if network == "httpupgrade" {
            c["ws-path"] = transport
        } else if network == "http" {
            c["http-path"] = transport
        }
    }
    // h2/httpupgrade 走 TLS 时（sing-box v2ray transport 的 http/httpupgrade）
    // 由环境变量给出 TLS/SNI/skip；默认关闭，保持老用例不变。
    let env = ProcessInfo.processInfo.environment
    if env["VMESS_TLS"] == "1" {
        c["tls"] = "true"
        if let sni = env["VMESS_SNI"], !sni.isEmpty { c["sni"] = sni }
        if env["VMESS_SKIP_VERIFY"] == "1" { c["skip-cert-verify"] = "true" }
    }
    return c
}

/// UDP 探针：取 udpTransport，向 target 连发两条数据报并逐字节校验回包。
func runUDPProbe(_ args: [String]) -> Int32 {
    guard args.count >= 9 else {
        print("FAIL usage: --udp <server> <port> <uuid> <alterId> <cipher> "
            + "<targetHost> <targetPort> <size> <plain|xudp> [network] [transport]")
        return 1
    }
    let server = args[0], portText = args[1], uuid = args[2]
    let alterId = args[3], cipher = args[4]
    let targetHost = args[5]
    guard let targetPort = UInt16(args[6]), let size = Int(args[7]), size > 0 else {
        print("FAIL 参数：targetPort 或 size 非法")
        return 1
    }
    let mode = args[8].lowercased()
    guard mode == "plain" || mode == "xudp" else {
        print("FAIL 参数：mode 必须是 plain 或 xudp")
        return 1
    }
    let network = args.count > 9 ? args[9] : ""
    let transport = args.count > 10 ? args[10] : ""
    let config = makeConfig(server: server, port: portText, uuid: uuid,
                            alterId: alterId, cipher: cipher,
                            xudpMode: mode == "xudp",
                            network: network, transport: transport)
    let maps = probeMaps()
    guard VMessDialer.supports(config: config, maps: maps) else {
        print("FAIL VMessDialer.supports == false")
        return 2
    }
    let dialer = VMessDialer(name: "vmess-udp-selftest", config: config, maps: maps)
    let queue = DispatchQueue(label: "vmess.udp.selftest")
    let chained = ProcessInfo.processInfo.environment["VMESS_CHAIN"] == "1"
    let udp: UDPFlowTransport?
    if chained {
        guard let serverPort = UInt16(portText) else {
            print("FAIL chain server port"); return 1
        }
        let sock = socket(AF_INET, SOCK_STREAM, 0)
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = serverPort.bigEndian
        inet_pton(AF_INET, server, &addr.sin_addr)
        var tv = timeval(tv_sec: 10, tv_usec: 0)
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv,
                   socklen_t(MemoryLayout<timeval>.size))
        let rc = withUnsafePointer(to: &addr) { ptr -> Int32 in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(sock, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard rc == 0 else { print("FAIL chain connect"); return 2 }
        udp = dialer.udpTransportOver(base: ChainBase(fd: sock), host: targetHost,
                                      port: targetPort, queue: queue)
    } else {
        udp = dialer.udpTransport(host: targetHost, port: targetPort, queue: queue)
    }
    guard let udp else {
        print("FAIL udpTransport 返回 nil")
        return 2
    }
    defer { udp.close() }

    // 期望的回包地址：transport 会把回包源地址整理成 host:port 文本。
    let expectedAddress = targetHost.contains(":")
        ? "[\(targetHost)]:\(targetPort)" : "\(targetHost):\(targetPort)"
    // 域名目标时，服务端把域名解析成 IP 后回程地址可能是 IP:port（xudp 会
    // 带每包源地址），只要端口正确、主机是 IP 或原域名就算地址校验通过；
    // IP 字面量目标则必须逐字符一致。
    let domainTarget = !isIPLiteral(targetHost)
    var lastAddress = expectedAddress
    // 两条数据报：CommandUDP 验证多条记录，xudp 还额外验证 New 之后的 Keep 帧。
    var payload = Data(count: size)
    payload.withUnsafeMutableBytes { raw in
        let out = raw.bindMemory(to: UInt8.self)
        for i in 0..<size { out[i] = UInt8((i * 7 + 11) % 251) }
    }
    let label = "VMess UDP echo \(size)B (alterId=\(alterId)/\(cipher)/"
        + "\(network.isEmpty ? "tcp" : network)/\(mode))"
    for round in 0..<2 {
        if let error = udp.send(payload, host: targetHost, port: targetPort) {
            print("FAIL 第 \(round + 1) 条发送：\(error.localizedDescription)")
            return 2
        }
        let semaphore = DispatchSemaphore(value: 0)
        let box = UDPReplyBox()
        DispatchQueue.global().async {
            box.reply = udp.receive()
            semaphore.signal()
        }
        if semaphore.wait(timeout: .now() + 20) != .success {
            print("FAIL 第 \(round + 1) 条回包超时")
            return 2
        }
        guard let reply = box.reply else {
            print("FAIL 第 \(round + 1) 条没有回包")
            return 2
        }
        guard reply.payload == payload else {
            print("FAIL 第 \(round + 1) 条回包 \(reply.payload.count)B 与发送 "
                + "\(payload.count)B 不一致")
            return 2
        }
        lastAddress = reply.address
        guard let actual = splitAddress(reply.address),
              actual.port == targetPort,
              actual.host == targetHost || (domainTarget && isIPLiteral(actual.host)) else {
            print("FAIL 第 \(round + 1) 条回包地址 \(reply.address)，"
                + "期望 \(expectedAddress)")
            return 2
        }
    }
    print("PASS \(label) 两条回包地址 \(lastAddress)")
    return 0
}

/// 把 "host:port" / "[v6]:port" 拆开；格式不对返回 nil。
func splitAddress(_ text: String) -> (host: String, port: UInt16)? {
    if text.hasPrefix("[") {
        guard let close = text.firstIndex(of: "]") else { return nil }
        let host = String(text[text.index(after: text.startIndex)..<close])
        let rest = text[text.index(after: close)...]
        guard rest.hasPrefix(":"), let port = UInt16(rest.dropFirst()) else { return nil }
        return (host, port)
    }
    guard let colon = text.lastIndex(of: ":") else { return nil }
    let host = String(text[..<colon])
    guard !host.contains(":"), let port = UInt16(text[text.index(after: colon)...]) else {
        return nil
    }
    return (host, port)
}

func isIPLiteral(_ host: String) -> Bool {
    var v4 = in_addr()
    if host.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 { return true }
    var v6 = in6_addr()
    return host.withCString({ inet_pton(AF_INET6, $0, &v6) }) == 1
}

final class UDPReplyBox: @unchecked Sendable {
    var reply: (payload: Data, address: String)?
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
    let net = c["network"] ?? "tcp"
    if args.count > 10, !args[10].isEmpty {
        if net == "grpc" {
            c["grpc-service-name"] = args[10]
        } else if net == "ws" {
            c["ws-path"] = args[10]
        } else if net == "h2" {
            c["h2-path"] = args[10]
        } else if net == "httpupgrade" {
            c["ws-path"] = args[10]
        }
    }
    // h2/httpupgrade 走 TLS 时（sing-box v2ray transport）由环境变量给出
    // TLS/SNI/skip；默认关闭，保持老用例不变。
    let env = ProcessInfo.processInfo.environment
    if env["VMESS_TLS"] == "1" {
        c["tls"] = "true"
        if let sni = env["VMESS_SNI"], !sni.isEmpty { c["sni"] = sni; c["servername"] = sni }
        if env["VMESS_SKIP_VERIFY"] == "1" { c["skip-cert-verify"] = "true" }
    }
    return c
}()
let probeMap = probeMaps()
guard VMessDialer.supports(config: config, maps: probeMap) else {
    print("FAIL VMessDialer.supports == false")
    exit(2)
}
let dialer = VMessDialer(name: "vmess-selftest", config: config, maps: probeMap)
let targetHost = args[6]
let targetPort = UInt16(args[7]) ?? 0
let total = Int(args[8]) ?? 0

final class VMessTest: @unchecked Sendable {
    private let stream: ProxyStream
    private let total: Int
    private let label: String
    private let done = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var received = Data()
    private var sent = 0
    private var verified = false
    private var failure: String?

    init(stream: ProxyStream, total: Int, label: String) {
        self.stream = stream
        self.total = total
        self.label = label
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
                print("PASS VMess echo \(self.total)B (\(self.label))")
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

let tcpLabel = "alterId=\(config["alterId"]!)/\(config["cipher"]!)/"
    + "\(config["network"] ?? "tcp")"
exit(runStreamProbe(dialer: dialer, targetHost: targetHost,
                    targetPort: targetPort, total: total, label: tcpLabel))
