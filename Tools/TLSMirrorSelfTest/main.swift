// VMess + TLSMirror（mihomo `tlsmirror-opts`）自检探针。
//
// 客户端全部是生产代码：VMessDialer → TLSMirrorStream（BoringTLS 载体 +
// TLS record 镜像 + hidden AES-GCM 记录层）→ 真实 mihomo vmess inbound with
// `tlsmirror-config`。服务端是真实 mihomo（build/servers/mihomo/mihomo），
// 载体目标（tlsmirror-config.dest）是本机 Python TLS 1.3 站点。
//
// 用法：
//   tlsmirror-selftest <server> <port> <uuid> <alterId> <cipher> \
//                      <targetHost> <targetPort> <totalBytes> [network] [ws-path]
//   tlsmirror-selftest --variants
//   tlsmirror-selftest --expect-fail <server> <port> <uuid> <alterId> <cipher> \
//                      <targetHost> <targetPort> [network] [ws-path]
//
// 环境变量：
//   VMESS_TLS=1                         必填（tlsmirror 要求 tls: true）
//   VMESS_SNI / VMESS_SKIP_VERIFY=1     载体 TLS 的 SNI / 跳过验签
//   VMESS_FINGERPRINT                  载体证书 pinning（sha256 hex）
//   VMESS_ALPN                         载体 ALPN（逗号分隔）
//   VMESS_TLSMIRROR_KEY                 tlsmirror-opts.primary-key（base64 32B）
//   VMESS_TLSMIRROR_PADDING=1           transport-layer-padding.enabled
//   VMESS_TLSMIRROR_DEFER_BASE_NS       defer-instance-derived-write-time.base-nanoseconds
//   VMESS_TLSMIRROR_DEFER_UNIFORM_NS    ...uniform-random-multiplier-nanoseconds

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

// MARK: - 配置

let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811"

func environment() -> [String: String] {
    ProcessInfo.processInfo.environment
}

/// 从环境变量组装 `tlsmirror-opts`（生产 Profile 由 ProfileYAML 解析出同样的
/// map；这里让探针不必依赖 Profile 解析器）。
func probeMaps() -> [String: [String: String]] {
    let env = environment()
    guard let key = env["VMESS_TLSMIRROR_KEY"], !key.isEmpty else { return [:] }
    var opts: [String: String] = ["primary-key": key]
    if env["VMESS_TLSMIRROR_PADDING"] == "1" {
        opts["transport-layer-padding.enabled"] = "true"
    }
    if let base = env["VMESS_TLSMIRROR_DEFER_BASE_NS"], !base.isEmpty {
        opts["defer-instance-derived-write-time.base-nanoseconds"] = base
    }
    if let uniform = env["VMESS_TLSMIRROR_DEFER_UNIFORM_NS"], !uniform.isEmpty {
        opts["defer-instance-derived-write-time.uniform-random-multiplier-nanoseconds"]
            = uniform
    }
    return ["tlsmirror-opts": opts]
}

/// 节点配置；`tls` 与 SNI 等由环境变量给出，tlsmirror-opts 在 maps 里。
func makeConfig(server: String, port: String, ciphers: String,
                network: String, transport: String) -> [String: String] {
    var c: [String: String] = [
        "server": server, "port": port, "uuid": uuid, "alterId": "0",
        "cipher": ciphers,
    ]
    let env = environment()
    if env["VMESS_TLS"] == "1" {
        c["tls"] = "true"
        if let sni = env["VMESS_SNI"], !sni.isEmpty {
            c["sni"] = sni
            c["servername"] = sni
        }
        if env["VMESS_SKIP_VERIFY"] == "1" { c["skip-cert-verify"] = "true" }
        if let fp = env["VMESS_FINGERPRINT"], !fp.isEmpty { c["fingerprint"] = fp }
        if let alpn = env["VMESS_ALPN"], !alpn.isEmpty { c["alpn"] = alpn }
        if let cf = env["VMESS_CLIENT_FINGERPRINT"], !cf.isEmpty {
            c["client-fingerprint"] = cf
        }
    }
    if !network.isEmpty { c["network"] = network }
    if !transport.isEmpty {
        switch network {
        case "grpc": c["grpc-service-name"] = transport
        case "ws", "httpupgrade": c["ws-path"] = transport
        case "h2": c["h2-path"] = transport
        case "http": c["http-path"] = transport
        default: break
        }
    }
    return c
}

// MARK: - 回环测试

final class EchoRunner: @unchecked Sendable {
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
        if done.wait(timeout: .now() + 60) != .success {
            stream.cancel()
            return "回显超时（60s）"
        }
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
                print("PASS TLSMirror 回显 \(self.total)B（\(self.label)）")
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

private final class RunnerSlot: @unchecked Sendable {
    private let lock = NSLock()
    private var value: EchoRunner?
    func set(_ runner: EchoRunner) { lock.lock(); value = runner; lock.unlock() }
    var get: EchoRunner? { lock.lock(); defer { lock.unlock() }; return value }
}

func runStreamProbe(dialer: VMessDialer, targetHost: String, targetPort: UInt16,
                    total: Int, label: String) -> Int32 {
    let queue = DispatchQueue(label: "tlsmirror.selftest")
    let slot = RunnerSlot()
    dialer.connect(host: targetHost, port: targetPort, queue: queue) { result in
        switch result {
        case .failure(let error):
            print("FAIL connect: \(error.localizedDescription)")
            exit(2)
        case .success(let stream):
            let runner = EchoRunner(stream: stream, total: total, label: label)
            slot.set(runner)
            runner.start()
        }
    }
    // 建连必须有界：TLSMirrorStream 自己带 12s 载体握手超时，这里再兜一层。
    let deadline = Date().addingTimeInterval(30)
    while slot.get == nil {
        if Date() > deadline {
            print("FAIL connect 超时（30s）")
            return 2
        }
        usleep(1000)
    }
    if let failure = slot.get!.wait() {
        print("FAIL \(failure)")
        return 2
    }
    return 0
}

// MARK: - 负向

final class ExpectFailBox: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: Result<Void, Error>?
    func set(_ result: Result<Void, Error>) { lock.lock(); stored = result; lock.unlock() }
    var value: Result<Void, Error>? { lock.lock(); defer { lock.unlock() }; return stored }
}

func runExpectFailProbe(_ args: [String]) -> Int32 {
    guard args.count >= 7 else {
        print("FAIL usage: --expect-fail <server> <port> <uuid> <alterId> <cipher> "
            + "<targetHost> <targetPort> [network] [ws-path]")
        return 1
    }
    let network = args.count > 7 ? args[7] : ""
    let transport = args.count > 8 ? args[8] : ""
    let config = makeConfig(server: args[0], port: args[1], ciphers: args[4],
                            network: network, transport: transport)
    let maps = probeMaps()
    let dialer = VMessDialer(name: "tlsmirror-expect-fail", config: config, maps: maps)
    let targetPort = UInt16(args[6]) ?? 0
    let queue = DispatchQueue(label: "tlsmirror.expectfail")
    let semaphore = DispatchSemaphore(value: 0)
    let box = ExpectFailBox()
    // 负向判定不能只看 connect 是否返回：TLSMirror 的 connect 只保证载体
    // 握手完成、hidden 头部写进 TCP；错误主密钥/服务端未开 TLSMirror 时，
    // 服务端可能先接受 TCP 再丢弃/关闭。所以连接成功后要真发一笔、读回包：
    // 拿到任何数据 = 实际打通（负向失败）；收到错误/EOF = 按预期失败。
    dialer.connect(host: args[5], port: targetPort, queue: queue) { result in
        switch result {
        case .failure(let error):
            box.set(.failure(error))
            semaphore.signal()
        case .success(let stream):
            let payload = Data([0x01, 0x02, 0x03, 0x04])
            stream.send(payload) { sendError in
                if let sendError {
                    stream.cancel()
                    box.set(.failure(sendError))
                    semaphore.signal()
                    return
                }
                stream.receive(maximumLength: 16) { data, eof, readError in
                    stream.cancel()
                    if let readError {
                        box.set(.failure(readError))
                    } else if let data, !data.isEmpty {
                        // 真读到数据：连接实际可用，负向用例失败。
                        box.set(.success(()))
                    } else if eof {
                        box.set(.failure(DialerError.transport(
                            "对端在返回任何数据前关闭了连接")))
                    } else {
                        box.set(.success(()))
                    }
                    semaphore.signal()
                }
            }
        }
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

// MARK: - supports() 语义

func runVariantCheck() -> Bool {
    let base: [String: String] = [
        "server": "127.0.0.1", "port": "1", "uuid": uuid,
        "alterId": "0", "cipher": "auto", "tls": "true",
        "sni": "mask.example.com",
    ]
    let key = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
    let opts: [String: [String: String]] = ["tlsmirror-opts": ["primary-key": key]]
    var ok = true
    func check(_ name: String, _ config: [String: String],
               maps: [String: [String: String]] = opts, want: Bool) {
        let got = VMessDialer.supports(config: config, maps: maps)
        if got == want {
            print("  PASS  \(name) supports=\(got)")
        } else {
            print("  FAIL  \(name) supports=\(got)，期望 \(want)")
            ok = false
        }
    }

    check("基础 tcp + tlsmirror-opts", base, want: true)
    var noTLS = base; noTLS.removeValue(forKey: "tls")
    check("缺 tls: true 拒绝", noTLS, want: false)
    // 空的 tlsmirror-opts（Profile 解析后 maps 里不会留下空 map；这里显式
    // 覆盖）按「未配置 TLSMirror」处理，与 mihomo 的 PrimaryKey == "" 同语义。
    check("空 tlsmirror-opts = 未配置（走普通 TLS）", base,
          maps: ["tlsmirror-opts": [:] as [String: String]], want: true)
    check("primary-key 为空拒绝", base,
          maps: ["tlsmirror-opts": ["primary-key": ""]], want: false)
    check("primary-key 不是 base64/32B 拒绝", base,
          maps: ["tlsmirror-opts": ["primary-key": "xxx"]], want: false)
    var flat = base; flat["tlsmirror"] = "true"
    check("平铺 tlsmirror 开关拒绝", flat, maps: [:], want: false)
    check("未知字段拒绝", base,
          maps: ["tlsmirror-opts": ["primary-key": key, "bogus": "1"]],
          want: false)
    check("explicit-nonce-ciphersuites 拒绝", base,
          maps: ["tlsmirror-opts": ["primary-key": key,
                                    "explicit-nonce-ciphersuites": "4865"]],
          want: false)
    check("connection-enrolment 拒绝", base,
          maps: ["tlsmirror-opts": [
              "primary-key": key,
              "connection-enrolment.primary-ingress-outbound": "x",
          ]], want: false)
    check("sequence-watermarking-enabled 拒绝", base,
          maps: ["tlsmirror-opts": ["primary-key": key,
                                    "sequence-watermarking-enabled": "true"]],
          want: false)
    check("embedded-traffic-generator 拒绝", base,
          maps: ["tlsmirror-opts": ["primary-key": key,
                                    "embedded-traffic-generator.steps": "x"]],
          want: false)

    // transport 组合
    for net in ["tcp", "ws", "h2", "http", "httpupgrade", "grpc"] {
        var c = base; c["network"] = net
        check("network=\(net) 接受", c, want: true)
    }
    var kcp = base; kcp["network"] = "kcp"
    check("network=kcp 拒绝", kcp, want: false)
    var mekya = base; mekya["network"] = "mekya"
    check("network=mekya 拒绝", mekya, want: false)
    var grpcPool = base; grpcPool["network"] = "grpc"
    check("grpc + 连接池拒绝", grpcPool,
          maps: ["tlsmirror-opts": ["primary-key": key],
                 "grpc-opts": ["max-connections": "2"]], want: false)

    // 外层 TLS 安全模式互斥
    check("与 REALITY 互斥", base,
          maps: ["tlsmirror-opts": ["primary-key": key],
                 "reality-opts": ["public-key": String(repeating: "A", count: 43),
                                  "short-id": ""]], want: false)
    check("与 ShadowTLS 互斥", base,
          maps: ["tlsmirror-opts": ["primary-key": key],
                 "shadow-tls-opts": ["host": "mask.example.com",
                                     "password": "p", "version": "3"]], want: false)
    check("与 Restls 互斥", base,
          maps: ["tlsmirror-opts": ["primary-key": key],
                 "restls-opts": ["password": "p", "version-hint": "tls13"]],
          want: false)

    // 通用 TLS 修饰器：tlsmirror 载体走 BoringTLS，可以叠加
    var pinning = base
    pinning["fingerprint"] = String(repeating: "a", count: 64)
    check("载体证书 pinning 接受", pinning, want: true)
    var mTLS = base
    mTLS["certificate"] = "-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----"
    mTLS["private-key"] = "-----BEGIN PRIVATE KEY-----\nAA\n-----END PRIVATE KEY-----"
    check("载体 mTLS 接受（PEM 解析在 build 时校验）", mTLS, want: true)
    var badPair = base
    badPair["certificate"] = "-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----"
    check("certificate/private-key 不成对拒绝", badPair, want: false)
    var fingerprintName = base
    fingerprintName["client-fingerprint"] = "chrome"
    check("client-fingerprint 未实现、拒绝", fingerprintName, want: false)

    // 参数解析（defer/padding）合法值接受
    check("padding + defer 接受", base,
          maps: ["tlsmirror-opts": [
              "primary-key": key,
              "transport-layer-padding.enabled": "true",
              "defer-instance-derived-write-time.base-nanoseconds": "1000000",
              "defer-instance-derived-write-time.uniform-random-multiplier-nanoseconds": "500",
          ]], want: true)
    check("defer 非数字拒绝", base,
          maps: ["tlsmirror-opts": [
              "primary-key": key,
              "defer-instance-derived-write-time.base-nanoseconds": "abc",
          ]], want: false)
    return ok
}

// MARK: - Profile YAML → maps → options

/// 生产路径是 Profile YAML → `Profile.Proxy.maps` → `TLSMirrorClientOptions.parse`。
/// `tlsmirror-opts` 有嵌套 map（transport-layer-padding / defer-...），
/// ProfileYAML 的块式/行内解析与 flatten 必须一致；这里三种形态都验证。
func runProfileCheck() -> Bool {
    let env = environment()
    let key = env["VMESS_TLSMIRROR_KEY"]
        ?? "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
    let uuidText = uuid

    func check(_ label: String, _ proxy: Profile.Proxy?, wantPadding: Bool) -> Bool {
        guard let proxy else {
            print("FAIL \(label)：没有解析出节点")
            return false
        }
        guard let opts = proxy.maps["tlsmirror-opts"] else {
            print("FAIL \(label)：tlsmirror-opts 没有进 maps")
            return false
        }
        let parsed = TLSMirrorClientOptions.parse(config: proxy.fields,
                                                  maps: proxy.maps)
        if let error = parsed.error {
            print("FAIL \(label)：parse 报错 \(error)")
            return false
        }
        guard let options = parsed.options else {
            print("FAIL \(label)：parse 返回 nil")
            return false
        }
        if options.transportLayerPadding != wantPadding {
            print("FAIL \(label)：padding=\(options.transportLayerPadding)")
            return false
        }
        if options.deferBaseNanoseconds != 1_000_000 {
            print("FAIL \(label)：deferBase=\(options.deferBaseNanoseconds)")
            return false
        }
        if !opts.keys.contains(where: { $0.hasPrefix("transport-layer-padding.") })
            && wantPadding {
            print("FAIL \(label)：没有拍平的 transport-layer-padding.enabled：\(opts)")
            return false
        }
        print("  PASS  \(label)")
        return true
    }

    var ok = true
    let header = """
    proxies:
      - name: tm
        type: vmess
        server: 127.0.0.1
        port: 443
        uuid: \(uuidText)
        tls: true
        sni: localhost
    """
    let blockYAML = header + """

        tlsmirror-opts:
          primary-key: \(key)
          transport-layer-padding:
            enabled: true
          defer-instance-derived-write-time:
            base-nanoseconds: 1000000
    """
    let blockProfile = ProfileYAML.parse(blockYAML)
    ok = check("块式 tlsmirror-opts + 嵌套 map", blockProfile.proxies.first,
               wantPadding: true) && ok

    let inlineYAML = header + """

        tlsmirror-opts: { primary-key: \(key), transport-layer-padding: { enabled: true }, defer-instance-derived-write-time: { base-nanoseconds: 1000000 } }
    """
    let inlineProfile = ProfileYAML.parse(inlineYAML)
    ok = check("行内 tlsmirror-opts + 嵌套 map", inlineProfile.proxies.first,
               wantPadding: true) && ok

    // serialize → parse 往返（UI 保存后重新加载）不能丢 tlsmirror-opts。
    let roundTrip = ProfileYAML.parse(ProfileYAML.serialize(blockProfile))
    ok = check("serialize→parse 往返", roundTrip.proxies.first,
               wantPadding: true) && ok

    // 没配 tlsmirror-opts 的节点不应被误判成 TLSMirror。
    let plainYAML = header + "\n"
    let plainProfile = ProfileYAML.parse(plainYAML)
    if let proxy = plainProfile.proxies.first {
        let parsed = TLSMirrorClientOptions.parse(config: proxy.fields,
                                                  maps: proxy.maps)
        if parsed.options != nil || parsed.error != nil {
            print("FAIL 普通 TLS 节点被解析成 tlsmirror-opts")
            ok = false
        } else {
            print("  PASS  普通 TLS 节点不触发 tlsmirror-opts")
        }
    }
    return ok
}

// MARK: - main

let arguments = CommandLine.arguments
if arguments.count >= 2 && arguments[1] == "--variants" {
    exit(runVariantCheck() ? 0 : 2)
}
if arguments.count >= 2 && arguments[1] == "--profile-check" {
    exit(runProfileCheck() ? 0 : 2)
}
if arguments.count >= 2 && arguments[1] == "--expect-fail" {
    exit(runExpectFailProbe(Array(arguments.dropFirst(2))))
}

guard arguments.count >= 9 else {
    FileHandle.standardError.write(Data(
        ("usage: tlsmirror-selftest <server> <port> <uuid> <alterId> <cipher> "
         + "<targetHost> <targetPort> <totalBytes> [network] [ws-path]\n").utf8))
    exit(1)
}
let server = arguments[1]
let portText = arguments[2]
// arguments[3] 是 uuid（探针固定用同一个 UUID；保留参数位与其它自检一致）
let alterId = arguments[4]
let cipherConfig = arguments[5]
let targetHost = arguments[6]
let targetPort = UInt16(arguments[7]) ?? 0
let total = Int(arguments[8]) ?? 0
let network = arguments.count > 9 ? arguments[9] : ""
let transport = arguments.count > 10 ? arguments[10] : ""
let config = makeConfig(server: server, port: portText, ciphers: cipherConfig,
                        network: network, transport: transport)
let maps = probeMaps()
guard VMessDialer.supports(config: config, maps: maps) else {
    print("FAIL VMessDialer.supports == false")
    print("DEBUG config=\(config) maps=\(maps)")
    if let reason = VMessDialer.tlsMirrorError(config: config, maps: maps,
                                               reality: nil) {
        print("DEBUG tlsMirrorError=\(reason)")
    }
    exit(2)
}
let dialer = VMessDialer(name: "tlsmirror-selftest", config: config, maps: maps)
let label = "alterId=\(alterId)/\(cipherConfig)/\(network.isEmpty ? "tcp" : network)"
exit(runStreamProbe(dialer: dialer, targetHost: targetHost,
                    targetPort: targetPort, total: total, label: label))
