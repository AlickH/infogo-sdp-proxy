import Foundation
import Network

/// Sudoku HTTP 伪装隧道自检：真实 mihomo sudoku inbound + 本机 TCP echo。
///
/// legacy / stream / poll / ws 四种模式使用同一套 KIP + AEAD + 数独混淆，
/// 区别只在底层字节通道，因此每个模式都做完整回显比对。
@main
struct SudokuSelfTest {
    static func main() {
        setvbuf(stdout, nil, _IONBF, 0)
        let env = ProcessInfo.processInfo.environment
        if let path = env["SUDOKU_SPLIT_VECTORS"] {
            guard let text = try? String(contentsOfFile: path, encoding: .utf8) else {
                print("FAIL 读不到拆分私钥向量 \(path)")
                exit(1)
            }
            var checked = 0
            for line in text.split(whereSeparator: { $0 == "\n" }) {
                let parts = line.split(separator: " ")
                guard parts.count == 2 else { continue }
                let split = String(parts[0])
                let expected = String(parts[1]).lowercased()
                guard SudokuEd25519.isValidSplitKey(split),
                      let got = SudokuEd25519.publicKey(fromSplitKey: split) else {
                    print("FAIL 拆分私钥无法解析: \(split)")
                    exit(1)
                }
                guard got == expected else {
                    print("FAIL 公钥不一致\n  split=\(split)\n  want=\(expected)\n  got =\(got)")
                    exit(1)
                }
                checked += 1
            }
            // r = L 不是 canonical scalar。
            let orderHex = "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"
            let bad = orderHex + String(repeating: "0", count: 64)
            guard !SudokuEd25519.isValidSplitKey(bad),
                  SudokuEd25519.publicKey(fromSplitKey: bad) == nil else {
                print("FAIL 非法拆分私钥未被拒绝")
                exit(1)
            }
            print("PASS sudoku 64B 拆分私钥 \(checked) 组向量与参考实现一致")
            exit(0)
        }
        guard let portText = env["SUDOKU_PORT"], let port = UInt16(portText),
              let key = env["SUDOKU_KEY"] else {
            print("FAIL 缺少 SUDOKU_PORT / SUDOKU_KEY")
            exit(1)
        }
        let udpMode = env["SUDOKU_UDP"] == "1"
        if env["SUDOKU_TLS_CHECK"] == "1" {
            do {
                let tcp = try ByteTCP(host: "example.com", port: 443, tls: true,
                                      serverName: "example.com")
                try tcp.start(timeout: 15)
                try tcp.send(Data("GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n".utf8))
                guard let data = try tcp.readSome(max: 4096),
                      String(decoding: data, as: UTF8.self).hasPrefix("HTTP/1.") else {
                    print("FAIL TLS 传输：example.com:443 未返回 HTTP 响应")
                    exit(1)
                }
                tcp.cancel()
                print("PASS sudoku TLS 传输（example.com:443，系统信任链 + SNI）")
                exit(0)
            } catch {
                print("FAIL TLS 传输: \(error)")
                exit(1)
            }
        }
        let mode = env["SUDOKU_MODE"] ?? "legacy"
        let pathRoot = env["SUDOKU_PATH_ROOT"] ?? ""
        let pureDownlink = env["SUDOKU_PURE"] == "1"
        let tableType = env["SUDOKU_TABLE"] ?? "prefer_entropy"
        let aead = env["SUDOKU_AEAD"] ?? "chacha20-poly1305"
        let targetPort: UInt16
        if udpMode {
            targetPort = 0
        } else {
            guard let targetText = env["SUDOKU_TARGET_PORT"], let t = UInt16(targetText) else {
                print("FAIL 缺少 SUDOKU_TARGET_PORT")
                exit(1)
            }
            targetPort = t
        }

        var fields: [String: String] = [
            "server": "127.0.0.1",
            "port": "\(port)",
            "key": key,
            "aead-method": aead,
            "table-type": tableType,
            "enable-pure-downlink": pureDownlink ? "true" : "false",
        ]
        let useMux = env["SUDOKU_MUX"] == "1"
        // SUDOKU_MULTIPLEX 用于显式测试 off/auto/on 三种语义；SUDOKU_MUX=1 是旧用法。
        let multiplex = env["SUDOKU_MULTIPLEX"]
            ?? (useMux ? "on" : "")
        let useMultiplexedStreams = multiplex == "on"
        // http-mask-host 只覆盖 HTTP Host 头（mihomo 语义），TLS SNI 仍是 server。
        let maskHost = (env["SUDOKU_HOST"] ?? "").trimmingCharacters(in: .whitespaces)
        var maps: [String: [String: String]] = [:]
        if mode == "none" {
            fields["http-mask"] = "false"
            if !multiplex.isEmpty { fields["multiplex"] = multiplex }
        } else if mode == "legacy" {
            fields["http-mask"] = "true"
            fields["http-mask-mode"] = "legacy"
            if !maskHost.isEmpty { fields["http-mask-host"] = maskHost }
        } else {
            maps["httpmask"] = ["mode": mode]
            if !pathRoot.isEmpty { maps["httpmask"]?["path-root"] = pathRoot }
            if !multiplex.isEmpty { maps["httpmask"]?["multiplex"] = multiplex }
            if !maskHost.isEmpty { maps["httpmask"]?["host"] = maskHost }
        }

        guard SudokuDialer.supports(config: fields, maps: maps) else {
            print("FAIL sudoku supports() 拒绝了 mode=\(mode) 配置")
            exit(1)
        }
        let dialer = SudokuDialer(name: "sudoku-selftest", config: fields, maps: maps)

        var maskConfig = SudokuHTTPMaskConfig(config: fields, maps: maps)
        if mode == "legacy" || mode == "none" {
            maskConfig.mode = .legacy
        }
        let cfg = SudokuClientConfig(
            server: "127.0.0.1", port: port, key: key,
            aeadMethod: aead, tableType: tableType, customTable: "",
            paddingMin: 2, paddingMax: 7, pureDownlink: pureDownlink,
            mask: maskConfig)

        if udpMode {
            runUDP(dialer: dialer, mode: mode, port: port, key: key, env: env)
            exit(0)
        }

        if useMultiplexedStreams {
            runMultiplex(dialer: dialer, targetPort: targetPort, mode: mode,
                         hostOverride: maskHost)
            exit(0)
        }

        let session: SudokuSession
        do {
            session = try SudokuClient.connect(cfg, targetHost: "127.0.0.1",
                                               targetPort: targetPort, timeout: 15)
        } catch {
            print("FAIL mode=\(mode) 连接失败: \(error)")
            exit(1)
        }

        for size in [64, 1200, 8192, 65536] {
            var payload = Data()
            var seed: UInt8 = UInt8(size & 0xff)
            for _ in 0..<size {
                payload.append(seed)
                seed = seed &* 31 &+ 7
            }
            do {
                try session.writeApp([UInt8](payload))
                let reply = try session.readExactlyApp(size)
                guard Data(reply) == payload else {
                    print("FAIL mode=\(mode) \(size)B 回显不一致（收到 \(reply.count)B）")
                    exit(1)
                }
            } catch {
                print("FAIL mode=\(mode) \(size)B 收发失败: \(error)")
                exit(1)
            }
        }

        print("PASS sudoku mode=\(mode)\(pathRoot.isEmpty ? "" : " pathRoot=\(pathRoot)") "
              + "64/1200/8192/65536B 回显一致")
        exit(0)
    }
}


// MARK: - multiplex=on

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

private func dialStream(_ dialer: SudokuDialer, port: UInt16) -> ProxyStream? {
    let sem = DispatchSemaphore(value: 0)
    let box = Box<Result<ProxyStream, Error>?>(nil)
    dialer.connect(host: "127.0.0.1", port: port, queue: .global()) { result in
        box.set(result)
        sem.signal()
    }
    guard sem.wait(timeout: .now() + 20) == .success else {
        print("FAIL mux 建流超时")
        return nil
    }
    switch box.get {
    case .success(let stream)?:
        return stream
    case .failure(let error)?:
        print("FAIL mux 建流失败: \(error)")
        return nil
    case nil:
        print("FAIL mux 建流无回调")
        return nil
    }
}

private func sendAll(_ stream: ProxyStream, _ data: Data) -> Bool {
    let sem = DispatchSemaphore(value: 0)
    let box = Box<Error?>(nil)
    stream.send(data) { error in
        box.set(error)
        sem.signal()
    }
    if sem.wait(timeout: .now() + 20) == .timedOut {
        print("FAIL mux 发送超时")
        return false
    }
    if let error = box.get {
        print("FAIL mux 发送失败: \(error)")
        return false
    }
    return true
}

private func receiveExactly(_ stream: ProxyStream, _ count: Int) -> Data? {
    var out = Data()
    while out.count < count {
        let sem = DispatchSemaphore(value: 0)
        let box = Box<(Data?, Bool, Error?)>((nil, false, nil))
        stream.receive(maximumLength: count - out.count) { data, done, error in
            box.set((data, done, error))
            sem.signal()
        }
        if sem.wait(timeout: .now() + 30) == .timedOut {
            print("FAIL mux 接收超时（已收 \(out.count)/\(count)B）")
            return nil
        }
        let (data, done, error) = box.get
        if let error {
            print("FAIL mux 接收失败: \(error)")
            return nil
        }
        if let data { out.append(data) }
        if done {
            print("FAIL mux 对端提前关闭（已收 \(out.count)/\(count)B）")
            return nil
        }
    }
    return out
}

private func pattern(_ size: Int, _ seed: UInt8) -> Data {
    var out = Data()
    var value = seed
    for _ in 0..<size {
        out.append(value)
        value = value &* 31 &+ 7
    }
    return out
}

private func runMultiplex(dialer: SudokuDialer, targetPort: UInt16, mode: String,
                          hostOverride: String = "") {
    guard let a = dialStream(dialer, port: targetPort),
          let b = dialStream(dialer, port: targetPort) else {
        exit(1)
    }
    // 两条流交错发送：A 发完不等回显就发 B；若服务端把逻辑流混在一起就会错位。
    let payloadA = pattern(200_000, 0x11)
    let payloadB = pattern(7_000, 0x77)
    guard sendAll(a, payloadA) else { exit(1) }
    guard sendAll(b, payloadB) else { exit(1) }
    guard let replyA = receiveExactly(a, payloadA.count), replyA == payloadA else {
        print("FAIL mux 流 A 回显不一致")
        exit(1)
    }
    guard let replyB = receiveExactly(b, payloadB.count), replyB == payloadB else {
        print("FAIL mux 流 B 回显不一致")
        exit(1)
    }
    a.cancel()
    b.cancel()
    print("PASS sudoku multiplex mode=\(mode) 200000B/7000B 双逻辑流交错回显一致")
    exit(0)
}

// MARK: - UoT（UDP over Sudoku tunnel）

/// Sudoku UDP 自检：通过 SudokuDialer 的 UoT 承载发数据报，校验回程字节与
/// 回包地址。目标覆盖 IPv4 与域名（域名由服务端 hosts 静态映射解析）。
private func runUDP(dialer: SudokuDialer, mode: String, port: UInt16, key: String,
                    env: [String: String]) {
    guard let echoText = env["SUDOKU_UDP_TARGET_PORT"], let echoPort = UInt16(echoText) else {
        print("FAIL 缺少 SUDOKU_UDP_TARGET_PORT")
        exit(1)
    }
    let domain = (env["SUDOKU_UDP_DOMAIN"] ?? "").trimmingCharacters(in: .whitespaces)
    var targets: [(label: String, host: String)] = [("IPv4", "127.0.0.1")]
    if !domain.isEmpty {
        targets.append(("域名", domain))
    }
    for target in targets {
        runUDPTarget(dialer: dialer, mode: mode, label: target.label,
                     host: target.host, echoPort: echoPort)
    }
    runUDPCloseSemantics(dialer: dialer, echoPort: echoPort)
    runUDPRejection(port: port, key: key)
}

private func runUDPTarget(dialer: SudokuDialer, mode: String, label: String,
                          host: String, echoPort: UInt16) {
    guard let transport = dialer.udpTransport(host: host, port: echoPort, queue: .global()) else {
        print("FAIL sudoku UDP \(label) 目标 \(host):\(echoPort) 无法建立 UoT 会话")
        exit(1)
    }
    defer { transport.close() }
    // 回包地址是 UDP echo 的套接字地址：目标无论写 IP 还是域名，服务端
    // 解析后回程都应来自 127.0.0.1:<echoPort>。
    let expectedAddress = "127.0.0.1:\(echoPort)"

    for size in [32, 1200, 8192] {
        let payload = pattern(size, UInt8(truncatingIfNeeded: size))
        if let error = transport.send(payload, host: host, port: echoPort) {
            print("FAIL sudoku UDP \(label) \(size)B 发送失败: \(error)")
            exit(1)
        }
        guard let reply = udpReceive(transport, timeout: 20) else {
            print("FAIL sudoku UDP \(label) \(size)B 接收失败/超时")
            exit(1)
        }
        guard reply.payload == payload else {
            print("FAIL sudoku UDP \(label) \(size)B 回程不一致（收到 \(reply.payload.count)B）")
            exit(1)
        }
        guard reply.address == expectedAddress else {
            print("FAIL sudoku UDP \(label) \(size)B 回包地址错误：\(reply.address)"
                  + "（期望 \(expectedAddress)）")
            exit(1)
        }
    }

    // 数据报边界：连续两帧不能粘连或拆开，先后顺序保持。
    let first = pattern(32, 0x11)
    let second = pattern(1200, 0x77)
    if let error = transport.send(first, host: host, port: echoPort) {
        print("FAIL sudoku UDP \(label) 边界帧 A 发送失败: \(error)")
        exit(1)
    }
    if let error = transport.send(second, host: host, port: echoPort) {
        print("FAIL sudoku UDP \(label) 边界帧 B 发送失败: \(error)")
        exit(1)
    }
    guard let replyA = udpReceive(transport, timeout: 20), replyA.payload == first else {
        print("FAIL sudoku UDP \(label) 边界帧 A 回程不一致")
        exit(1)
    }
    guard let replyB = udpReceive(transport, timeout: 20), replyB.payload == second else {
        print("FAIL sudoku UDP \(label) 边界帧 B 回程不一致")
        exit(1)
    }

    print("PASS sudoku UoT mode=\(mode) \(label) 目标 \(host):\(echoPort) "
          + "32/1200/8192B 回程一致，回包地址 \(expectedAddress)，连续两帧边界正确")
}

/// 关闭后必须明确拒绝，而不是让调用方以为还能收发。
private func runUDPCloseSemantics(dialer: SudokuDialer, echoPort: UInt16) {
    guard let transport = dialer.udpTransport(host: "127.0.0.1", port: echoPort,
                                              queue: .global()) else {
        print("FAIL sudoku UDP 关闭语义用例无法建立会话")
        exit(1)
    }
    transport.close()
    guard transport.receive() == nil else {
        print("FAIL sudoku UDP close 后 receive 仍返回数据")
        exit(1)
    }
    guard transport.send(Data([0x01]), host: "127.0.0.1", port: echoPort) != nil else {
        print("FAIL sudoku UDP close 后 send 未报错")
        exit(1)
    }
    print("PASS sudoku UDP close 后 receive 返回 nil、send 明确报错")
}

/// 不支持的配置必须显式拒绝：supports() 为 false 时 udpTransport 返回 nil，
/// 不能悄悄给出一条 UDP 会话。
private func runUDPRejection(port: UInt16, key: String) {
    let unsupported: [String: String] = [
        "server": "127.0.0.1",
        "port": "\(port)",
        "key": key,
        "aead-method": "aes-256-gcm",
    ]
    guard !SudokuDialer.supports(config: unsupported, maps: [:]) else {
        print("FAIL sudoku supports() 接受了不支持的 aead-method")
        exit(1)
    }
    let dialer = SudokuDialer(name: "sudoku-selftest-bad", config: unsupported, maps: [:])
    guard dialer.udpTransport(host: "127.0.0.1", port: 9, queue: .global()) == nil else {
        print("FAIL sudoku 不支持的配置仍返回了 UDP transport")
        exit(1)
    }
    print("PASS sudoku UDP 不支持的 aead-method 被明确拒绝（supports=false，udpTransport=nil）")
}

private func udpReceive(_ transport: UDPFlowTransport,
                        timeout: TimeInterval) -> (payload: Data, address: String)? {
    let semaphore = DispatchSemaphore(value: 0)
    let box = Box<(payload: Data, address: String)?>(nil)
    DispatchQueue.global().async {
        box.set(transport.receive())
        semaphore.signal()
    }
    guard semaphore.wait(timeout: .now() + timeout) == .success else { return nil }
    return box.get
}
