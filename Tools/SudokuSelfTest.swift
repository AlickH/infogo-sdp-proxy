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
              let targetText = env["SUDOKU_TARGET_PORT"], let targetPort = UInt16(targetText),
              let key = env["SUDOKU_KEY"] else {
            print("FAIL 缺少 SUDOKU_PORT / SUDOKU_TARGET_PORT / SUDOKU_KEY")
            exit(1)
        }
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

        var fields: [String: String] = [
            "server": "127.0.0.1",
            "port": "\(port)",
            "key": key,
            "aead-method": aead,
            "table-type": tableType,
            "enable-pure-downlink": pureDownlink ? "true" : "false",
        ]
        let useMux = env["SUDOKU_MUX"] == "1"
        var maps: [String: [String: String]] = [:]
        if mode == "none" {
            fields["http-mask"] = "false"
            if useMux { fields["multiplex"] = "on" }
        } else if mode == "legacy" {
            fields["http-mask"] = "true"
            fields["http-mask-mode"] = "legacy"
        } else {
            maps["httpmask"] = ["mode": mode]
            if !pathRoot.isEmpty { maps["httpmask"]?["path-root"] = pathRoot }
            if useMux { maps["httpmask"]?["multiplex"] = "on" }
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

        if useMux {
            runMultiplex(dialer: dialer, targetPort: targetPort, mode: mode)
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

private func runMultiplex(dialer: SudokuDialer, targetPort: UInt16, mode: String) {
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
