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
        var maps: [String: [String: String]] = [:]
        if mode == "legacy" {
            fields["http-mask"] = "true"
            fields["http-mask-mode"] = "legacy"
        } else {
            maps["httpmask"] = ["mode": mode]
            if !pathRoot.isEmpty { maps["httpmask"]?["path-root"] = pathRoot }
        }

        guard SudokuDialer.supports(config: fields, maps: maps) else {
            print("FAIL sudoku supports() 拒绝了 mode=\(mode) 配置")
            exit(1)
        }
        _ = SudokuDialer(name: "sudoku-selftest", config: fields, maps: maps)

        var maskConfig = SudokuHTTPMaskConfig(config: fields, maps: maps)
        if mode == "legacy" {
            maskConfig.mode = .legacy
        }
        let cfg = SudokuClientConfig(
            server: "127.0.0.1", port: port, key: key,
            aeadMethod: aead, tableType: tableType, customTable: "",
            paddingMin: 2, paddingMax: 7, pureDownlink: pureDownlink,
            mask: maskConfig)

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
