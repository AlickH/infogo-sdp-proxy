import Foundation
import Network

/// VLESS 客户端（TCP 命令，无 mux / 无 REALITY）。
///
/// 请求（注意：VLESS 是**先端口后地址**，地址族编号也和 SOCKS5 不同）：
///
///     ver(1)=0 | uuid(16) | addons 长度(1) | addons | cmd(1)=1 | port(2) | atyp(1) | addr
///
/// 响应：`ver(1)=0 | addons 长度(1) | addons | payload…`
///
/// 未实现、明确交给 Go 的变体：`network: ws/grpc`、`flow: xtls-rprx-vision`
/// （XTLS 需要定制 TLS 记录层）、`reality-opts`（系统 TLS 给不了可控 ClientHello）。
final class VLESSDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["vless"] }

    static func supports(config: [String: String],
                         maps: [String: [String: String]]) -> Bool {
        let network = (config["network"] ?? "tcp").lowercased()
        guard network == "tcp" || network.isEmpty else { return false }
        guard (config["flow"] ?? "").isEmpty else { return false }
        guard maps["reality-opts"] == nil, !config.bool("reality") else { return false }
        guard maps["ws-opts"] == nil, maps["grpc-opts"] == nil else { return false }
        guard let uuid = config["uuid"], VLESSUUID.bytes(uuid) != nil else { return false }
        return true
    }

    private let name: String
    private let server: String
    private let port: UInt16
    private let uuid: String
    private let config: [String: String]

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        self.name = name
        self.config = config
        self.server = config["server"] ?? ""
        self.port = UInt16(config["port"] ?? "") ?? 0
        self.uuid = config["uuid"] ?? ""
    }

    func connect(host: String, port targetPort: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard !server.isEmpty, port > 0 else {
            completion(.failure(DialerError.badConfig("vless 需要 server 与 port")))
            return
        }
        guard let uuidBytes = VLESSUUID.bytes(uuid) else {
            completion(.failure(DialerError.badConfig("vless 需要合法 UUID")))
            return
        }
        guard let address = V2RayAddress.encode(host: host, port: targetPort) else {
            completion(.failure(DialerError.badConfig("目标地址过长")))
            return
        }
        let tls = config.bool("tls") ? ProxyTLS.from(config: config, server: server) : nil
        ProxyTransport.connect(server: server, port: port, tls: tls, queue: queue) { result in
            switch result {
            case .failure(let e):
                completion(.failure(e))
            case .success(let conn):
                var header: [UInt8] = [0x00]          // VLESS 版本
                header += uuidBytes
                header.append(0x00)                   // addons 长度
                header.append(0x01)                   // 命令：TCP
                header += address                     // 端口 + 地址族 + 地址
                ProxyTransport.send(conn, Data(header)) { err in
                    if let err { completion(.failure(err)); return }
                    completion(.success(VLESSStream(conn: conn, queue: queue)))
                }
            }
        }
    }
}

/// VMess / VLESS 共用的地址编码：**端口在前**；atyp 1=IPv4、2=域名、3=IPv6。
enum V2RayAddress {
    static func encode(host: String, port: UInt16) -> [UInt8]? {
        var out: [UInt8] = [UInt8(port >> 8), UInt8(port & 0xff)]
        if let v4 = IPv4Address(host) {
            out.append(0x01)
            out += [UInt8](v4.rawValue)
        } else if let v6 = IPv6Address(host) {
            out.append(0x03)
            out += [UInt8](v6.rawValue)
        } else {
            let domain = Array(host.utf8)
            guard domain.count <= 255 else { return nil }
            out.append(0x02)
            out.append(UInt8(domain.count))
            out += domain
        }
        return out
    }
}

enum VLESSUUID {
    /// 接受带 `-` 的 36 字符写法与 32 位十六进制。
    static func bytes(_ text: String) -> [UInt8]? {
        let hex = text.trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "-", with: "")
            .lowercased()
        guard hex.count == 32 else { return nil }
        var out: [UInt8] = []
        var i = hex.startIndex
        while i < hex.endIndex {
            let j = hex.index(i, offsetBy: 2)
            guard let byte = UInt8(hex[i..<j], radix: 16) else { return nil }
            out.append(byte)
            i = j
        }
        return out
    }
}

/// 把非 Sendable 的 completion 跨进 StreamRead 的 @Sendable 闭包。
/// 只为通过编译期检查；实际回调都发生在同一个串行队列上。
private final class VLESSReceiveBox: @unchecked Sendable {
    let completion: (Data?, Bool, Error?) -> Void
    init(_ completion: @escaping (Data?, Bool, Error?) -> Void) {
        self.completion = completion
    }
}

/// VLESS 的字节流：第一条响应前有两个字节的头（版本 + addons 长度），
/// 剥掉之后就是裸 TCP。头是延迟读的——有的服务器会把响应头和首批数据一起发。
final class VLESSStream: ProxyStream, @unchecked Sendable {
    private let conn: NWConnection
    private let queue: DispatchQueue

    private var responseHeaderRead = false
    private var readingHeader = false
    private var closed = false

    var onFailure: ((Error) -> Void)?

    init(conn: NWConnection, queue: DispatchQueue) {
        self.conn = conn
        self.queue = queue
        conn.stateUpdateHandler = { [weak self] state in
            switch state {
            case .failed(let e):
                self?.onFailure?(DialerError.transport("\(e)"))
            case .cancelled:
                self?.onFailure?(DialerError.transport("连接被取消"))
            default:
                break
            }
        }
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        ProxyTransport.send(conn, data, completion: completion)
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        if responseHeaderRead {
            readBody(maximumLength: maximumLength, completion: completion)
            return
        }
        if readingHeader {
            completion(nil, false, DialerError.transport("vless 并发读取"))
            return
        }
        readingHeader = true
        let box = VLESSReceiveBox(completion)
        StreamRead.exactly(conn, 2, queue: queue) { [weak self] result in
            guard let self else { return }
            switch result {
            case .failure(let e):
                self.readingHeader = false
                box.completion(nil, false, e)
            case .success(.none):
                self.readingHeader = false
                self.responseHeaderRead = true
                box.completion(nil, true, nil)
            case .success(.some(let head)):
                let version = head[head.startIndex]
                let addonsLength = Int(head[head.startIndex + 1])
                guard version == 0x00 else {
                    self.readingHeader = false
                    box.completion(nil, false,
                                   DialerError.transport("vless 响应版本错误：\(version)"))
                    return
                }
                StreamRead.exactly(self.conn, addonsLength, queue: self.queue) { second in
                    self.readingHeader = false
                    switch second {
                    case .failure(let e):
                        box.completion(nil, false, e)
                    case .success(.none):
                        self.responseHeaderRead = true
                        box.completion(nil, true, nil)
                    case .success(.some):
                        self.responseHeaderRead = true
                        self.readBody(maximumLength: maximumLength,
                                      completion: box.completion)
                    }
                }
            }
        }
    }

    private func readBody(maximumLength: Int,
                          completion: @escaping (Data?, Bool, Error?) -> Void) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: maximumLength) {
            data, _, isDone, err in
            if isPeerClosed(err) {
                completion(data, true, nil)
                return
            }
            completion(data, isDone, err.map { DialerError.transport("\($0)") })
        }
    }

    func finishSend() {
        conn.send(content: nil, contentContext: .finalMessage, isComplete: true,
                  completion: .contentProcessed { _ in })
    }

    func cancel() {
        closed = true
        conn.cancel()
    }
}
