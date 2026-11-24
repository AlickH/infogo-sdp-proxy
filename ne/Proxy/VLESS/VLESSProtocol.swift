import CryptoKit
import Foundation
import Network

/// VLESS / VMess 共用的线上编码，以及 VLESS 的请求头/响应头与字节流。
///
/// 请求（注意：VLESS 是**先端口后地址**，地址族编号也和 SOCKS5 不同）：
///
///     ver(1)=0 | uuid(16) | addons 长度(1) | addons | cmd(1)=1 | port(2) | atyp(1) | addr
///
/// cmd=3（mux）是唯一的例外：服务端按命令把目标固定成 v1.mux.cool，
/// **不再读地址**。此时多写的地址字节会被当成第一个 mux 帧的长度
/// （实测服务端报 `invalid metalen 9527`），所以 mux 头必须省略地址。
///
/// addons 是 protobuf：`flow` 是字段 1（string）。vision 时
/// `0a 10 "xtls-rprx-vision"`（18 字节），长度写 0x12。
///
/// 响应：`ver(1)=0 | addons 长度(1) | addons | payload…`
enum VLESSAddons {
    /// xtls-rprx-vision 的 addons protobuf 编码（含 1 字节长度前缀）。
    static let vision: [UInt8] = {
        let flow = Array("xtls-rprx-vision".utf8)
        var proto: [UInt8] = [0x0a, UInt8(flow.count)]
        proto += flow
        // 外层再套 1 字节 protobuf 长度（xray 的 EncodeHeaderAddons）
        return [UInt8(proto.count)] + proto
    }()

    /// 无 flow 时只有 1 字节的 0 长度。
    static let none: [UInt8] = [0x00]
}

enum VLESSRequest {
    /// mux（cmd=3）的请求头：**不带端口/地址**（见文件头）。
    static func encodeMux(uuid: [UInt8], addons: [UInt8]) -> [UInt8]? {
        guard uuid.count == 16 else { return nil }
        var out: [UInt8] = [0x00]
        out += uuid
        out += addons
        out.append(0x03)
        return out
    }

    /// 组装请求头。command 1=TCP；addons 是已编码的 protobuf（含长度前缀）。
    static func encode(uuid: [UInt8], command: UInt8, host: String, port: UInt16,
                       addons: [UInt8]) -> [UInt8]? {
        guard uuid.count == 16, let address = V2RayAddress.encode(host: host, port: port) else {
            return nil
        }
        var out: [UInt8] = [0x00]
        out += uuid
        out += addons
        out.append(command)
        out += address
        return out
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

    /// 从 `index` 处解一个 atyp+地址（端口在调用方之前已读）。
    /// 返回主机文本与消耗的字节数；IPv6 用 inet_ntop 的规范写法。
    static func decode(_ bytes: [UInt8], at index: Int) -> (host: String, consumed: Int)? {
        guard index < bytes.count else { return nil }
        let start = index + 1
        switch bytes[index] {
        case 0x01:
            guard bytes.count >= start + 4 else { return nil }
            let host = bytes[start..<(start + 4)].map(String.init).joined(separator: ".")
            return (host, 5)
        case 0x02:
            guard bytes.count >= start + 1 else { return nil }
            let length = Int(bytes[start])
            guard bytes.count >= start + 1 + length else { return nil }
            let host = String(decoding: bytes[(start + 1)..<(start + 1 + length)], as: UTF8.self)
            return (host, 2 + length)
        case 0x03:
            guard bytes.count >= start + 16 else { return nil }
            var address = in6_addr()
            withUnsafeMutableBytes(of: &address) { out in
                out.copyBytes(from: bytes[start..<(start + 16)])
            }
            var buffer = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
            inet_ntop(AF_INET6, &address, &buffer, socklen_t(INET6_ADDRSTRLEN))
            return (String(cString: buffer), 17)
        default:
            return nil
        }
    }
}

enum VLESSUUID {
    /// 接受带 `-` 的 36 字符写法与 32 位十六进制；非标准非空字符串按 RFC 4122 UUIDv5
    /// （`SHA-1(zeroNamespace + utf8)`，置 version=5、variant=RFC4122）推导，
    /// 与 Go `uuid.NewV5(uuid.Nil, text)` / mihomo / sing-vmess 一致。
    static func bytes(_ text: String) -> [UInt8]? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let hex = trimmed.replacingOccurrences(of: "-", with: "").lowercased()
        if hex.count == 32 {
            var out: [UInt8] = []
            out.reserveCapacity(16)
            var ok = true
            var i = hex.startIndex
            while i < hex.endIndex {
                let j = hex.index(i, offsetBy: 2)
                if let byte = UInt8(hex[i..<j], radix: 16) {
                    out.append(byte)
                } else {
                    ok = false
                    break
                }
                i = j
            }
            if ok { return out }
        }
        var material = Data(repeating: 0, count: 16)
        material.append(contentsOf: trimmed.utf8)
        var out = Array(Insecure.SHA1.hash(data: material).prefix(16))
        out[6] = (out[6] & 0x0f) | 0x50
        out[8] = (out[8] & 0x3f) | 0x80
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
///
/// inner 是下层传输：非 ws 时是 NWConnectionStream，ws 时是 WebSocketStream。
final class VLESSStream: ProxyStream, @unchecked Sendable {
    private let inner: ProxyStream
    private var responseHeaderRead = false
    private var readingHeader = false

    var onFailure: ((Error) -> Void)? {
        get { inner.onFailure }
        set { inner.onFailure = newValue }
    }

    init(inner: ProxyStream) {
        self.inner = inner
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        inner.send(data, completion: completion)
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        if responseHeaderRead {
            inner.receive(maximumLength: maximumLength, completion: completion)
            return
        }
        if readingHeader {
            completion(nil, false, DialerError.transport("vless 并发读取"))
            return
        }
        readingHeader = true
        let box = VLESSReceiveBox(completion)
        StreamRead.exactly(stream: inner, 2) { [weak self] result in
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
                StreamRead.exactly(stream: self.inner, addonsLength) { second in
                    self.readingHeader = false
                    switch second {
                    case .failure(let e):
                        box.completion(nil, false, e)
                    case .success(.none):
                        self.responseHeaderRead = true
                        box.completion(nil, true, nil)
                    case .success(.some):
                        self.responseHeaderRead = true
                        self.inner.receive(maximumLength: maximumLength,
                                           completion: box.completion)
                    }
                }
            }
        }
    }

    func finishSend() {
        inner.finishSend()
    }

    func cancel() {
        inner.cancel()
    }
}
