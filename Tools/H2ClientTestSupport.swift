// 让 HTTP2Client 能独立编译的最小桩：MASQUE 类型与默认 TLS 流。
// 自检用 PlainH2Bridge（h2c）代替 TLS，只验证帧/HPACK/请求响应语义。
import Foundation

enum MASQUERequestKind {
    case ip, udp, tcp
}

struct MASQUEIPRequestURI {
    let scheme: String
    let authority: String
    let path: String
    init(scheme: String, authority: String, path: String) {
        self.scheme = scheme
        self.authority = authority
        self.path = path
    }
}

func masqueLog(_ message: String) {}

final class HTTP2TLSStream {
    var handshakeMilliseconds: Double = 0
    var handshakeHandler: ((Error?) -> Void)?
    var dataHandler: ((Data) -> Void)?
    var failureHandler: ((Error) -> Void)?
    init(host: String, port: UInt16, sni: String?,
         privateKeyDER: Data?, certificateDER: Data?,
         pinnedServerKeyDER: Data?, skipVerify: Bool,
         allowMissingALPN: Bool, queue: DispatchQueue) {}
    func start() {}
    func write(_ data: Data, completion: @escaping (Error?) -> Void) { completion(nil) }
    func close() {}
}
