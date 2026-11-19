import Foundation

/// RFC 9221 的 DATAGRAM 扩展端点。
///
/// DATAGRAM 与流数据完全独立：
///   - 不经过流控，也不占用流的 offset 空间；
///   - 不可靠，丢包不重传（拥塞控制仍然生效）；
///   - 保持消息边界，一次 `send` 对应一个 DATAGRAM 帧。
///
/// Hysteria2 的 UDP over QUIC 和 ShadowQuic 的 UDP 都建立在这个 API 上。
final class SwiftQUICDatagramTransport: @unchecked Sendable {
    private weak var connection: SwiftQUICConnection?
    private let state: QUICDatagramState

    init(connection: SwiftQUICConnection, state: QUICDatagramState) {
        self.connection = connection
        self.state = state
    }

    /// 对端接受的单个 DATAGRAM 载荷上限（字节）。0 表示对端不支持 DATAGRAM。
    var maxDatagramSize: Int {
        guard let connection else { return 0 }
        return connection.datagramPayloadLimit
    }

    /// 发送一个 DATAGRAM。`completion` 只表示「已经交给 QUIC 层」，
    /// 不表示对端收到；载荷超过 `maxDatagramSize` 时立即报错。
    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        guard let connection else {
            completion(QUICError.closed("连接已释放"))
            return
        }
        connection.queue.async {
            connection.datagramSend(state: self.state, data: data,
                                    completion: completion)
        }
    }

    /// 接收一个 DATAGRAM。同时只能有一个 receive 在途。连接关闭时
    /// completion 收到错误。
    func receive(completion: @escaping (Data?, Error?) -> Void) {
        guard let connection else {
            completion(nil, QUICError.closed("连接已释放"))
            return
        }
        connection.queue.async {
            connection.datagramReceive(state: self.state, completion: completion)
        }
    }

    /// 关闭这个 DATAGRAM 端点（不影响连接与流）。
    func close() {
        guard let connection else { return }
        connection.queue.async {
            connection.datagramClose(state: self.state)
        }
    }
}

/// 一个 DATAGRAM 端点的接收状态。Connection 只在内部队列上访问。
final class QUICDatagramState: @unchecked Sendable {
    var pendingReceive: ((Data?, Error?) -> Void)?
    var queued: [Data] = []
    var closed = false
    /// 端点创建时连接已经终结的原因。非 nil 时所有收发都按它失败，
    /// 不能表现成端点可用（见 SwiftQUICConnection.openDatagramTransport）。
    var failure: Error?
}
