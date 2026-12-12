import Foundation

/// 一条用户态协议栈 TCP 流（直接包装 `TunnelTCPConnection`，零 Go / cgo 依赖）。
final class TunnelTCPStream: ProxyStream, @unchecked Sendable {
    private let connection: TunnelTCPConnection

    init(connection: TunnelTCPConnection) {
        self.connection = connection
    }

    deinit {
        cancel()
    }

    var onFailure: ((Error) -> Void)? {
        get { connection.onFailure }
        set { connection.onFailure = newValue }
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        connection.send(data, completion: completion)
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        connection.receive(maximumLength: maximumLength, completion: completion)
    }

    func finishSend() {
        connection.finishSend()
    }

    func cancel() {
        connection.cancel()
    }
}

/// 过渡兼容：既有代码仍以旧名引用同一实现。
typealias WGStream = TunnelTCPStream
