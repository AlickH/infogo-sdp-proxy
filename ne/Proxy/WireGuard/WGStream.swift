import Foundation

/// 一条原生 WG netstack TCP 流（直接包装 `NativeWGTCPConnection`，零 Go / cgo 依赖）。
final class WGStream: ProxyStream, @unchecked Sendable {
    private let connection: NativeWGTCPConnection

    init(connection: NativeWGTCPConnection) {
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
