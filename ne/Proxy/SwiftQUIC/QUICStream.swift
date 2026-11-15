import Foundation

/// 一条 QUIC 双向流。接口与 `ProxyStream` 一致：
///
///   - `send` 由调用方串行调用，数据按调用顺序进入发送缓冲；
///   - 同时只有一个 `receive` 在途；
///   - `finishSend` 只关写侧，读侧仍可继续收；
///   - `cancel` 关闭整条流（RESET_STREAM + STOP_SENDING）。
///
/// 所有回调和状态变更都在 Connection 的内部队列上执行。
final class SwiftQUICStream: ProxyStream, @unchecked Sendable {
    let id: UInt64
    private weak var connection: SwiftQUICConnection?
    private let state: QUICStreamState

    var onFailure: ((Error) -> Void)? {
        get { state.onFailure }
        set { state.onFailure = newValue }
    }

    init(connection: SwiftQUICConnection, state: QUICStreamState) {
        self.connection = connection
        self.state = state
        self.id = state.id
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        guard let connection else {
            completion(QUICError.closed("连接已释放"))
            return
        }
        connection.queue.async {
            connection.streamSend(stream: self.state, data: data, completion: completion)
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        guard let connection else {
            completion(nil, false, QUICError.closed("连接已释放"))
            return
        }
        connection.queue.async {
            connection.streamReceive(stream: self.state,
                                     maximumLength: maximumLength,
                                     completion: completion)
        }
    }

    func finishSend() {
        guard let connection else { return }
        connection.queue.async {
            connection.streamFinishSend(stream: self.state)
        }
    }

    func cancel() {
        guard let connection else { return }
        connection.queue.async {
            connection.streamCancel(stream: self.state)
        }
    }
}
