import Foundation
import Tsbridge

/// 一条 WG netstack TCP 流。读用独立队列（Go 的 Read 会阻塞），写单独串行化，
/// 这样待读不会卡住发送与半关闭。
final class WGStream: ProxyStream, @unchecked Sendable {
    private let connection: Int64
    private let readQueue = DispatchQueue(label: "com.alick.sdp.wg.read")
    private let writeQueue = DispatchQueue(label: "com.alick.sdp.wg.write")
    private let lock = NSLock()
    private var closed = false
    private var readPending = false

    init(connection: Int64) {
        self.connection = connection
    }

    deinit {
        cancel()
    }

    var onFailure: ((Error) -> Void)?

    private var isClosed: Bool {
        lock.lock(); defer { lock.unlock() }
        return closed
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        writeQueue.async { [self] in
            guard !isClosed else {
                completion(DialerError.transport("连接已关闭"))
                return
            }
            var written: Int32 = 0
            var nsError: NSError?
            if TsbridgeWgConnWrite(connection, data, &written, &nsError) {
                if written == Int32(data.count) {
                    completion(nil)
                } else {
                    completion(DialerError.transport("短写：\(written)/\(data.count)"))
                }
            } else {
                completion(DialerError.transport(nsError?.localizedDescription ?? "写入失败"))
            }
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        lock.lock()
        if closed { lock.unlock(); completion(nil, true, nil); return }
        // 同一时刻只允许一个 pending read：Go 侧 conn.Read 不是可重入的。
        guard !readPending else {
            lock.unlock()
            completion(nil, false, DialerError.transport("已有未完成的 receive"))
            return
        }
        readPending = true
        lock.unlock()

        readQueue.async { [self] in
            var nsError: NSError?
            let data = TsbridgeWgConnRead(connection, Int32(maximumLength), &nsError)
            lock.lock()
            readPending = false
            let wasClosed = closed
            lock.unlock()
            if let data, !data.isEmpty {
                completion(data, false, nil)
            } else if let nsError, !wasClosed {
                let error = DialerError.transport(nsError.localizedDescription)
                onFailure?(error)
                completion(nil, true, error)
            } else {
                completion(nil, true, nil)
            }
        }
    }

    func finishSend() {
        // 半关闭只关写侧；通过 writeQueue 串行投递，避免越过已排队的写操作提前发 FIN。
        writeQueue.async { [self] in
            guard !isClosed else { return }
            var nsError: NSError?
            _ = TsbridgeWgConnCloseWrite(connection, &nsError)
        }
    }

    func cancel() {
        lock.lock()
        guard !closed else { lock.unlock(); return }
        closed = true
        lock.unlock()
        // 关闭连接会唤醒阻塞中的 Read。
        TsbridgeWgConnClose(connection)
    }
}
