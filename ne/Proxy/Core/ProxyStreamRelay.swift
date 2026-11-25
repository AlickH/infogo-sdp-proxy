import Foundation

/// 统一的双 `ProxyStream` 回调驱动中继（事件驱动、零每包 Task/Continuation 分配）。
///
/// 供 `LocalProxyServer` 等入口在握手完成后直接搬运 `NWConnectionStream ↔ ProxyStream`，
/// 避免把 `ProxyStream` 包装成 `ByteStream` 再走 `async/await` 通道造成的每块
/// continuation 分配与跨 Task 切换开销，同时与 `NativeRelay` 保持一致的有界背压
/// （`maxInFlight = 384 KiB`）和双向半关闭语义（`finishSend`）。
final class ProxyStreamRelay: @unchecked Sendable {
    private static let chunk = 64 * 1024
    private static let maxInFlight = 384 * 1024

    private final class Direction {
        let from: ProxyStream
        let to: ProxyStream
        var inFlight = 0
        var eof = false
        var sendFinished = false
        var receivePaused = false

        init(from: ProxyStream, to: ProxyStream) {
            self.from = from
            self.to = to
        }
    }

    private let a: ProxyStream
    private let b: ProxyStream
    private let ab: Direction
    private let ba: Direction
    private let queue: DispatchQueue
    private var closed = false
    private var onComplete: (() -> Void)?

    init(_ a: ProxyStream, _ b: ProxyStream,
         queue: DispatchQueue = DispatchQueue(label: "com.alick.flame.stream.relay",
                                              qos: .userInitiated)) {
        self.a = a
        self.b = b
        self.ab = Direction(from: a, to: b)
        self.ba = Direction(from: b, to: a)
        self.queue = queue
    }

    /// 异步等待双向转发结束（两端正常半关闭或任一端出错）。
    static func run(_ a: ProxyStream, _ b: ProxyStream) async {
        let relay = ProxyStreamRelay(a, b)
        await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
            let once = OnceFlag()
            relay.start {
                if once.fire() {
                    cont.resume()
                }
            }
        }
    }

    func start(onComplete: @escaping () -> Void) {
        queue.async {
            self.onComplete = onComplete
            self.a.onFailure = { [weak self] _ in
                self?.queue.async { self?.close() }
            }
            self.b.onFailure = { [weak self] _ in
                self?.queue.async { self?.close() }
            }
            self.pumpReceive(self.ab)
            self.pumpReceive(self.ba)
        }
    }

    private func pumpReceive(_ dir: Direction) {
        guard !closed, !dir.receivePaused, !dir.eof else { return }
        dir.from.receive(maximumLength: Self.chunk) { [weak self] data, isDone, err in
            guard let self else { return }
            self.queue.async {
                guard !self.closed else { return }
                if err != nil {
                    self.close()
                    return
                }
                if let data, !data.isEmpty {
                    let len = data.count
                    dir.inFlight += len
                    dir.to.send(data) { [weak self] sendErr in
                        guard let self else { return }
                        self.queue.async {
                            guard !self.closed else { return }
                            dir.inFlight -= len
                            if sendErr != nil {
                                self.close()
                                return
                            }
                            if dir.receivePaused && !dir.eof && dir.inFlight < Self.maxInFlight / 2 {
                                dir.receivePaused = false
                                self.pumpReceive(dir)
                            }
                            self.maybeFinishDirection(dir)
                        }
                    }
                }
                if isDone {
                    dir.eof = true
                    self.maybeFinishDirection(dir)
                } else if dir.inFlight >= Self.maxInFlight {
                    dir.receivePaused = true
                } else {
                    self.pumpReceive(dir)
                }
            }
        }
    }

    private func maybeFinishDirection(_ dir: Direction) {
        guard dir.eof, dir.inFlight == 0, !dir.sendFinished, !closed else { return }
        dir.sendFinished = true
        dir.to.finishSend()
        if ab.sendFinished && ba.sendFinished {
            // 两端均已收到 EOF 且在途数据全部送出：立刻结束 await，给最后一个 FIN 50ms 排空窗口再 cancel。
            closed = true
            a.onFailure = nil
            b.onFailure = nil
            let cb = onComplete
            onComplete = nil
            cb?()
            let sa = a, sb = b
            queue.asyncAfter(deadline: .now() + 0.05) {
                sa.cancel()
                sb.cancel()
            }
        }
    }

    private func close() {
        guard !closed else { return }
        closed = true
        a.onFailure = nil
        b.onFailure = nil
        a.cancel()
        b.cancel()
        let cb = onComplete
        onComplete = nil
        cb?()
    }
}
