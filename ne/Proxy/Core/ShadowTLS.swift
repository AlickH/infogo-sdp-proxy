import Foundation
import CommonCrypto

/// ShadowTLS v3 的 TLS 记录层。
///
/// TLS 握手由 `RealityTLSStream` 的 plain 模式完成（自建 ClientHello、
/// session_id = random28 + HMAC-SHA1(password, ClientHello)[:4]，服务端
/// 用 server random 做后续认证）。握手完成后这里的职责：
///   - 写：把明文切成 TLS application data 记录，前缀 4 字节 HMAC；
///   - 读：校验 4 字节 HMAC，去掉后交付明文；
///   - 握手后的第一段“种子”applicationData 用 readHMAC 校验后丢弃，
///     和 mihomo 的 hmacIgnore 行为一致。
final class ShadowTLSStream: ProxyStream, @unchecked Sendable {
    private let tls: RealityTLSStream
    private let password: String
    private let workQueue: DispatchQueue
    private let lock = NSLock()

    private var addCtx = CCHmacContext()
    private var verifyCtx = CCHmacContext()
    private var ignoreCtx = CCHmacContext()
    private var ignorePending = true

    private var prefix = Data()
    private var rawBuffer = Data()
    private var pendingOutput = Data()
    private var closed = false
    private var failure: Error?
    private var pendingReceive: ((Data?, Bool, Error?) -> Void)?
    /// 建连期间没有外部强引用；自持到 whenReady 回调，避免 init 返回即被 ARC 释放。
    private var startupRetain: ShadowTLSStream?

    var onFailure: ((Error) -> Void)?

    /// 建连 + TLS 握手。完成时返回一个已切到 ShadowTLS 记录层的流。
    init(host: String, port: UInt16, sni: String, password: String,
         skipVerify: Bool, queue: DispatchQueue,
         completion: @escaping @Sendable (Result<ShadowTLSStream, Error>) -> Void) {
        self.password = password
        self.workQueue = queue
        self.tls = RealityTLSStream(
            host: host, port: port, sni: sni,
            shadowPassword: password,
            alpn: ["h2", "http/1.1"],
            skipVerify: skipVerify)
        self.startupRetain = self
        tls.whenReady { [weak self] error in
            // 失败时 RealityTLS 先调 failureHandler（本类 fail()）再回 ready
            // completions；若这里先 guard self，可能在自持释放后把错误吞掉，
            // 上层只会看到超时。所以错误分支必须无条件回调 completion。
            if let error {
                self?.startupRetain = nil
                completion(.failure(error))
                return
            }
            guard let self else {
                completion(.failure(DialerError.transport("ShadowTLS 初始化对象已释放")))
                return
            }
            guard let random = self.tls.serverRandom, random.count == 32 else {
                self.startupRetain = nil
                completion(.failure(DialerError.transport("ShadowTLS 缺少 server random")))
                return
            }
            self.setupHMAC(serverRandom: random)
            let leftover = self.tls.switchToRawReadAndTakeLeftover()
            self.tls.switchToRawWrite()
            if !leftover.isEmpty { self.prefix.append(leftover) }
            self.startupRetain = nil
            completion(.success(self))
        }
        tls.failureHandler = { [weak self] error in
            self?.fail(error)
        }
    }

    private func setupHMAC(serverRandom: Data) {
        let key = [UInt8](password.utf8)
        let random = [UInt8](serverRandom)
        CCHmacInit(&addCtx, CCHmacAlgorithm(kCCHmacAlgSHA1), key, key.count)
        CCHmacUpdate(&addCtx, random, random.count)
        CCHmacUpdate(&addCtx, [UInt8(ascii: "C")], 1)

        CCHmacInit(&verifyCtx, CCHmacAlgorithm(kCCHmacAlgSHA1), key, key.count)
        CCHmacUpdate(&verifyCtx, random, random.count)
        CCHmacUpdate(&verifyCtx, [UInt8(ascii: "S")], 1)

        CCHmacInit(&ignoreCtx, CCHmacAlgorithm(kCCHmacAlgSHA1), key, key.count)
        CCHmacUpdate(&ignoreCtx, random, random.count)
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        workQueue.async { [weak self] in
            guard let self else { return }
            if let failure = self.failure {
                completion(failure); return
            }
            if self.closed {
                completion(DialerError.transport("ShadowTLS 连接已关闭")); return
            }
            self.appendPayload(data, completion: completion)
        }
    }

    private func appendPayload(_ data: Data, completion: @escaping (Error?) -> Void) {
        let bytes = [UInt8](data)
        var remaining = bytes[...]
        var firstError: Error?
        while !remaining.isEmpty {
            let chunk = Array(remaining.prefix(16384))
            remaining = remaining.dropFirst(chunk.count)

            var macCtx = addCtx
            CCHmacUpdate(&macCtx, chunk, chunk.count)
            var mac = [UInt8](repeating: 0, count: Int(CC_SHA1_DIGEST_LENGTH))
            CCHmacFinal(&macCtx, &mac)
            CCHmacUpdate(&addCtx, chunk, chunk.count)
            CCHmacUpdate(&addCtx, mac, 4)

            var record = Data()
            record.append(0x17); record.append(0x03); record.append(0x03)
            let length = chunk.count + 4
            record.append(UInt8((length >> 8) & 0xff))
            record.append(UInt8(length & 0xff))
            record.append(contentsOf: mac[0..<4])
            record.append(contentsOf: chunk)

            if firstError != nil { continue }
            let sem = DispatchSemaphore(value: 0)
            var sendError: Error?
            tls.sendBytes(record) { error in
                sendError = error
                sem.signal()
            }
            if sem.wait(timeout: .now() + 10) == .timedOut {
                sendError = DialerError.transport("ShadowTLS 写超时")
            }
            if let sendError { firstError = sendError }
        }
        if let firstError { fail(firstError) }
        completion(firstError)
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        workQueue.async { [weak self] in
            guard let self else { return }
            if let failure = self.failure { completion(nil, true, failure); return }
            if self.closed { completion(nil, true, nil); return }
            if self.pendingReceive != nil {
                completion(nil, true, DialerError.transport("ShadowTLS 重复 receive")); return
            }
            self.pendingReceive = completion
            self.pendingMaximum = max(1, maximumLength)
            self.deliverIfPossible()
        }
    }

    private var pendingMaximum = 1

    private func deliverIfPossible() {
        if pendingReceive == nil { return }
        if pendingOutput.isEmpty {
            if !prefix.isEmpty {
                rawBuffer.append(prefix)
                prefix.removeAll(keepingCapacity: true)
            }
            while pendingOutput.isEmpty {
                if let payload = nextPayload() {
                    pendingOutput.append(payload)
                    break
                }
                if let error = failure {
                    deliver(data: nil, done: true, error: error); return
                }
                if closed {
                    deliver(data: nil, done: true, error: nil); return
                }
                fillBuffer()
                return
            }
        }
        let n = min(pendingOutput.count, pendingMaximum)
        let chunk = pendingOutput.prefix(n)
        pendingOutput.removeFirst(n)
        deliver(data: Data(chunk), done: false)
    }

    private func nextPayload() -> Data? {
        guard rawBuffer.count >= 5 else { return nil }
        let bytes = [UInt8](rawBuffer)
        let type = bytes[0]
        let length = (Int(bytes[3]) << 8) | Int(bytes[4])
        guard bytes.count >= 5 + length else { return nil }
        rawBuffer.removeFirst(5 + length)
        let body = Data(bytes[5..<(5 + length)])
        switch type {
        case 0x17:
            guard body.count > 4 else { fail(DialerError.transport("ShadowTLS 记录过短")); return nil }
            let mac = [UInt8](body[0..<4])
            let payload = [UInt8](body[4...])
            if ignorePending {
                var ctx = ignoreCtx
                CCHmacUpdate(&ctx, payload, payload.count)
                var expected = [UInt8](repeating: 0, count: Int(CC_SHA1_DIGEST_LENGTH))
                CCHmacFinal(&ctx, &expected)
                if expected[0..<4].elementsEqual(mac) {
                    ignorePending = false
                    return nil
                }
                ignorePending = false
            }
            var ctx = verifyCtx
            CCHmacUpdate(&ctx, payload, payload.count)
            var expected = [UInt8](repeating: 0, count: Int(CC_SHA1_DIGEST_LENGTH))
            CCHmacFinal(&ctx, &expected)
            guard expected[0..<4].elementsEqual(mac) else {
                fail(DialerError.transport("ShadowTLS HMAC 校验失败")); return nil
            }
            CCHmacUpdate(&verifyCtx, payload, payload.count)
            CCHmacUpdate(&verifyCtx, mac, 4)
            return Data(payload)
        case 0x15:
            fail(DialerError.transport("ShadowTLS 收到 alert")); return nil
        case 0x14, 0x16:
            return nil
        default:
            fail(DialerError.transport("ShadowTLS 未知记录类型 \(type)")); return nil
        }
    }

    private func fillBuffer() {
        guard pendingReceive != nil, !closed, failure == nil else { return }
        tls.receiveMaximumLength(65536) { [weak self] data, done, error in
            guard let self else { return }
            if let error {
                self.fail(error); return
            }
            if let data, !data.isEmpty { self.rawBuffer.append(data) }
            if done { self.closed = true }
            self.deliverIfPossible()
        }
    }

    private func deliver(data: Data?, done: Bool, error: Error? = nil) {
        guard let completion = pendingReceive else { return }
        pendingReceive = nil
        completion(data, done, error)
    }

    private func fail(_ error: Error) {
        // 不要在这里释放 startupRetain：RealityTLS 的 fail 是先调本方法、
        // 再回调 whenReady；提前释放会让 whenReady 的错误回调拿不到 self。
        lock.lock()
        if failure == nil { failure = error }
        let handler = onFailure
        lock.unlock()
        if let completion = pendingReceive {
            pendingReceive = nil
            completion(nil, true, error)
        }
        handler?(error)
    }

    func finishSend() { tls.finishSend() }
    func cancel() { tls.cancel() }
}
