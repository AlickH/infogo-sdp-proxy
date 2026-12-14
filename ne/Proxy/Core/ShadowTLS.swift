import Foundation
import CommonCrypto

/// mihomo/Clash Meta 的 `shadow-tls-opts`（VLESS/VMess/Trojan/AnyTLS 的外层 TLS 修饰器）。
///
/// 语义（与 mihomo `adapter/outbound` 的 ShadowTLSOptions 对齐）：
///   - ShadowTLS 是**取代**节点 TLS 的传输层，不是叠在 TLS 里面：外层 TLS 握手
///     的对方是掩蔽站点（handshake dest），握手完成后协议字节流跑在 ShadowTLS
///     记录层里。所以协议必须本来就有 TLS（VLESS/VMess 需要 `tls: true`；
///     Trojan/AnyTLS 天生就是 TLS）。
///   - `host`（或 `sni`）：掩蔽站点域名，即 ShadowTLS 握手的 SNI。mihomo 没有
///     独立 host 字段，它把节点的 `servername`（缺省 server）当作握手 Host；
///     这里优先取 `shadow-tls-opts.host`/`sni`，其次节点 `servername`/`sni`，
///     最后 server，兼容两种写法。
///   - `password`：ShadowTLS 密码（v3 为 PSK、v1/v2 为 HMAC 密钥，必填）。
///   - `version`：1/2/3。省略时与 mihomo 一致按 v2 处理。
///   - `skip-cert-verify`：不校验掩蔽站点证书链/主机名。缺省用节点级
///     `skip-cert-verify`（mihomo 的 skip-cert-verify 就是这个语义）。
struct ShadowTLSClientOptions: Sendable, Equatable {
    /// 掩蔽站点 SNI（ShadowTLS 握手的 Host）。
    let host: String
    let password: String
    let version: Int
    let skipVerify: Bool

    struct Parsed {
        /// 不是 ShadowTLS 节点时为 nil。
        let options: ShadowTLSClientOptions?
        /// 非 nil = 该节点的 shadow-tls-opts 必须拒绝（注册与建连阶段都要用）。
        let error: String?
    }

    /// 从节点配置解析。没有 `shadow-tls-opts`（或为空）返回 nil 配置、无错误。
    static func parse(config: [String: String],
                      maps: [String: [String: String]],
                      server: String) -> Parsed {
        guard let opts = maps["shadow-tls-opts"], !opts.isEmpty else {
            if config.bool("shadow-tls") {
                // 平铺布尔开关不是 mihomo 的字段；静默忽略会让节点按普通 TLS
                // 连接。明确要求写成 shadow-tls-opts。
                return Parsed(options: nil, error:
                    "shadow-tls 是平铺开关，不支持；请用 shadow-tls-opts"
                    + "（host/password/version/skip-cert-verify）")
            }
            return Parsed(options: nil, error: nil)
        }
        let versionText = (opts["version"] ?? "").trimmingCharacters(in: .whitespaces)
        // 省略时与 mihomo 一致按 v2 处理；1/2/3 均已接线（v3 强制 PSK，
        // v1 老协议、v2 的 session_id HMAC 均在下方 switch 分派实现）。
        let version = versionText.isEmpty ? 2 : (Int(versionText) ?? -1)
        guard (1...3).contains(version) else {
            return Parsed(options: nil, error:
                "version 只支持 1/2/3（收到 \(versionText.isEmpty ? "缺省" : versionText)）")
        }
        let password = opts["password"] ?? ""
        guard !password.isEmpty else {
            return Parsed(options: nil, error: "需要 password（ShadowTLS 密码）")
        }
        var host = (opts["host"] ?? opts["sni"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        if host.isEmpty {
            // mihomo 的 ShadowTLS 握手 Host 就是节点 serverName（缺省 server）。
            host = (config["servername"] ?? config["sni"] ?? "")
                .trimmingCharacters(in: .whitespaces)
        }
        if host.isEmpty {
            host = server.trimmingCharacters(in: .whitespaces)
        }
        guard !host.isEmpty else {
            return Parsed(options: nil, error:
                "需要 host（掩蔽站点域名）；也可以写在节点 servername/sni 里")
        }
        let skip = opts.bool("skip-cert-verify") || config.bool("skip-cert-verify")
        return Parsed(options: ShadowTLSClientOptions(
            host: host, password: password, version: version, skipVerify: skip),
            error: nil)
    }
}

/// ShadowTLS v1/v2/v3 的 TLS 记录层。
///
/// 三种版本的 TLS 握手都由 `RealityTLSStream` 的 plain 模式完成（自建
/// ClientHello；v1/v2 的 session_id 是普通随机值，v3 是 random28 + HMAC）。
/// 握手完成后的协议差异：
///   - v1：直接裸 TCP 透传（无认证、无记录层；服务端只是把 TLS 握手转发给
///     真实站点，之后返回原始连接）；
///   - v2：握手期间服务端→客户端字节被 HMAC-SHA1(password) 哈希。第一段上行
///     payload 前加 8 字节哈希前缀；之后双向数据都包进 TLS applicationData
///     记录（无额外 MAC）。服务端用同样的哈希校验第一段 payload；
///   - v3：session_id HMAC 认证；每条记录 4 字节 HMAC（上行 "C"、下行 "S"），
///     握手后第一段 seed applicationData 用 ignore 哈希校验后丢弃。
final class ShadowTLSStream: ProxyStream, @unchecked Sendable {
    private let tls: RealityTLSStream
    private let version: Int
    private let password: String
    private let workQueue = DispatchQueue(label: "com.alick.flame.shadowtls.work")
    private let callbackQueue: DispatchQueue
    private let lock = NSLock()

    // v3 的双向记录 MAC
    private var addCtx = CCHmacContext()
    private var verifyCtx = CCHmacContext()
    private var ignoreCtx = CCHmacContext()
    private var ignorePending = true

    // v2 第一段上行 payload 的 8 字节 HMAC 前缀
    private var firstWritePending = true
    private var firstWriteHMAC = Data()

    private static let rxReadSize: UInt = 262_144

    private var prefix = Data()
    private var rawBuffer = Data()
    private var rawOffset = 0
    private var pendingOutput = Data()
    private var pendingOutputOffset = 0
    private var pendingMaximum = 1
    private var closed = false
    private var failure: Error?
    private var pendingReceive: ((Data?, Bool, Error?) -> Void)?
    /// 建连期间没有外部强引用；自持到 whenReady 回调，避免 init 返回即被 ARC 释放。
    private var startupRetain: ShadowTLSStream?

    var onFailure: ((Error) -> Void)?

    /// 建连 + TLS 握手。完成时返回一个已切到 ShadowTLS 记录层的流。
    init(host: String, port: UInt16, sni: String, password: String,
         version: Int, skipVerify: Bool, queue: DispatchQueue,
         completion: @escaping @Sendable (Result<ShadowTLSStream, Error>) -> Void) {
        self.version = version
        self.password = password
        self.callbackQueue = queue
        self.tls = RealityTLSStream(
            host: host, port: port, sni: sni,
            shadowPassword: version == 3 ? password : "",
            alpn: ["h2", "http/1.1"],
            skipVerify: skipVerify)
        self.startupRetain = self
        tls.whenReady { [weak self] error in
            // 失败时 RealityTLS 先调 failureHandler（本类 fail()）再回 ready
            // completions；若这里先 guard self，可能在自持释放后把错误吞掉，
            // 上层只会看到超时。所以错误分支必须无条件回调 completion。
            if let error {
                queue.async { [weak self] in
                    self?.startupRetain = nil
                    completion(.failure(error))
                }
                return
            }
            guard let self else {
                queue.async {
                    completion(.failure(DialerError.transport("ShadowTLS 初始化对象已释放")))
                }
                return
            }
            // 在 RealityTLS 队列上原子完成 raw 模式切换与状态快照，防止后续 socket 读被误解包。
            let serverRandom = self.tls.serverRandom
            let hsHMACInput = self.tls.shadowHandshakeHMACInput ?? Data()
            let plainReceived = self.tls.plainHandshakeReceivedBytes ?? Data()
            let leftover = self.tls.switchToRawReadAndTakeLeftover()
            self.tls.switchToRawWrite()

            queue.async { [weak self] in
                guard let self else {
                    completion(.failure(DialerError.transport("ShadowTLS 初始化对象已释放")))
                    return
                }
                guard (1...3).contains(self.version) else {
                    self.startupRetain = nil
                    completion(.failure(DialerError.badConfig(
                        "ShadowTLS 只支持 version=1/2/3，收到 \(self.version)")))
                    return
                }
                switch self.version {
                case 3:
                    guard let random = serverRandom, random.count == 32 else {
                        self.startupRetain = nil
                        completion(.failure(DialerError.transport("ShadowTLS 缺少 server random")))
                        return
                    }
                    self.setupHMAC(serverRandom: random, handshakeHMACInput: hsHMACInput)
                case 2:
                    var mac = [UInt8](repeating: 0, count: Int(CC_SHA1_DIGEST_LENGTH))
                    let key = [UInt8](self.password.utf8)
                    let bytes = [UInt8](plainReceived)
                    CCHmac(CCHmacAlgorithm(kCCHmacAlgSHA1), key, key.count,
                           bytes, bytes.count, &mac)
                    self.firstWriteHMAC = Data(mac[0..<8])
                default:
                    break
                }
                if !leftover.isEmpty { self.prefix.append(leftover) }
                self.startupRetain = nil
                completion(.success(self))
            }
        }
        tls.failureHandler = { [weak self] error in
            queue.async { [weak self] in
                self?.fail(error)
            }
        }
    }

    private func setupHMAC(serverRandom: Data, handshakeHMACInput: Data) {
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
        if !handshakeHMACInput.isEmpty {
            let hsBytes = [UInt8](handshakeHMACInput)
            CCHmacUpdate(&ignoreCtx, hsBytes, hsBytes.count)
        }
    }

    // MARK: - 写

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        workQueue.async { [weak self] in
            guard let self else { return }
            if let failure = self.failure {
                completion(failure); return
            }
            if self.closed {
                completion(DialerError.transport("ShadowTLS 连接已关闭")); return
            }
            switch self.version {
            case 1:
                self.tls.sendBytes(data) { error in completion(error) }
            case 2:
                let packed = self.packV2Records(data)
                guard !packed.isEmpty else { completion(nil); return }
                self.tls.sendBytes(packed) { [weak self] error in
                    if let error { self?.workQueue.async { self?.fail(error) } }
                    completion(error)
                }
            default:
                let packed = self.packV3Records(data)
                guard !packed.isEmpty else { completion(nil); return }
                self.tls.sendBytes(packed) { [weak self] error in
                    if let error { self?.workQueue.async { self?.fail(error) } }
                    completion(error)
                }
            }
        }
    }

    /// v2：所有 <=16384B 记录单次分配打包，一次异步发送（消除逐记录阻塞信号量）。
    private func packV2Records(_ data: Data) -> Data {
        let payload: Data
        if firstWritePending {
            firstWritePending = false
            var combined = Data(capacity: firstWriteHMAC.count + data.count)
            combined.append(firstWriteHMAC)
            combined.append(data)
            payload = combined
        } else {
            payload = data
        }
        let total = payload.count
        guard total > 0 else { return Data() }
        let recordCount = (total + 16_383) / 16_384
        var out = Data(count: total + recordCount * 5)
        payload.withUnsafeBytes { srcRaw in
            out.withUnsafeMutableBytes { dstRaw in
                guard let src = srcRaw.baseAddress,
                      let dst = dstRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                    return
                }
                var srcOff = 0
                var dstOff = 0
                while srcOff < total {
                    let len = min(16_384, total - srcOff)
                    dst[dstOff] = 0x17
                    dst[dstOff + 1] = 0x03
                    dst[dstOff + 2] = 0x03
                    dst[dstOff + 3] = UInt8((len >> 8) & 0xff)
                    dst[dstOff + 4] = UInt8(len & 0xff)
                    memcpy(dst + dstOff + 5, src + srcOff, len)
                    srcOff += len
                    dstOff += 5 + len
                }
            }
        }
        return out
    }

    /// v3：按 16384B 切分并单次分配打包所有 TLS 0x17 + 4B HMAC 记录，消除逐记录阻塞信号量与拷贝。
    private func packV3Records(_ data: Data) -> Data {
        let total = data.count
        guard total > 0 else { return Data() }
        let recordCount = (total + 16_383) / 16_384
        var out = Data(count: total + recordCount * 9)
        var mac = [UInt8](repeating: 0, count: Int(CC_SHA1_DIGEST_LENGTH))
        data.withUnsafeBytes { srcRaw in
            out.withUnsafeMutableBytes { dstRaw in
                guard let src = srcRaw.baseAddress,
                      let dst = dstRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else {
                    return
                }
                var srcOff = 0
                var dstOff = 0
                while srcOff < total {
                    let len = min(16_384, total - srcOff)
                    let chunkPtr = src + srcOff
                    var macCtx = addCtx
                    CCHmacUpdate(&macCtx, chunkPtr, len)
                    CCHmacFinal(&macCtx, &mac)
                    CCHmacUpdate(&addCtx, chunkPtr, len)
                    CCHmacUpdate(&addCtx, mac, 4)

                    let recLen = len + 4
                    dst[dstOff] = 0x17
                    dst[dstOff + 1] = 0x03
                    dst[dstOff + 2] = 0x03
                    dst[dstOff + 3] = UInt8((recLen >> 8) & 0xff)
                    dst[dstOff + 4] = UInt8(recLen & 0xff)
                    dst[dstOff + 5] = mac[0]
                    dst[dstOff + 6] = mac[1]
                    dst[dstOff + 7] = mac[2]
                    dst[dstOff + 8] = mac[3]
                    memcpy(dst + dstOff + 9, chunkPtr, len)
                    srcOff += len
                    dstOff += 9 + len
                }
            }
        }
        return out
    }

    // MARK: - 读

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

    private enum NextPayloadResult {
        case needMore
        case consumed(Data?)
        case failed
    }

    private func deliverIfPossible() {
        if pendingReceive == nil { return }
        if pendingOutput.count == pendingOutputOffset {
            if !prefix.isEmpty {
                if rawOffset == rawBuffer.count {
                    rawBuffer = prefix
                    rawOffset = 0
                } else {
                    rawBuffer.append(prefix)
                }
                prefix.removeAll(keepingCapacity: true)
            }
            while pendingOutput.count - pendingOutputOffset < pendingMaximum {
                if version == 1 {
                    let avail = rawBuffer.count - rawOffset
                    if avail > 0 {
                        if rawOffset == 0 && pendingOutput.count == pendingOutputOffset {
                            pendingOutput = rawBuffer
                            pendingOutputOffset = 0
                        } else {
                            let s = rawBuffer.startIndex + rawOffset
                            pendingOutput.append(rawBuffer[s..<rawBuffer.endIndex])
                        }
                        rawBuffer = Data()
                        rawOffset = 0
                    }
                    break
                } else {
                    switch nextPayload() {
                    case .consumed(let payload):
                        if let payload, !payload.isEmpty {
                            if pendingOutput.count == pendingOutputOffset {
                                pendingOutput = payload
                                pendingOutputOffset = 0
                            } else {
                                pendingOutput.append(payload)
                            }
                        }
                        continue
                    case .failed:
                        compactRawBufferIfNeeded()
                        if let error = failure {
                            deliver(data: nil, done: true, error: error)
                        }
                        return
                    case .needMore:
                        break
                    }
                    break
                }
            }
            compactRawBufferIfNeeded()
            if pendingOutput.count == pendingOutputOffset {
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
        let avail = pendingOutput.count - pendingOutputOffset
        let chunk: Data
        if avail <= pendingMaximum && pendingOutputOffset == 0 {
            chunk = pendingOutput
            pendingOutput = Data()
        } else {
            let n = min(avail, pendingMaximum)
            let s = pendingOutput.startIndex + pendingOutputOffset
            chunk = Data(pendingOutput[s..<(s + n)])
            pendingOutputOffset += n
            if pendingOutputOffset == pendingOutput.count {
                pendingOutput = Data()
                pendingOutputOffset = 0
            } else if pendingOutputOffset >= 65_536 && pendingOutputOffset * 2 >= pendingOutput.count {
                pendingOutput.removeFirst(pendingOutputOffset)
                pendingOutputOffset = 0
            }
        }
        deliver(data: chunk, done: false)
    }

    private func compactRawBufferIfNeeded() {
        if rawOffset == rawBuffer.count {
            rawBuffer = Data()
            rawOffset = 0
        } else if rawOffset >= 65_536 && rawOffset * 2 >= rawBuffer.count {
            rawBuffer.removeFirst(rawOffset)
            rawOffset = 0
        }
    }

    /// v2/v3 的记录解析；直接从 `rawBuffer` 原地校验 HMAC，零整块 `[UInt8]` 拷贝。
    private func nextPayload() -> NextPayloadResult {
        let avail = rawBuffer.count - rawOffset
        guard avail >= 5 else { return .needMore }
        let base = rawBuffer.startIndex + rawOffset
        let type = rawBuffer[base]
        let verHi = rawBuffer[base + 1]
        let verLo = rawBuffer[base + 2]
        let length = (Int(rawBuffer[base + 3]) << 8) | Int(rawBuffer[base + 4])
        let recLen = 5 + length
        guard avail >= recLen else { return .needMore }
        let recOffset = rawOffset
        rawOffset += recLen
        guard verHi == 0x03 && verLo == 0x03 else {
            fail(DialerError.transport(
                String(format: "ShadowTLS 记录版本非法 0x%02x%02x", verHi, verLo)))
            return .failed
        }
        switch type {
        case 0x17:
            if version == 2 {
                let body = length > 0 ? Data(rawBuffer[(base + 5)..<(base + recLen)]) : Data()
                return .consumed(body)
            }
            guard length >= 4 else {
                fail(DialerError.transport("ShadowTLS 记录过短")); return .failed
            }
            let payloadLen = length - 4
            var hmacOK = false
            var ignored = false
            rawBuffer.withUnsafeBytes { raw in
                guard let ptr = raw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
                let macPtr = ptr + recOffset + 5
                let payloadPtr = macPtr + 4
                var expected = [UInt8](repeating: 0, count: Int(CC_SHA1_DIGEST_LENGTH))
                if ignorePending {
                    var ctx = ignoreCtx
                    if payloadLen > 0 { CCHmacUpdate(&ctx, payloadPtr, payloadLen) }
                    CCHmacFinal(&ctx, &expected)
                    if expected[0] == macPtr[0] && expected[1] == macPtr[1]
                        && expected[2] == macPtr[2] && expected[3] == macPtr[3] {
                        if payloadLen > 0 { CCHmacUpdate(&ignoreCtx, payloadPtr, payloadLen) }
                        ignored = true
                        hmacOK = true
                        return
                    }
                    ignorePending = false
                }
                var ctx = verifyCtx
                if payloadLen > 0 { CCHmacUpdate(&ctx, payloadPtr, payloadLen) }
                CCHmacFinal(&ctx, &expected)
                guard expected[0] == macPtr[0] && expected[1] == macPtr[1]
                    && expected[2] == macPtr[2] && expected[3] == macPtr[3] else {
                    return
                }
                if payloadLen > 0 { CCHmacUpdate(&verifyCtx, payloadPtr, payloadLen) }
                CCHmacUpdate(&verifyCtx, macPtr, 4)
                hmacOK = true
            }
            if !hmacOK {
                fail(DialerError.transport("ShadowTLS HMAC 校验失败")); return .failed
            }
            if ignored { return .consumed(nil) }
            if payloadLen == 0 { return .consumed(Data()) }
            return .consumed(Data(rawBuffer[(base + 9)..<(base + recLen)]))
        case 0x15:
            fail(DialerError.transport("ShadowTLS 收到 alert")); return .failed
        default:
            fail(DialerError.transport("ShadowTLS 未知记录类型 \(type)")); return .failed
        }
    }

    private func fillBuffer() {
        guard pendingReceive != nil, !closed, failure == nil else { return }
        tls.receiveMaximumLength(Self.rxReadSize) { [weak self] data, done, error in
            guard let self else { return }
            self.workQueue.async { [weak self] in
                guard let self else { return }
                if let error {
                    self.fail(error); return
                }
                if let data, !data.isEmpty {
                    if self.rawOffset == self.rawBuffer.count {
                        self.rawBuffer = data
                        self.rawOffset = 0
                    } else {
                        self.rawBuffer.append(data)
                    }
                }
                if done { self.closed = true }
                self.deliverIfPossible()
            }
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

// MARK: - 工厂

extension ShadowTLSStream {
    /// 按 version 建立 ShadowTLS 连接。
    ///
    /// v2/v3 走手写 TLS 1.3（RealityTLS plain 模式）；v1 必须先做 TLS 1.2
    /// 握手（mihomo 的 v1 中继靠 ChangeCipherSpec 判断握手结束，TLS 1.3 的
    /// 加密记录会让它误判），所以 v1 用 BoringSSL 的 TLS 1.2 握手，握手完成后
    /// 直接裸 TCP 透传。v1 只在定义了 BORING_TLS 的构建（生产 SDPNE）可用。
    static func connect(host: String, port: UInt16, sni: String, password: String,
                        version: Int, skipVerify: Bool, queue: DispatchQueue,
                        completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        switch version {
        case 1:
#if BORING_TLS
            ShadowTLSV1Stream.connect(host: host, port: port, sni: sni,
                                      skipVerify: skipVerify, queue: queue,
                                      completion: completion)
#else
            completion(.failure(DialerError.badConfig(
                "ShadowTLS v1 需要 BORING_TLS 构建（TLS 1.2 握手）")))
#endif
        case 2, 3:
            ShadowTLSStream(host: host, port: port, sni: sni, password: password,
                            version: version, skipVerify: skipVerify,
                            queue: queue) { result in
                completion(result.map { $0 as ProxyStream })
            }
        default:
            completion(.failure(DialerError.badConfig(
                "ShadowTLS 只支持 version=1/2/3，收到 \(version)")))
        }
    }
}

#if BORING_TLS
/// ShadowTLS v1：TLS 1.2 握手后裸 TCP 透传。
///
/// v1 是历史协议（无认证、无记录层）；服务端把 TLS 握手转发给真实站点后
/// 直接返回原始连接。客户端需要在握手完成后停止 TLS 记录层，把底层流原样
/// 交给上层协议（SS/Snell）。
final class ShadowTLSV1Stream: ProxyStream, @unchecked Sendable {
    private static let handshakeTimeout: TimeInterval = 12

    private let base: ProxyStream
    private let client: BoringTLSClient
    private let queue: DispatchQueue
    private let work: DispatchQueue

    var onFailure: ((Error) -> Void)?

    // 以下状态只在 work 队列上读写。
    private var handshakeDone = false
    private var finished = false
    private var failure: Error?
    private var baseEOF = false
    private var reading = false
    private var sending = false
    private var outbox = Data()
    private var outboxCompletions: [() -> Void] = []
    private var inbound = Data()
    private var inboundOffset = 0
    private var pendingRead: ((Data?, Bool, Error?) -> Void)?
    private var pendingReadMax = 1
    private var writeQueue: [(data: Data, completion: (Error?) -> Void)] = []
    private var writeQueueHead = 0
    private var writing = false

    private init(base: ProxyStream, client: BoringTLSClient, queue: DispatchQueue) {
        self.base = base
        self.client = client
        self.queue = queue
        self.work = DispatchQueue(label: "com.alick.flame.shadowtls.v1", qos: .userInitiated)
    }

    static func connect(host: String, port: UInt16, sni: String,
                        skipVerify: Bool, queue: DispatchQueue,
                        completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        ProxyTransport.connectStream(server: host, port: port, tls: nil, queue: queue) { result in
            switch result {
            case .failure(let error):
                completion(.failure(error))
            case .success(let base):
                let options = BoringTLSOptions()
                options.serverName = sni
                options.skipVerify = skipVerify
                options.alpn = ["h2", "http/1.1"]
                options.maxTLSVersion = "1.2"
                let client: BoringTLSClient
                do {
                    client = try BoringTLSClient(options: options)
                } catch {
                    base.cancel()
                    let ns = error as NSError
                    completion(.failure(DialerError.transport(
                        "ShadowTLS v1 TLS 配置无效：\(ns.localizedDescription)")))
                    return
                }
                let stream = ShadowTLSV1Stream(base: base, client: client, queue: queue)
                stream.start { error in
                    if let error {
                        completion(.failure(error))
                    } else {
                        completion(.success(stream))
                    }
                }
            }
        }
    }

    private func start(_ completion: @escaping (Error?) -> Void) {
        work.async {
            self.handshakeCompletion = completion
            self.base.onFailure = { [weak self] error in
                guard let self else { return }
                self.work.async { self.fail(error) }
            }
            self.work.asyncAfter(deadline: .now() + Self.handshakeTimeout) { [weak self] in
                guard let self, !self.handshakeDone, !self.finished else { return }
                self.fail(DialerError.transport(
                    "ShadowTLS v1 握手超时（\(Int(Self.handshakeTimeout))s）"))
            }
            self.pump()
        }
    }

    private var handshakeCompletion: ((Error?) -> Void)?

    private func pump() {
        guard !finished, failure == nil else { return }
        if !handshakeDone {
            runHandshake()
        }
        if handshakeDone {
            flushWrites()
            processRead()
        }
        flushOutbox()
    }

    private func feedOneHandshakeRecord() -> Bool {
        guard inbound.count >= 5 else { return false }
        let s = inbound.startIndex
        let len = (Int(inbound[s + 3]) << 8) | Int(inbound[s + 4])
        if len > 18432 {
            // 非法超长记录：整段喂给 BoringSSL 让其立刻报协议错误。
            let all = inbound
            inbound.removeAll(keepingCapacity: true)
            client.feedInput(all)
            return true
        }
        guard inbound.count >= 5 + len else { return false }
        let record = Data(inbound.prefix(5 + len))
        inbound.removeFirst(5 + len)
        client.feedInput(record)
        return true
    }

    private func runHandshake() {
        while !handshakeDone && !finished && failure == nil {
            var error: NSError?
            let status = client.handshake(&error)
            drainOutput()
            switch status {
            case .OK:
                handshakeDone = true
                // 握手完成的这一拍先把剩余的 TLS 记录发完（CCS+Finished），
                // 再回调上层；回调也投递到 work 队列，保证后续写入排在后面。
                flushOutbox { [weak self] in
                    guard let self, !self.finished, self.failure == nil else { return }
                    let completion = self.handshakeCompletion
                    self.handshakeCompletion = nil
                    completion?(nil)
                }
                return
            case .wantRead:
                // 逐条 TLS 记录喂给 BoringSSL，保证 Server Finished 之后的裸 TCP
                // 字节留在 inbound，不会被 BoringSSL _rbio 提前吞掉。
                if feedOneHandshakeRecord() {
                    continue
                }
                readBase()
                return
            case .wantWrite:
                flushOutbox()
                if !outbox.isEmpty { return }
            case .error:
                fail(DialerError.transport(
                    "ShadowTLS v1 TLS 握手失败：\(error?.localizedDescription ?? "未知")"))
                return
            case .closed:
                fail(DialerError.transport("ShadowTLS v1 TLS 握手被对端关闭"))
                return
            @unknown default:
                fail(DialerError.transport("ShadowTLS v1 TLS 握手状态未知"))
                return
            }
        }
    }

    private func drainOutput() {
        if let output = client.takeOutput(), !output.isEmpty {
            outbox.append(output)
        }
    }

    private func readBase() {
        guard !reading, !finished else { return }
        reading = true
        base.receive(maximumLength: 262_144) { [weak self] data, done, error in
            guard let self else { return }
            self.work.async {
                self.reading = false
                if let error {
                    self.fail(error)
                    return
                }
                if let data, !data.isEmpty {
                    self.inbound.append(data)
                    if self.handshakeDone {
                        self.processRead()
                    } else {
                        self.pump()
                    }
                }
                if done { self.baseEOF = true }
                if self.baseEOF {
                    if self.handshakeDone {
                        self.processRead()
                    } else {
                        self.fail(DialerError.transport("ShadowTLS v1 握手期间对端关闭"))
                    }
                }
            }
        }
    }

    private func flushOutbox(_ completion: (() -> Void)? = nil) {
        if let completion {
            outboxCompletions.append(completion)
        }
        if sending {
            return
        }
        guard !outbox.isEmpty else {
            let callbacks = outboxCompletions
            outboxCompletions.removeAll()
            for cb in callbacks { cb() }
            return
        }
        let data = outbox
        outbox.removeAll(keepingCapacity: true)
        sending = true
        base.send(data) { [weak self] error in
            guard let self else { return }
            self.work.async {
                self.sending = false
                if let error {
                    self.fail(error)
                    return
                }
                self.flushOutbox()
            }
        }
    }

    private func flushWrites() {
        guard !writing, !finished else { return }
        guard writeQueueHead < writeQueue.count else {
            writeQueue.removeAll(keepingCapacity: true)
            writeQueueHead = 0
            return
        }
        writing = true
        let (data, completion) = writeQueue[writeQueueHead]
        writeQueueHead += 1
        if writeQueueHead == writeQueue.count {
            writeQueue.removeAll(keepingCapacity: true)
            writeQueueHead = 0
        } else if writeQueueHead >= 64 && writeQueueHead * 2 >= writeQueue.count {
            writeQueue.removeFirst(writeQueueHead)
            writeQueueHead = 0
        }
        base.send(data) { [weak self] error in
            guard let self else { return }
            self.work.async {
                self.writing = false
                if let error { self.fail(error) }
                completion(error)
                self.flushWrites()
                self.pump()
            }
        }
    }

    private func processRead() {
        guard handshakeDone, let completion = pendingRead, !finished,
              failure == nil else { return }
        let avail = inbound.count - inboundOffset
        if avail > 0 {
            let chunk: Data
            if avail <= pendingReadMax && inboundOffset == 0 {
                chunk = inbound
                inbound = Data()
            } else {
                let n = min(avail, pendingReadMax)
                let s = inbound.startIndex + inboundOffset
                chunk = Data(inbound[s..<(s + n)])
                inboundOffset += n
                if inboundOffset == inbound.count {
                    inbound = Data()
                    inboundOffset = 0
                } else if inboundOffset >= 65_536 && inboundOffset * 2 >= inbound.count {
                    inbound.removeFirst(inboundOffset)
                    inboundOffset = 0
                }
            }
            pendingRead = nil
            completion(chunk, false, nil)
            return
        }
        if baseEOF {
            pendingRead = nil
            completion(nil, true, nil)
            return
        }
        guard !reading else { return }
        let maxLength = max(pendingReadMax, 65_536)
        reading = true
        base.receive(maximumLength: maxLength) { [weak self] data, done, error in
            guard let self else { return }
            self.work.async {
                self.reading = false
                if let error {
                    self.fail(error)
                    return
                }
                if let data, !data.isEmpty {
                    if self.inboundOffset == self.inbound.count {
                        self.inbound = data
                        self.inboundOffset = 0
                    } else {
                        self.inbound.append(data)
                    }
                }
                if done { self.baseEOF = true }
                self.processRead()
            }
        }
    }

    private func fail(_ error: Error) {
        guard failure == nil, !finished else { return }
        failure = error
        finished = true
        outboxCompletions.removeAll()
        base.cancel()
        let completion = handshakeCompletion
        handshakeCompletion = nil
        completion?(error)
        if let pending = pendingRead {
            pendingRead = nil
            pending(nil, true, error)
        }
        let queued = writeQueueHead < writeQueue.count
            ? Array(writeQueue[writeQueueHead...])
            : []
        writeQueue.removeAll()
        writeQueueHead = 0
        for (_, queuedCompletion) in queued { queuedCompletion(error) }
        onFailure?(error)
    }

    // MARK: - ProxyStream

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        work.async {
            if let failure = self.failure { completion(failure); return }
            if self.finished {
                completion(DialerError.transport("ShadowTLS v1 连接已关闭")); return
            }
            self.writeQueue.append((data, completion))
            self.flushWrites()
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        work.async {
            if let failure = self.failure { completion(nil, true, failure); return }
            if self.pendingRead != nil {
                completion(nil, true, DialerError.transport("ShadowTLS v1 重复 receive"))
                return
            }
            self.pendingRead = completion
            self.pendingReadMax = max(1, maximumLength)
            self.processRead()
        }
    }

    func finishSend() { base.finishSend() }
    func cancel() {
        work.async {
            self.finished = true
            self.base.cancel()
        }
    }
}
#endif
