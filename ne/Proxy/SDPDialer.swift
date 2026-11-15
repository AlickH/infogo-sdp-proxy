import Foundation
import CryptoKit
import Network

/// SDP 原生拨号器：直接和 SDP 网关建 TLS + SOCKS5 + auth + CONNECT 流。
///
/// 这是把 SDP 当成普通 stream 节点，而不是再用 hev/L3 的 SDPEngine：
/// 一个进程只能跑一份 hev（lwIP），SDPEngine 和流式引擎同时起会失败。
final class SDPDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["sdp"] }

    private let gateway: String
    private let serverName: String
    private let token: String
    private let store = RuleStore()

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        let runtime = (SharedStore.readConfig()?["sdp"] as? [String: Any]) ?? [:]
        let gateways = (runtime["gateways"] as? [String]) ?? []
        let configured = (config["gateway"] ?? "").trimmingCharacters(in: .whitespaces)
        self.gateway = configured.isEmpty ? (gateways.first ?? "") : configured
        self.serverName = config["serverName"]
            ?? (runtime["serverName"] as? String)
            ?? "sdp.cscec5b.com.cn"
        self.token = config["token"] ?? (runtime["token"] as? String) ?? ""
        if let arr = runtime["rules"] as? [[String: Any]] {
            let parsed = arr.compactMap { d -> Rule? in
                func text(_ v: Any?) -> String {
                    if let s = v as? String { return s }
                    if let n = v as? NSNumber { return n.stringValue }
                    return ""
                }
                let p = text(d["pattern"])
                let resid = text(d["resid"])
                guard !p.isEmpty, !resid.isEmpty else { return nil }
                return Rule(pattern: p, resid: resid, ports: text(d["ports"]))
            }
            store.replacePolicy(parsed)
            SDPDialerLog.log("sdp rules=\(parsed.count)")
        }
    }

    static func supports(config: [String: String],
                         maps: [String: [String: String]] = [:]) -> Bool {
        !(config["token"] ?? "").isEmpty || (SharedStore.readConfig()?["sdp"] as? [String: Any]) != nil
    }

    func connect(host: String, port: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        Task {
            do {
                let resid = store.resid(host: host, port: port)
                let liveToken = SharedToken.read() ?? token
                guard !gateway.isEmpty, !liveToken.isEmpty, !resid.isEmpty else {
                    throw DialerError.badConfig("sdp 无可用路由 resid=\(resid)")
                }
                let tunnel = try await Gateway.dial(
                    gateway: gateway, serverName: serverName,
                    token: liveToken, host: host, port: port, resid: resid)
                SDPDialerLog.log("sdp tunnel ok \(host):\(port) resid=\(resid)")
                let stream = SDPTunnelStream(tunnel: tunnel, queue: queue)
                queue.async { completion(.success(stream)) }
            } catch {
                SDPDialerLog.log("sdp fail \(host):\(port) err=\(error)")
                queue.async { completion(.failure(DialerError.transport("sdp: \(error)"))) }
            }
        }
    }
}

enum SDPDialerLog {
    static func log(_ s: String) { Diag.log("sdp", s) }
}

/// 把 Gateway.dial 得到的 Tunnel 适配成 ProxyStream。
final class SDPTunnelStream: ProxyStream, @unchecked Sendable {
    private let tunnel: Tunnel
    private let queue: DispatchQueue
    var onFailure: ((Error) -> Void)?

    init(tunnel: Tunnel, queue: DispatchQueue) {
        self.tunnel = tunnel
        self.queue = queue
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        nonisolated(unsafe) let cb = completion
        let tunnel = self.tunnel
        let queue = self.queue
        Task {
            do {
                try await tunnel.send(data)
                queue.async { cb(nil) }
            } catch {
                queue.async { cb(error) }
            }
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        nonisolated(unsafe) let cb = completion
        let tunnel = self.tunnel
        let queue = self.queue
        Task {
            do {
                let data = try await tunnel.receive(max: maximumLength)
                queue.async { cb(data, data == nil, nil) }
            } catch {
                queue.async { cb(nil, true, error) }
            }
        }
    }

    func finishSend() {
        nonisolated(unsafe) let conn = tunnel.conn
        conn.send(content: Data(), isComplete: true,
                  completion: .contentProcessed { _ in })
    }

    func cancel() {
        tunnel.cancel()
    }
}


// MARK: - Sudoku（参考 mihomo transport/sudoku，独立 Swift 实现）

/// Sudoku 的 KIP 控制消息。magic "kip" | type | u16 BE len | payload。
enum SudokuKIP {
    static let magic = Data("kip".utf8)
    static let headerSize = 6
    static let maxPayload = 64 * 1024

    static let clientHello: UInt8 = 0x01
    static let serverHello: UInt8 = 0x02
    static let openTCP: UInt8 = 0x10
    static let startMux: UInt8 = 0x11
    static let startUoT: UInt8 = 0x12
    static let keepAlive: UInt8 = 0x14

    static let featOpenTCP: UInt32 = 1 << 0
    static let featMux: UInt32 = 1 << 1
    static let featUoT: UInt32 = 1 << 2
    static let featKeepAlive: UInt32 = 1 << 4
    static let featAll: UInt32 = featOpenTCP | featMux | featUoT | featKeepAlive

    static func frame(type: UInt8, payload: Data = Data()) -> Data {
        var out = magic
        out.append(type)
        out.append(UInt8((payload.count >> 8) & 0xff))
        out.append(UInt8(payload.count & 0xff))
        out.append(payload)
        return out
    }

    static func clientHelloPayload(timestamp: Int64, userHash: Data, nonce: Data,
                                    clientPub: Data, features: UInt32,
                                    tableHint: UInt32?, includeHint: Bool) -> Data {
        var out = Data()
        var ts = timestamp.bigEndian
        withUnsafeBytes(of: &ts) { out.append(contentsOf: $0) }
        out.append(userHash)
        out.append(nonce)
        out.append(clientPub)
        var f = features.bigEndian
        withUnsafeBytes(of: &f) { out.append(contentsOf: $0) }
        if includeHint, let hint = tableHint {
            var h = hint.bigEndian
            withUnsafeBytes(of: &h) { out.append(contentsOf: $0) }
        }
        return out
    }

    static func parseServerHello(_ payload: Data) -> (nonce: Data, serverPub: Data, feats: UInt32)? {
        guard payload.count == 16 + 32 + 4 else { return nil }
        let nonce = payload.prefix(16)
        let pub = payload.subdata(in: 16..<48)
        let feats = payload.subdata(in: 48..<52).withUnsafeBytes { $0.load(as: UInt32.self) }.bigEndian
        return (Data(nonce), pub, feats)
    }
}

enum SudokuAddress {
    /// SOCKS5 地址编码（与 mihomo AppendAddress 一致）
    static func encode(host: String, port: UInt16) -> Data {
        var out = Data()
        if let ip = IPv4Address(host) {
            out.append(0x01); out.append(contentsOf: ip.rawBytes)
        } else if let ip6 = IPv6Address(host) {
            out.append(0x04); out.append(contentsOf: ip6.rawBytes)
        } else {
            let bytes = Array(host.utf8)
            out.append(0x03); out.append(UInt8(bytes.count)); out.append(contentsOf: bytes)
        }
        out.append(UInt8(port >> 8)); out.append(UInt8(port & 0xff))
        return out
    }
}

enum SudokuKeys {
    /// ClientAEADSeed：hex 解码；32 字节按公钥保留，64/32 字节尝试恢复公钥
    static func clientSeed(_ key: String) -> String {
        let trimmed = key.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty, let b = Data(hexString: trimmed) else { return key }
        if b.count == 32 { return trimmed.lowercased() }
        if b.count == 64 || b.count == 32 {
            // 私钥 material 的公钥恢复依赖 edwards25519，本轮先保留原始 key
            return trimmed.lowercased()
        }
        return key
    }

    static func sha256(_ data: Data) -> Data { Data(CryptoKit.SHA256.hash(data: data)) }

    static func hkdfExpand(prk: Data, info: Data, count: Int) -> Data {
        let key = SymmetricKey(data: prk)
        let out = HKDF<CryptoKit.SHA256>.expand(pseudoRandomKey: key, info: info, outputByteCount: count)
        return out.withUnsafeBytes { Data($0) }
    }

    static func hkdfExtract(ikm: Data, salt: Data) -> Data {
        let prk = HKDF<CryptoKit.SHA256>.extract(inputKeyMaterial: SymmetricKey(data: ikm),
                                                 salt: salt)
        return prk.withUnsafeBytes { Data($0) }
    }

    /// derivePSKDirectionalBases：sha256(psk) 作 prk，HKDF-Expand 出 c2s/s2c
    static func pskDirectionalBases(seed: String) -> (c2s: Data, s2c: Data) {
        let sum = sha256(Data(seed.utf8))
        let c2s = hkdfExpand(prk: sum, info: Data("sudoku-psk-c2s".utf8), count: 32)
        let s2c = hkdfExpand(prk: sum, info: Data("sudoku-psk-s2c".utf8), count: 32)
        return (c2s, s2c)
    }

    /// deriveSessionDirectionalBases：HKDF-Extract(shared||nonce, salt=sha256(psk)) 再 Expand
    static func sessionDirectionalBases(seed: String, shared: Data, nonce: Data) -> (c2s: Data, s2c: Data) {
        let sum = sha256(Data(seed.utf8))
        var ikm = Data(); ikm.append(shared); ikm.append(nonce)
        let prk = hkdfExtract(ikm: ikm, salt: sum)
        let c2s = hkdfExpand(prk: prk, info: Data("sudoku-session-c2s".utf8), count: 32)
        let s2c = hkdfExpand(prk: prk, info: Data("sudoku-session-s2c".utf8), count: 32)
        return (c2s, s2c)
    }

    static func userHash(key: String) -> Data {
        let trimmed = key.trimmingCharacters(in: .whitespaces)
        let digest: Data
        if let b = Data(hexString: trimmed), !b.isEmpty {
            digest = sha256(b)
        } else {
            digest = sha256(Data(trimmed.utf8))
        }
        return digest.prefix(8)
    }

    static func x25519() -> (priv: Curve25519.KeyAgreement.PrivateKey, pub: Data) {
        let k = Curve25519.KeyAgreement.PrivateKey()
        return (k, k.publicKey.rawRepresentation)
    }

    static func sharedSecret(_ priv: Curve25519.KeyAgreement.PrivateKey, peerPub: Data) -> Data? {
        guard let pk = try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerPub) else { return nil }
        guard let secret = try? priv.sharedSecretFromKeyAgreement(with: pk) else { return nil }
        return secret.withUnsafeBytes { Data($0) }
    }
}

/// Sudoku 拨号器。当前完成 KIP/地址/密钥派生；obfs table 与 record conn 在下一轮接。
final class SudokuDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["sudoku"] }

    private let server: String
    private let port: UInt16
    private let key: String

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        server = config["server"] ?? ""
        port = UInt16(config["port"] ?? "") ?? 0
        key = config["key"] ?? ""
    }

    static func supports(config: [String: String],
                         maps: [String: [String: String]] = [:]) -> Bool {
        !(config["server"] ?? "").isEmpty
            && UInt16(config["port"] ?? "") != nil
            && !(config["key"] ?? "").isEmpty
    }

    func connect(host: String, port: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        completion(.failure(DialerError.transport("sudoku: obfs table / record conn 尚未接入")))
    }
}

private extension Data {
    init?(hexString: String) {
        let s = hexString.trimmingCharacters(in: .whitespaces)
        guard s.count % 2 == 0 else { return nil }
        var out = Data(capacity: s.count / 2)
        var idx = s.startIndex
        while idx < s.endIndex {
            let next = s.index(idx, offsetBy: 2)
            guard let b = UInt8(s[idx..<next], radix: 16) else { return nil }
            out.append(b)
            idx = next
        }
        self = out
    }
}

private struct IPv4Address {
    let rawBytes: [UInt8]
    init?(_ s: String) {
        let parts = s.split(separator: ".")
        guard parts.count == 4,
              let a = UInt8(parts[0]), let b = UInt8(parts[1]),
              let c = UInt8(parts[2]), let d = UInt8(parts[3]) else { return nil }
        rawBytes = [a, b, c, d]
    }
}

private struct IPv6Address {
    let rawBytes: [UInt8]
    init?(_ s: String) {
        var addr = in6_addr()
        guard s.withCString({ inet_pton(AF_INET6, $0, &addr) }) == 1 else { return nil }
        rawBytes = withUnsafeBytes(of: &addr) { Array($0) }
    }
}


// MARK: - Sudoku record conn（参考 crypto/record_conn.go）

/// 分帧 AEAD：uint16 bodyLen | header[12]=epoch BE|seq BE | AEAD(header 作 nonce 和 AAD)
final class SudokuRecordConn: @unchecked Sendable {
    private let conn: NWConnection
    private let method: String
    private var baseSend: Data
    private var baseRecv: Data

    private var sendEpoch: UInt32 = 0
    private var sendSeq: UInt64 = 0
    private var sendBytes: Int64 = 0
    private var sendEpochUpdates: uint32 = 0

    private var recvEpoch: UInt32 = 0
    private var recvSeq: UInt64 = 0
    private var recvInit = false

    private let queue = DispatchQueue(label: "sudoku.record")
    private let lock = NSLock()

    static let headerSize = 12
    static let maxBody = 65535
    static let keyUpdateAfterBytes: Int64 = 32 << 20

    init(conn: NWConnection, method: String, baseSend: Data, baseRecv: Data) {
        self.conn = conn
        self.method = method
        self.baseSend = baseSend
        self.baseRecv = baseRecv
    }

    private func randomNonZero32() -> UInt32 {
        var v: UInt32 = 0
        repeat { v = UInt32.random(in: 1..<UInt32.max) } while v == 0 || v == UInt32.max
        return v
    }

    private func randomNonZero64() -> UInt64 {
        var v: UInt64 = 0
        repeat { v = UInt64.random(in: 1..<UInt64.max) } while v == 0 || v == UInt64.max
        return v
    }

    /// 初始 sending counters（随机非零）
    func startRandomCounters() {
        sendEpoch = randomNonZero32()
        sendSeq = randomNonZero64()
    }

    /// deriveEpochKey: HMAC-SHA256(base, "sudoku-record:"+method+epochBE)
    static func epochKey(base: Data, epoch: UInt32, method: String) -> Data {
        var msg = Data("sudoku-record:".utf8)
        msg.append(Data(method.utf8))
        var e = epoch.bigEndian
        withUnsafeBytes(of: &e) { msg.append(contentsOf: $0) }
        let mac = HMAC<CryptoKit.SHA256>.authenticationCode(
            for: msg, using: SymmetricKey(data: base))
        return Data(mac)
    }

    /// 发送一个 AEAD 记录；回调在队列上。
    func write(_ plain: Data, completion: @escaping (Error?) -> Void) {
        queue.async { [self] in
            do {
                try writeFrame(plain)
                completion(nil)
            } catch {
                completion(error)
            }
        }
    }

    private func writeFrame(_ plain: Data) throws {
        if method == "none" {
            try sendAll(plain)
            return
        }
        lock.lock(); defer { lock.unlock() }

        let maxPlain = Self.maxBody - Self.headerSize - 16
        var offset = 0
        while offset < plain.count {
            let n = min(maxPlain, plain.count - offset)
            let chunk = plain.subdata(in: offset..<(offset + n))
            var header = Data()
            var e = sendEpoch.bigEndian
            var s = sendSeq.bigEndian
            withUnsafeBytes(of: &e) { header.append(contentsOf: $0) }
            withUnsafeBytes(of: &s) { header.append(contentsOf: $0) }
            sendSeq &+= 1

            let sealed = try seal(chunk, header: header, epoch: sendEpoch, base: baseSend)
            var body = Data()
            body.append(header)
            body.append(sealed)
            var frame = Data()
            let len = UInt16(body.count).bigEndian
            withUnsafeBytes(of: len) { frame.append(contentsOf: $0) }
            frame.append(body)
            try sendAll(frame)
            offset += n

            if Self.keyUpdateAfterBytes > 0 {
                sendBytes += Int64(n)
                let threshold = Self.keyUpdateAfterBytes * Int64(sendEpochUpdates + 1)
                if sendBytes >= threshold {
                    sendEpoch &+= 1
                    sendEpochUpdates += 1
                    sendSeq = randomNonZero64()
                }
            }
        }
    }

    private func seal(_ plain: Data, header: Data, epoch: UInt32, base: Data) throws -> Data {
        let key = Self.epochKey(base: base, epoch: epoch, method: method)
        switch method {
        case "aes-128-gcm":
            let box = try AES.GCM.seal(plain, using: SymmetricKey(data: key.prefix(16)),
                                       nonce: try AES.GCM.Nonce(data: header),
                                       authenticating: header)
            return box.ciphertext + box.tag
        default:
            let box = try ChaChaPoly.seal(plain, using: SymmetricKey(data: key),
                                          nonce: try ChaChaPoly.Nonce(data: header),
                                          authenticating: header)
            return box.ciphertext + box.tag
        }
    }

    private func sendAll(_ data: Data) throws {
        let sem = DispatchSemaphore(value: 0)
        var result: Error?
        conn.send(content: data, completion: .contentProcessed { err in
            result = err; sem.signal()
        })
        _ = sem.wait(timeout: .now() + 15)
        if let result { throw result }
    }

    /// 读一个记录并返回明文；完成回调在队列上。
    func read(completion: @escaping (Data?, Bool, Error?) -> Void) {
        queue.async { [self] in
            do {
                var lenData = try receiveExactly(2)
                let bodyLen = Int(UInt16(bigEndian: lenData.withUnsafeBytes { $0.load(as: UInt16.self) }))
                guard bodyLen >= Self.headerSize, bodyLen <= Self.maxBody else {
                    throw DialerError.transport("sudoku insecure frame")
                }
                let body = try receiveExactly(bodyLen)
                let plain = try open(body)
                completion(plain, false, nil)
            } catch {
                completion(nil, true, error)
            }
        }
    }

    private func open(_ body: Data) throws -> Data {
        let header = body.prefix(Self.headerSize)
        let cipher = body.subdata(in: Self.headerSize..<body.count)
        let epoch = UInt32(bigEndian: header.prefix(4).withUnsafeBytes { $0.load(as: UInt32.self) })
        let seq = UInt64(bigEndian: header.subdata(in: 4..<12).withUnsafeBytes { $0.load(as: UInt64.self) })
        if recvInit {
            if epoch < recvEpoch { throw DialerError.transport("sudoku replay epoch") }
            if epoch == recvEpoch && seq != recvSeq { throw DialerError.transport("sudoku out of order") }
            if epoch > recvEpoch && epoch - recvEpoch > 8 { throw DialerError.transport("sudoku epoch jump") }
        }
        let key = Self.epochKey(base: baseRecv, epoch: epoch, method: method)
        let plain: Data
        switch method {
        case "none":
            plain = body
        case "aes-128-gcm":
            let box = try AES.GCM.SealedBox(nonce: try AES.GCM.Nonce(data: header),
                                            ciphertext: cipher.prefix(cipher.count - 16),
                                            tag: cipher.suffix(16))
            plain = try AES.GCM.open(box, using: SymmetricKey(data: key.prefix(16)), authenticating: header)
        default:
            let box = try ChaChaPoly.SealedBox(nonce: try ChaChaPoly.Nonce(data: header),
                                               ciphertext: cipher.prefix(cipher.count - 16),
                                               tag: cipher.suffix(16))
            plain = try ChaChaPoly.open(box, using: SymmetricKey(data: key), authenticating: header)
        }
        recvEpoch = epoch
        recvSeq = seq &+ 1
        recvInit = true
        return plain
    }

    private func receiveExactly(_ n: Int) throws -> Data {
        var out = Data()
        while out.count < n {
            let sem = DispatchSemaphore(value: 0)
            var got: Data?
            var done = false
            var err: Error?
            conn.receive(minimumIncompleteLength: 1, maximumLength: n - out.count) { d, _, isComplete, e in
                got = d; done = isComplete; err = e; sem.signal()
            }
            _ = sem.wait(timeout: .now() + 15)
            if let err { throw err }
            if let got, !got.isEmpty { out.append(got); continue }
            if done || got == nil { throw DialerError.transport("sudoku conn closed") }
        }
        return out
    }

    /// rekey：换成会话方向 key 并重置计数
    func rekey(baseSend: Data, baseRecv: Data) {
        lock.lock(); defer { lock.unlock() }
        self.baseSend = baseSend
        self.baseRecv = baseRecv
        sendEpoch = randomNonZero32()
        sendSeq = randomNonZero64()
        sendBytes = 0
        sendEpochUpdates = 0
        recvEpoch = 0
        recvSeq = 0
        recvInit = false
    }

    func cancel() { conn.cancel() }
}

