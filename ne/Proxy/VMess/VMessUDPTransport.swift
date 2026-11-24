import CryptoKit
import Foundation

/// VMess UDP 的两种承载。
///
/// ── CommandUDP（cmd=0x02，mihomo 默认的 vmess UDP 行为）─────────────────
///
/// mihomo 的 vmess outbound 没开 `xudp` / `packet-addr` 时走 sing-vmess 的
/// `DialPacketConn`：请求头里 `command=0x02`、目标地址在请求头里，之后每条
/// UDP 数据报就是一条 chunk 记录。一个 flow（引擎按 5-tuple 建）对应一条
/// VMess 连接，所以目标固定，回包不需要再带地址。
///
/// 请求头必须声明 ChunkStream（option & 0x01）：sing-vmess 服务端对
/// `command == CommandUDP && option == 0` 直接拒绝（bad packet connection）。
/// 之后的数据报：
///   非 none：`u16(明文长度 + 16) | AEAD(明文)`，nonce = `[u16 计数器][nonce[2..12]]`
///   none   ：`u16(长度) | 明文`
/// 回程是同样的记录序列，服务端的响应头在第一条回包之前写出（格式与 TCP 相同，
/// 所以复用 `VMessResponseHeader`）。
///
/// 单包上限：记录长度字段是 u16，非 none 时明文最多 65519B；none 时 65535B，
/// 但 0 长度在 sing-vmess 的 chunk reader 里是 EOF，明确拒绝空数据报。客户端
/// 按协议上限编码，不静默截断。实测本仓库测试用的 mihomo v1.19.34 vmess
/// inbound 在单包约 9.2KB 以上时不回程（服务端日志显示已收到并匹配 DIRECT），
/// 所以自检只承诺验收要求的 32/1200/8192B，更大的包要按实际服务端能力验证。
final class VMessCommandUDPTransport: UDPFlowTransport, @unchecked Sendable {
    private let stream: ProxyStream
    private let requestKey: Data
    private let requestNonce: Data
    private let responseHeader: UInt8
    private let security: VMessSecurity
    private let legacyHeader: Bool
    private let targetHost: String
    private let targetPort: UInt16
    private let targetAddress: String
    private let responseKey: Data
    private let responseNonce: Data
    private let readQueue: DispatchQueue

    private let lock = NSLock()
    private let semaphore = DispatchSemaphore(value: 0)
    private var replies: [Data] = []
    private var closed = false
    private var writeCounter: UInt16 = 0
    private var readCounter: UInt16 = 0
    private var responseHeaderRead = false

    init(tunnel: VMessDialer.Tunnel, targetHost: String, targetPort: UInt16) {
        self.stream = tunnel.stream
        self.requestKey = tunnel.requestKey
        self.requestNonce = tunnel.requestNonce
        self.responseHeader = tunnel.responseHeader
        self.security = tunnel.security
        self.legacyHeader = tunnel.legacyHeader
        self.targetHost = targetHost
        self.targetPort = targetPort
        self.targetAddress = targetHost.contains(":")
            ? "[\(targetHost)]:\(targetPort)" : "\(targetHost):\(targetPort)"
        if tunnel.legacyHeader {
            self.responseKey = Data(Insecure.MD5.hash(data: tunnel.requestKey))
            self.responseNonce = Data(Insecure.MD5.hash(data: tunnel.requestNonce))
        } else {
            self.responseKey = Data(SHA256.hash(data: tunnel.requestKey)).prefix(16)
            self.responseNonce = Data(SHA256.hash(data: tunnel.requestNonce)).prefix(16)
        }
        self.readQueue = DispatchQueue(label: "vmess.udp.read")
        stream.onFailure = { [weak self] _ in self?.close() }
        readNextRecord()
    }

    // MARK: - UDPFlowTransport

    func send(_ payload: Data, host: String, port: UInt16) -> Error? {
        if isClosed { return nil }
        // CommandUDP 的目标固定在请求头里；引擎按 5-tuple 建 transport，目标
        // 不一致说明 flow 用错了，明确拒绝而不是把包发到旧目标。
        guard host == targetHost, port == targetPort else {
            return DialerError.badConfig(
                "vmess CommandUDP 的目标固定为 \(targetAddress)，不接受 \(host):\(port)")
        }
        var wire = Data()
        if let cipher = security.dataCipher {
            guard payload.count <= 65535 - 16 else {
                return DialerError.badConfig(
                    "vmess UDP 单包 \(payload.count)B 超过记录长度上限 65519B")
            }
            lock.lock()
            let counter = writeCounter
            writeCounter &+= 1
            lock.unlock()
            do {
                let sealed = try VMessCrypto.seal(
                    cipher, key: requestKey,
                    nonce: VMessCrypto.recordNonce(requestNonce, counter: counter),
                    plaintext: payload)
                appendUInt16BE(&wire, UInt16(sealed.count))
                wire.append(sealed)
            } catch {
                return DialerError.transport("vmess UDP 加密失败：\(error)")
            }
        } else {
            // sing-vmess 的 chunk reader 把 0 长度当 EOF，空数据报会把连接读死。
            guard !payload.isEmpty, payload.count <= 65535 else {
                return DialerError.badConfig(
                    "vmess UDP（cipher=none）不能承载空数据报，单包最多 65535B")
            }
            appendUInt16BE(&wire, UInt16(payload.count))
            wire.append(payload)
        }
        stream.send(wire) { [weak self] error in
            if error != nil { self?.close() }
        }
        return nil
    }

    func receive() -> (payload: Data, address: String)? {
        semaphore.wait()
        lock.lock()
        defer { lock.unlock() }
        guard !replies.isEmpty else { return nil }
        return (replies.removeFirst(), targetAddress)
    }

    func close() {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        lock.unlock()
        stream.cancel()
        semaphore.signal()
    }

    private var isClosed: Bool {
        lock.lock(); defer { lock.unlock() }
        return closed
    }

    // MARK: - 收

    private func readNextRecord() {
        if isClosed { return }
        if responseHeaderRead {
            readLength()
            return
        }
        VMessResponseHeader.read(stream: stream, requestKey: requestKey,
                                 requestNonce: requestNonce,
                                 legacyHeader: legacyHeader,
                                 responseHeader: responseHeader) { [weak self] result in
            guard let self else { return }
            self.readQueue.async {
                guard !self.isClosed else { return }
                switch result {
                case .failure, .success(.eof):
                    self.close()
                case .success(.ok):
                    self.responseHeaderRead = true
                    self.readLength()
                }
            }
        }
    }

    private func readLength() {
        if isClosed { return }
        StreamRead.exactly(stream: stream, 2) { [weak self] result in
            guard let self else { return }
            self.readQueue.async {
                guard !self.isClosed else { return }
                switch result {
                case .failure, .success(.none):
                    self.close()
                case .success(.some(let bytes)):
                    let length = Int(bytes[bytes.startIndex]) << 8
                        | Int(bytes[bytes.startIndex + 1])
                    if length == 0 {
                        self.close()
                        return
                    }
                    if self.security.dataCipher == nil {
                        // none：长度就是明文长度。
                        self.readPayload(length: length)
                    } else {
                        // AEAD：长度 = 明文长度 + 16 字节 tag（允许 length == 16 的 0B 明文块）。
                        guard length >= 16, length <= 65535 else {
                            self.close(); return
                        }
                        self.readPayload(length: length)
                    }
                }
            }
        }
    }

    private func readPayload(length: Int) {
        if isClosed { return }
        StreamRead.exactly(stream: stream, length) { [weak self] result in
            guard let self else { return }
            self.readQueue.async {
                guard !self.isClosed else { return }
                switch result {
                case .failure, .success(.none):
                    self.close()
                case .success(.some(let sealed)):
                    var payload = sealed
                    if let cipher = self.security.dataCipher {
                        do {
                            let nonce = VMessCrypto.recordNonce(
                                self.responseNonce, counter: self.readCounter)
                            self.readCounter &+= 1
                            payload = try VMessCrypto.open(
                                cipher, key: self.responseKey,
                                nonce: nonce, sealed: sealed)
                        } catch {
                            self.close(); return
                        }
                    }
                    self.lock.lock()
                    self.replies.append(payload)
                    self.lock.unlock()
                    self.semaphore.signal()
                    self.readLength()
                }
            }
        }
    }
}

/// xudp（`xudp: true` / `packet-encoding: xudp`）：在 CommandMux 连接上用
/// mux.cool 的 XUDP 关联承载 UDP，与 mihomo 的 `xudp` 分支一致。
///
/// 帧格式与 VLESS 的 XUDP 完全相同（mux.cool 是 VLESS/VMess 共用的应用层协议，
/// 见 `VLESSMux.swift` 的文件注释，这里直接复用 `VLESSMuxSession`）：
/// 首包是新帧 `New + network=UDP + 目标 + GlobalID + 载荷`，之后每包
/// `Keep + 载荷`；回程 Keep 帧带每包的源地址。`ownsSession` 表示这个 mux
/// 连接只服务这一条 UDP 关联（没开 mux 池）。
enum VMessXUDPTransport {
    static func open(tunnel: VMessDialer.Tunnel, host: String, port: UInt16,
                     queue: DispatchQueue) -> UDPFlowTransport? {
        let stream = VMessStream(
            inner: tunnel.stream, requestKey: tunnel.requestKey,
            requestNonce: tunnel.requestNonce, security: tunnel.security,
            legacyHeader: tunnel.legacyHeader,
            responseHeader: tunnel.responseHeader)
        stream.start()
        let session = VLESSMuxSession(inner: stream, queue: queue,
                                      maxConcurrency: 1, idleTimeout: 60)
        session.start()
        guard let transport = session.openXUDP(host: host, port: port,
                                               ownsSession: true) else {
            stream.cancel()
            return nil
        }
        return transport
    }
}
