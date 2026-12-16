import CryptoKit
import Foundation
import Network
import Security

/// Tailscale DERP v2 中继连接客户端（TLS + 帧编解码，兼容自建 DERP 的 IP 直连、InsecureForTests 与 sha256-raw 证书指纹校验）。
final class TSDERPClient: @unchecked Sendable {
    private static let serverKeyPrefix = Data([0x44, 0x45, 0x52, 0x50, 0xF0, 0x9F, 0x94, 0x91])
    private static let frameServerKey: UInt8 = 0x01
    private static let frameClientInfo: UInt8 = 0x02
    private static let frameServerInfo: UInt8 = 0x03
    private static let frameSendPacket: UInt8 = 0x04
    private static let frameRecvPacket: UInt8 = 0x05
    private static let frameKeepAlive: UInt8 = 0x06
    private static let frameNotePreferred: UInt8 = 0x07
    private static let framePeerGone: UInt8 = 0x08
    private static let framePeerPresent: UInt8 = 0x09
    private static let framePing: UInt8 = 0x12
    private static let framePong: UInt8 = 0x13

    let regionID: Int
    let host: String
    let dialHost: String
    let port: UInt16
    private let certName: String?
    private let insecureForTests: Bool
    private let nodeKey: WGCrypto.KeyPair
    private let preferred: Bool

    private let queue: DispatchQueue
    private let lock = NSLock()
    private var conn: ManagedNWConnection?
    private var recvBuf = Data()
    private var recvOffset = 0
    private var upgraded = false
    private var ready = false
    private var stopped = false
    private var keepAliveTimer: DispatchSourceTimer?
    private var pendingFrames: [(dst: Data, payload: Data, enqueuedAt: Date)] = []
    private var inFlightSends = 0
    private static let maxPendingFrames = 64
    private static let maxInFlightSends = 128

    private var onReady: ((Int) -> Void)?
    private var onPacket: ((Data, Data) -> Void)?
    private var onPeerGone: ((Data) -> Void)?
    private var onDisconnect: ((Error?) -> Void)?

    init(regionID: Int,
         host: String,
         dialHost: String? = nil,
         port: UInt16 = 443,
         certName: String? = nil,
         insecureForTests: Bool = false,
         nodeKey: WGCrypto.KeyPair,
         preferred: Bool = false) {
        self.regionID = regionID
        self.host = host
        self.dialHost = (dialHost?.isEmpty == false) ? dialHost! : host
        self.port = port > 0 ? port : 443
        self.certName = certName
        self.insecureForTests = insecureForTests
        self.nodeKey = nodeKey
        self.preferred = preferred
        self.queue = DispatchQueue(label: "ts.relay.\(regionID)", qos: .userInitiated)
    }

    deinit { stop() }

    func start(onReady: @escaping (Int) -> Void,
               onPacket: @escaping (Data, Data) -> Void,
               onPeerGone: ((Data) -> Void)? = nil,
               onDisconnect: @escaping (Error?) -> Void) {
        stop()
        lock.lock()
        self.onReady = onReady
        self.onPacket = onPacket
        self.onPeerGone = onPeerGone
        self.onDisconnect = onDisconnect
        self.stopped = false
        self.upgraded = false
        self.ready = false
        self.recvBuf.removeAll(keepingCapacity: true)
        self.recvOffset = 0
        self.pendingFrames.removeAll()
        self.inFlightSends = 0
        lock.unlock()

        let nwPort = NWEndpoint.Port(rawValue: port) ?? .https
        let tls = NWProtocolTLS.Options()
        let sni: String
        if let cn = certName, !cn.isEmpty, !cn.hasPrefix("sha256-raw:") {
            sni = cn
        } else {
            sni = host
        }
        sec_protocol_options_set_tls_server_name(tls.securityProtocolOptions, sni)

        let expectedSHA256Hex: String?
        if let cn = certName, cn.hasPrefix("sha256-raw:") {
            expectedSHA256Hex = String(cn.dropFirst("sha256-raw:".count)).lowercased()
        } else {
            expectedSHA256Hex = nil
        }

        if insecureForTests || expectedSHA256Hex != nil {
            let skipVerify = insecureForTests
            sec_protocol_options_set_verify_block(tls.securityProtocolOptions, { _, trust, complete in
                if skipVerify {
                    complete(true)
                    return
                }
                guard let expected = expectedSHA256Hex else {
                    complete(false)
                    return
                }
                let secTrust = sec_trust_copy_ref(trust).takeRetainedValue()
                guard let chain = SecTrustCopyCertificateChain(secTrust) as? [SecCertificate],
                      let leaf = chain.first else {
                    complete(false)
                    return
                }
                let der = SecCertificateCopyData(leaf) as Data
                let digestHex = SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined()
                complete(digestHex == expected)
            }, queue)
        }

        let tcp = NWProtocolTCP.Options()
        tcp.noDelay = true
        let params = NWParameters(tls: tls, tcp: tcp)
        ProxyTransport.applyDefaultPhysicalInterface(to: params, host: dialHost)
        let c = ManagedNWConnection(host: NWEndpoint.Host(dialHost), port: nwPort, using: params)
        lock.lock()
        // 解锁构造连接期间若并发 stop() 已置位，赋值窗口内收割不到新连接，
        // 必须在此复查并直接关闭尚未启动的连接，避免孤儿连接。
        if stopped {
            lock.unlock()
            c.close()
            return
        }
        self.conn = c
        lock.unlock()

        c.stateUpdateHandler = { [weak self, weak c] state in
            guard let self, let c else { return }
            switch state {
            case .ready:
                self.sendHandshake(c)
                self.readLoop(c)
            case .failed(let err):
                self.handleClose(err, from: c)
            case .cancelled:
                self.handleClose(nil, from: c)
            default:
                break
            }
        }
        c.start(queue: queue)
    }

    func sendPacket(_ payload: Data, toNodeKey dstNodeKey: Data) {
        guard dstNodeKey.count == 32 else { return }
        lock.lock()
        guard !stopped else { lock.unlock(); return }
        let isReady = ready
        let c = conn
        if !isReady {
            let now = Date()
            pendingFrames.removeAll { now.timeIntervalSince($0.enqueuedAt) > 5.0 }
            if pendingFrames.count >= Self.maxPendingFrames {
                pendingFrames.removeFirst()
            }
            pendingFrames.append((dst: dstNodeKey, payload: payload, enqueuedAt: now))
            lock.unlock()
            return
        }
        guard let c, inFlightSends < Self.maxInFlightSends else {
            lock.unlock()
            return
        }
        inFlightSends += 1
        lock.unlock()

        sendPacketFrame(c, payload: payload, toNodeKey: dstNodeKey, alreadyCounted: true)
    }

    private func sendPacketFrame(_ c: ManagedNWConnection, payload: Data, toNodeKey dstNodeKey: Data, alreadyCounted: Bool) {
        var body = Data(capacity: 32 + payload.count)
        body.append(dstNodeKey)
        body.append(payload)
        sendFrame(c, type: Self.frameSendPacket, payload: body, countInFlight: alreadyCounted)
    }

    func stop() {
        lock.lock()
        // 已 stopped 时仍须收割 conn/keepAliveTimer：start() 赋值窗口内并发的
        // stop() 可能在 stopped 已置位后留下未关闭的连接引用。
        stopped = true
        ready = false
        let c = conn; conn = nil
        let t = keepAliveTimer; keepAliveTimer = nil
        pendingFrames.removeAll()
        inFlightSends = 0
        onReady = nil; onPacket = nil; onPeerGone = nil; onDisconnect = nil
        lock.unlock()

        t?.cancel()
        c?.close()
    }

    private func sendHandshake(_ c: ManagedNWConnection) {
        let req = "GET /derp HTTP/1.1\r\nHost: \(host)\r\nConnection: Upgrade\r\nUpgrade: DERP\r\n\r\n"
        c.send(content: Data(req.utf8), completion: .contentProcessed { [weak self, weak c] error in
            guard let self, let c, let error else { return }
            self.handleClose(error, from: c)
        })
    }

    private func readLoop(_ c: ManagedNWConnection) {
        c.receive(minimumIncompleteLength: 1, maximumLength: 262_144) { [weak self, weak c] data, _, isComplete, error in
            guard let self, let c, !c.isClosed else { return }
            if let data, !data.isEmpty {
                guard self.processIncoming(data, conn: c) else { return }
            }
            if let error {
                self.handleClose(error, from: c)
                return
            }
            if isComplete {
                self.handleClose(nil, from: c)
                return
            }
            self.readLoop(c)
        }
    }

    /// 返回 false 表示本次读取已触发关闭（例如升级被拒），调用方不得继续读取。
    @discardableResult
    private func processIncoming(_ chunk: Data, conn c: ManagedNWConnection) -> Bool {
        guard isCurrent(c) else { return false }
        recvBuf.append(chunk)
        if !upgraded {
            let sep = Data([0x0D, 0x0A, 0x0D, 0x0A])
            guard let range = recvBuf.range(of: sep, in: recvOffset..<recvBuf.endIndex) else {
                // 升级响应头无上限会让 recvBuf 无界增长；超出上限按升级拒绝收口。
                if recvBuf.count - recvOffset > 8192 {
                    handleClose(NSError(domain: "TSRelay", code: 102,
                                        userInfo: [NSLocalizedDescriptionKey: "relay upgrade header too large"]), from: c)
                    return false
                }
                return true
            }
            let headerBytes = recvBuf.subdata(in: recvOffset..<range.lowerBound)
            let headerStr = String(data: headerBytes, encoding: .utf8) ?? ""
            recvOffset = range.upperBound
            guard headerStr.contains(" 101 ") else {
                let status = headerStr.components(separatedBy: "\r\n").first ?? ""
                let message = status.isEmpty ? "relay upgrade rejected" : "relay upgrade rejected: \(status)"
                handleClose(NSError(domain: "TSRelay", code: 101,
                                    userInfo: [NSLocalizedDescriptionKey: message]), from: c)
                return false
            }
            upgraded = true
        }

        while recvBuf.count - recvOffset >= 5 {
            let base = recvBuf.startIndex + recvOffset
            let frameType = recvBuf[base]
            let len = (UInt32(recvBuf[base + 1]) << 24)
                    | (UInt32(recvBuf[base + 2]) << 16)
                    | (UInt32(recvBuf[base + 3]) << 8)
                    | UInt32(recvBuf[base + 4])
            // DERP 帧长上限：IP 包至多 65535 字节，1 MiB 留足余量；超限说明对端
            // 字节流已失步，继续等待只会让 recvBuf 无界累积。
            guard len <= 1_048_576 else {
                handleClose(NSError(domain: "TSRelay", code: 103,
                                    userInfo: [NSLocalizedDescriptionKey: "DERP frame too large: \(len)"]), from: c)
                return false
            }
            let total = 5 + Int(len)
            guard recvBuf.count - recvOffset >= total else { break }
            let payload = Data(recvBuf[(base + 5)..<(base + total)])
            recvOffset += total
            handleFrame(type: frameType, payload: payload, conn: c)
        }

        if recvOffset == recvBuf.count {
            recvBuf.removeAll(keepingCapacity: true)
            recvOffset = 0
        } else if recvOffset >= 65536 {
            recvBuf.removeSubrange(0..<recvOffset)
            recvOffset = 0
        }
        return true
    }

    private func handleFrame(type: UInt8, payload: Data, conn c: ManagedNWConnection) {
        switch type {
        case Self.frameServerKey:
            guard payload.count >= 40, payload.prefix(8) == Self.serverKeyPrefix else { return }
            let serverPub = Data(payload.subdata(in: 8..<40))
            sendClientInfo(conn: c, serverPub: serverPub)

        case Self.frameServerInfo:
            let now = Date()
            lock.lock()
            let wasReady = ready
            ready = true
            let cb = onReady
            let queued = pendingFrames.filter { now.timeIntervalSince($0.enqueuedAt) <= 5.0 }
            pendingFrames.removeAll()
            var flushBatch: [(dst: Data, payload: Data)] = []
            for item in queued where inFlightSends < Self.maxInFlightSends {
                inFlightSends += 1
                flushBatch.append((item.dst, item.payload))
            }
            lock.unlock()
            if preferred {
                sendFrame(c, type: Self.frameNotePreferred, payload: Data([1]))
            }
            for item in flushBatch {
                sendPacketFrame(c, payload: item.payload, toNodeKey: item.dst, alreadyCounted: true)
            }
            startKeepAlive(c)
            if !wasReady { cb?(regionID) }

        case Self.frameRecvPacket:
            guard payload.count >= 32 else { return }
            let srcKey = Data(payload.prefix(32))
            let body = Data(payload.dropFirst(32))
            lock.lock()
            let cb = onPacket
            lock.unlock()
            cb?(srcKey, body)

        case Self.framePeerGone:
            if payload.count >= 32 {
                let goneKey = Data(payload.prefix(32))
                lock.lock()
                let cb = onPeerGone
                lock.unlock()
                cb?(goneKey)
            }

        case Self.framePeerPresent:
            break

        case Self.framePing:
            if payload.count >= 8 {
                sendFrame(c, type: Self.framePong, payload: Data(payload.prefix(8)))
            }

        default:
            break
        }
    }

    private func sendClientInfo(conn c: ManagedNWConnection, serverPub: Data) {
        guard let shared = try? TSNaClBox.sharedKey(myPrivate: nodeKey, peerPublic: serverPub) else { return }
        let infoJSON = Data("{\"version\":2,\"canAckPings\":true}".utf8)
        let nonce = WGCrypto.randomBytes(24)
        let boxed = TSNaClBox.seal(plaintext: infoJSON, nonce24: nonce, sharedKey: shared)

        var body = Data(capacity: 32 + 24 + boxed.count)
        body.append(nodeKey.publicKey)
        body.append(nonce)
        body.append(boxed)
        sendFrame(c, type: Self.frameClientInfo, payload: body)
    }

    private func sendFrame(_ c: ManagedNWConnection, type: UInt8, payload: Data, countInFlight: Bool = false) {
        guard !c.isClosed else { return }
        var frame = Data(capacity: 5 + payload.count)
        frame.append(type)
        let len = UInt32(payload.count)
        frame.append(UInt8((len >> 24) & 0xFF))
        frame.append(UInt8((len >> 16) & 0xFF))
        frame.append(UInt8((len >> 8) & 0xFF))
        frame.append(UInt8(len & 0xFF))
        frame.append(payload)
        c.send(content: frame, completion: .contentProcessed { [weak self] _ in
            if countInFlight, let self {
                self.lock.lock()
                if self.inFlightSends > 0 { self.inFlightSends -= 1 }
                self.lock.unlock()
            }
        })
    }

    private func startKeepAlive(_ c: ManagedNWConnection) {
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now() + 30, repeating: 30)
        t.setEventHandler { [weak self, weak c] in
            guard let self, let c, !c.isClosed else { return }
            self.sendFrame(c, type: Self.frameKeepAlive, payload: Data())
        }
        lock.lock()
        keepAliveTimer?.cancel()
        keepAliveTimer = t
        lock.unlock()
        t.resume()
    }

    private func isCurrent(_ c: ManagedNWConnection) -> Bool {
        lock.lock(); defer { lock.unlock() }
        return conn === c
    }

    /// 终止当前连接。`from` 非 nil 时只处理当前连接的回调，旧连接的迟到事件不会影响重连后的新会话。
    private func handleClose(_ error: Error?, from c: ManagedNWConnection? = nil) {
        lock.lock()
        if let c, conn !== c {
            lock.unlock()
            return
        }
        if stopped {
            lock.unlock()
            return
        }
        stopped = true
        ready = false
        upgraded = false
        let t = keepAliveTimer; keepAliveTimer = nil
        let oldConn = conn; conn = nil
        let cb = onDisconnect; onDisconnect = nil
        onReady = nil; onPacket = nil; onPeerGone = nil
        pendingFrames.removeAll()
        inFlightSends = 0
        recvBuf.removeAll(keepingCapacity: false)
        recvOffset = 0
        lock.unlock()
        t?.cancel()
        oldConn?.close()
        cb?(error)
    }
}
