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
    private var conn: NWConnection?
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
        let c = NWConnection(host: NWEndpoint.Host(dialHost), port: nwPort, using: params)
        lock.lock(); self.conn = c; lock.unlock()

        c.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                self.sendHandshake(c)
                self.readLoop(c)
            case .failed(let err):
                self.handleClose(err)
            case .cancelled:
                self.handleClose(nil)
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

    private func sendPacketFrame(_ c: NWConnection, payload: Data, toNodeKey dstNodeKey: Data, alreadyCounted: Bool) {
        var body = Data(capacity: 32 + payload.count)
        body.append(dstNodeKey)
        body.append(payload)
        sendFrame(c, type: Self.frameSendPacket, payload: body, countInFlight: alreadyCounted)
    }

    func stop() {
        lock.lock()
        if stopped { lock.unlock(); return }
        stopped = true
        ready = false
        let c = conn; conn = nil
        let t = keepAliveTimer; keepAliveTimer = nil
        pendingFrames.removeAll()
        onReady = nil; onPacket = nil; onDisconnect = nil
        lock.unlock()

        t?.cancel()
        c?.cancel()
    }

    private func sendHandshake(_ c: NWConnection) {
        let req = "GET /derp HTTP/1.1\r\nHost: \(host)\r\nConnection: Upgrade\r\nUpgrade: DERP\r\n\r\n"
        c.send(content: Data(req.utf8), completion: .contentProcessed { _ in })
    }

    private func readLoop(_ c: NWConnection) {
        c.receive(minimumIncompleteLength: 1, maximumLength: 262_144) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            if let data, !data.isEmpty {
                self.processIncoming(data, conn: c)
            }
            if let error {
                self.handleClose(error)
                return
            }
            if isComplete {
                self.handleClose(nil)
                return
            }
            self.readLoop(c)
        }
    }

    private func processIncoming(_ chunk: Data, conn c: NWConnection) {
        recvBuf.append(chunk)
        if !upgraded {
            let sep = Data([0x0D, 0x0A, 0x0D, 0x0A])
            guard let range = recvBuf.range(of: sep, in: recvOffset..<recvBuf.endIndex) else { return }
            let headerBytes = recvBuf.subdata(in: recvOffset..<range.lowerBound)
            let headerStr = String(data: headerBytes, encoding: .utf8) ?? ""
            recvOffset = range.upperBound
            guard headerStr.contains(" 101 ") else {
                handleClose(NSError(domain: "TSRelay", code: 101, userInfo: [NSLocalizedDescriptionKey: "relay upgrade rejected"]))
                return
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
    }

    private func handleFrame(type: UInt8, payload: Data, conn c: NWConnection) {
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

    private func sendClientInfo(conn c: NWConnection, serverPub: Data) {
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

    private func sendFrame(_ c: NWConnection, type: UInt8, payload: Data, countInFlight: Bool = false) {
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

    private func startKeepAlive(_ c: NWConnection) {
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now() + 30, repeating: 30)
        t.setEventHandler { [weak self, weak c] in
            guard let self, let c else { return }
            self.sendFrame(c, type: Self.frameKeepAlive, payload: Data())
        }
        lock.lock()
        keepAliveTimer?.cancel()
        keepAliveTimer = t
        lock.unlock()
        t.resume()
    }

    private func handleClose(_ error: Error?) {
        lock.lock()
        if stopped { lock.unlock(); return }
        stopped = true
        ready = false
        let t = keepAliveTimer; keepAliveTimer = nil
        let cb = onDisconnect; onDisconnect = nil
        conn = nil
        lock.unlock()
        t?.cancel()
        cb?(error)
    }
}
