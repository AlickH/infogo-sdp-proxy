import Foundation
import Network

/// Tailscale DERP v2 中继连接客户端（TLS + 帧编解码）。
final class TSDERPClient: @unchecked Sendable {
    private static let serverKeyPrefix = Data([0x44, 0x45, 0x52, 0x50, 0xF0, 0x9F, 0x94, 0x91])
    private static let frameServerKey: UInt8 = 0x01
    private static let frameClientInfo: UInt8 = 0x02
    private static let frameServerInfo: UInt8 = 0x03
    private static let frameSendPacket: UInt8 = 0x04
    private static let frameRecvPacket: UInt8 = 0x05
    private static let frameKeepAlive: UInt8 = 0x06
    private static let frameNotePreferred: UInt8 = 0x07
    private static let framePing: UInt8 = 0x12
    private static let framePong: UInt8 = 0x13

    let regionID: Int
    let host: String
    let port: UInt16
    private let nodeKey: WGCrypto.KeyPair
    private let preferred: Bool

    private let queue: DispatchQueue
    private let lock = NSLock()
    private var conn: NWConnection?
    private var recvBuf = Data()
    private var upgraded = false
    private var ready = false
    private var stopped = false
    private var keepAliveTimer: DispatchSourceTimer?

    private var onReady: ((Int) -> Void)?
    private var onPacket: ((Data, Data) -> Void)?
    private var onDisconnect: ((Error?) -> Void)?

    init(regionID: Int, host: String, port: UInt16 = 443, nodeKey: WGCrypto.KeyPair, preferred: Bool = false) {
        self.regionID = regionID
        self.host = host
        self.port = port
        self.nodeKey = nodeKey
        self.preferred = preferred
        self.queue = DispatchQueue(label: "ts.relay.\(regionID)", qos: .userInitiated)
    }

    deinit { stop() }

    func start(onReady: @escaping (Int) -> Void,
               onPacket: @escaping (Data, Data) -> Void,
               onDisconnect: @escaping (Error?) -> Void) {
        lock.lock()
        self.onReady = onReady
        self.onPacket = onPacket
        self.onDisconnect = onDisconnect
        self.stopped = false
        self.upgraded = false
        self.ready = false
        self.recvBuf.removeAll(keepingCapacity: true)
        lock.unlock()

        let nwPort = NWEndpoint.Port(rawValue: port) ?? .https
        let c = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: .tls)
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
        let isReady = ready
        let c = conn
        lock.unlock()
        guard isReady, let c else { return }

        var body = Data(capacity: 32 + payload.count)
        body.append(dstNodeKey)
        body.append(payload)
        sendFrame(c, type: Self.frameSendPacket, payload: body)
    }

    func stop() {
        lock.lock()
        if stopped { lock.unlock(); return }
        stopped = true
        ready = false
        let c = conn; conn = nil
        let t = keepAliveTimer; keepAliveTimer = nil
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
        c.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, error in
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
            guard let range = recvBuf.range(of: sep) else { return }
            let headerBytes = recvBuf.subdata(in: recvBuf.startIndex..<range.lowerBound)
            let headerStr = String(data: headerBytes, encoding: .utf8) ?? ""
            recvBuf.removeSubrange(recvBuf.startIndex..<range.upperBound)
            guard headerStr.contains(" 101 ") else {
                handleClose(NSError(domain: "TSRelay", code: 101, userInfo: [NSLocalizedDescriptionKey: "relay upgrade rejected"]))
                return
            }
            upgraded = true
        }

        while recvBuf.count >= 5 {
            let base = recvBuf.startIndex
            let frameType = recvBuf[base]
            let len = (UInt32(recvBuf[base + 1]) << 24)
                    | (UInt32(recvBuf[base + 2]) << 16)
                    | (UInt32(recvBuf[base + 3]) << 8)
                    | UInt32(recvBuf[base + 4])
            let total = 5 + Int(len)
            guard recvBuf.count >= total else { break }
            let payload = Data(recvBuf[(base + 5)..<(base + total)])
            recvBuf.removeFirst(total)
            handleFrame(type: frameType, payload: payload, conn: c)
        }
    }

    private func handleFrame(type: UInt8, payload: Data, conn c: NWConnection) {
        switch type {
        case Self.frameServerKey:
            guard payload.count >= 40, payload.prefix(8) == Self.serverKeyPrefix else { return }
            let serverPub = Data(payload.subdata(in: 8..<40))
            sendClientInfo(conn: c, serverPub: serverPub)

        case Self.frameServerInfo:
            lock.lock()
            let wasReady = ready
            ready = true
            let cb = onReady
            lock.unlock()
            if preferred {
                sendFrame(c, type: Self.frameNotePreferred, payload: Data([1]))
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

    private func sendFrame(_ c: NWConnection, type: UInt8, payload: Data) {
        var frame = Data(capacity: 5 + payload.count)
        frame.append(type)
        let len = UInt32(payload.count)
        frame.append(UInt8((len >> 24) & 0xFF))
        frame.append(UInt8((len >> 16) & 0xFF))
        frame.append(UInt8((len >> 8) & 0xFF))
        frame.append(UInt8(len & 0xFF))
        frame.append(payload)
        c.send(content: frame, completion: .contentProcessed { _ in })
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
