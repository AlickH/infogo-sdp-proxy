import Foundation

/// MASQUE 客户端的纯 Swift 包装层，替代原 `MASQUEC.mm` / `MASQUEC.h` / `MASQUECore.h`。
///
/// 所有协议状态机（HTTP/3 + QPACK、HTTP/2 + HPACK、CONNECT / CONNECT-UDP /
/// CONNECT-IP / CAPSULE）均在 `MASQUECore.swift`（`MQCoreConnectionImpl` 等）。

let MASQUEErrorDomain = "MASQUEErrorDomain"

@objc enum MASQUEErrorCode: Int {
    case config = 1
    case resolve
    case socket
    case handshakeTimeout
    case handshake
    case connectionClosed
    case canceled
    case streamReset
    case `protocol`
    case httpStatus
}

@objc protocol MQCoreStream: NSObjectProtocol {
    func send(_ data: Data, completion: @escaping @Sendable ((any Error)?) -> Void)
    func receiveMaximumLength(
        _ length: UInt,
        completion: @escaping @Sendable (Data?, Bool, (any Error)?) -> Void
    )
    func finishSend()
    func cancel()
    func setFailureHandler(_ handler: (((any Error)) -> Void)?)
}

@objc protocol MQCoreUDPFlow: NSObjectProtocol {
    func sendPayload(_ payload: Data, completion: @escaping @Sendable ((any Error)?) -> Void)
    func setReceiveHandler(_ handler: ((Data) -> Void)?)
    func setFailureHandler(_ handler: (((any Error)) -> Void)?)
    func cancel()
}

@objc protocol MQCoreIPFlow: NSObjectProtocol {
    var maxPacketSize: UInt { get }
    func sendPacket(_ packet: Data, completion: @escaping @Sendable ((any Error)?) -> Void)
    func sendPackets(_ packets: [Data])
    func setPacketHandler(_ handler: ((Data) -> Void)?)
    func setConfigurationHandler(_ handler: (([String], [String], Bool, Bool) -> Void)?)
    func setFailureHandler(_ handler: (((any Error)) -> Void)?)
    func cancel()
}

@objc protocol MQCoreConnection: NSObjectProtocol {
    var usable: Bool { get }
    func openTCP(
        toHost host: String,
        port: UInt16,
        completion: @escaping @Sendable ((any MQCoreStream)?, (any Error)?) -> Void
    )
    func openUDP(
        toHost host: String,
        port: UInt16,
        completion: @escaping @Sendable ((any MQCoreUDPFlow)?, (any Error)?) -> Void
    )
    func openIP(
        withURI uri: String,
        completion: @escaping @Sendable ((any MQCoreIPFlow)?, (any Error)?) -> Void
    )
    func getRTTMilliseconds(_ completion: @escaping @Sendable (Double) -> Void)
    func cancel()
}

@objc protocol MQCoreConnectionCreating: NSObjectProtocol {
    init(
        host: String,
        port: UInt16,
        sni: String?,
        privateKey: String?,
        publicKey: String?,
        skipCertVerify: Bool,
        network: String?,
        congestionControl: String?,
        cwnd: Int,
        bbrProfile: String?,
        username: String?,
        password: String?
    )
}

final class MASQUEConnection {
    private let core: MQCoreConnectionImpl

    init(
        host: String,
        port: UInt16,
        sni: String?,
        privateKey: String?,
        publicKey: String?,
        skipCertVerify: Bool,
        network: String? = nil,
        congestionControl: String? = nil,
        cwnd: Int = 0,
        bbrProfile: String? = nil,
        username: String? = nil,
        password: String? = nil
    ) {
        self.core = MQCoreConnectionImpl(
            host: host,
            port: port,
            sni: sni,
            privateKey: privateKey,
            publicKey: publicKey,
            skipCertVerify: skipCertVerify,
            network: network,
            congestionControl: congestionControl,
            cwnd: cwnd,
            bbrProfile: bbrProfile,
            username: username,
            password: password
        )
    }

    deinit {
        core.cancel()
    }

    var usable: Bool { core.usable }

    func openTCP(
        toHost host: String,
        port: UInt16,
        completion: @escaping (MASQUEStream?, (any Error)?) -> Void
    ) {
        nonisolated(unsafe) let cb = completion
        core.openTCP(toHost: host, port: port) { stream, error in
            guard let stream else {
                cb(nil, error)
                return
            }
            cb(MASQUEStream(core: stream), nil)
        }
    }

    func openUDP(
        toHost host: String,
        port: UInt16,
        completion: @escaping (MASQUEUDPFlow?, (any Error)?) -> Void
    ) {
        nonisolated(unsafe) let cb = completion
        core.openUDP(toHost: host, port: port) { flow, error in
            guard let flow else {
                cb(nil, error)
                return
            }
            cb(MASQUEUDPFlow(core: flow), nil)
        }
    }

    func openIP(
        withURI uri: String,
        completion: @escaping (MASQUEIPFlow?, (any Error)?) -> Void
    ) {
        nonisolated(unsafe) let cb = completion
        core.openIP(withURI: uri) { flow, error in
            guard let flow else {
                cb(nil, error)
                return
            }
            cb(MASQUEIPFlow(core: flow), nil)
        }
    }

    func getRTTMilliseconds(_ completion: @escaping (Double) -> Void) {
        nonisolated(unsafe) let cb = completion
        core.getRTTMilliseconds { ms in cb(ms) }
    }

    func cancel() {
        core.cancel()
    }
}

final class MASQUEStream: @unchecked Sendable {
    private let core: any MQCoreStream
    private let stateLock = NSLock()
    private var _failureHandler: (((any Error)) -> Void)?

    init(core: any MQCoreStream) {
        self.core = core
    }

    deinit {
        core.cancel()
    }

    var failureHandler: (((any Error)) -> Void)? {
        get {
            stateLock.lock()
            defer { stateLock.unlock() }
            return _failureHandler
        }
        set {
            stateLock.lock()
            _failureHandler = newValue
            core.setFailureHandler(newValue)
            stateLock.unlock()
        }
    }

    func send(_ data: Data, completion: @escaping ((any Error)?) -> Void) {
        nonisolated(unsafe) let cb = completion
        core.send(data) { err in cb(err) }
    }

    func receiveMaximumLength(
        _ length: UInt,
        completion: @escaping (Data?, Bool, (any Error)?) -> Void
    ) {
        nonisolated(unsafe) let cb = completion
        core.receiveMaximumLength(length) { data, eof, err in cb(data, eof, err) }
    }

    func finishSend() {
        core.finishSend()
    }

    func cancel() {
        stateLock.lock()
        _failureHandler = nil
        core.setFailureHandler(nil)
        stateLock.unlock()
        core.cancel()
    }
}

final class MASQUEUDPFlow: @unchecked Sendable {
    private let core: any MQCoreUDPFlow
    private let stateLock = NSLock()
    private var _receiveHandler: ((Data) -> Void)?
    private var _failureHandler: (((any Error)) -> Void)?

    init(core: any MQCoreUDPFlow) {
        self.core = core
    }

    deinit {
        core.cancel()
    }

    var receiveHandler: ((Data) -> Void)? {
        get {
            stateLock.lock()
            defer { stateLock.unlock() }
            return _receiveHandler
        }
        set {
            stateLock.lock()
            _receiveHandler = newValue
            core.setReceiveHandler(newValue)
            stateLock.unlock()
        }
    }

    var failureHandler: (((any Error)) -> Void)? {
        get {
            stateLock.lock()
            defer { stateLock.unlock() }
            return _failureHandler
        }
        set {
            stateLock.lock()
            _failureHandler = newValue
            core.setFailureHandler(newValue)
            stateLock.unlock()
        }
    }

    func sendPayload(_ payload: Data, completion: @escaping ((any Error)?) -> Void) {
        nonisolated(unsafe) let cb = completion
        core.sendPayload(payload) { err in cb(err) }
    }

    func cancel() {
        stateLock.lock()
        _receiveHandler = nil
        _failureHandler = nil
        core.setReceiveHandler(nil)
        core.setFailureHandler(nil)
        stateLock.unlock()
        core.cancel()
    }
}

final class MASQUEIPFlow: @unchecked Sendable {
    private let core: any MQCoreIPFlow
    private let stateLock = NSLock()
    private var _packetHandler: ((Data) -> Void)?
    private var _configurationHandler: (([String], [String], Bool, Bool) -> Void)?
    private var _failureHandler: (((any Error)) -> Void)?

    init(core: any MQCoreIPFlow) {
        self.core = core
    }

    deinit {
        core.cancel()
    }

    var maxPacketSize: UInt { core.maxPacketSize }

    var packetHandler: ((Data) -> Void)? {
        get {
            stateLock.lock()
            defer { stateLock.unlock() }
            return _packetHandler
        }
        set {
            stateLock.lock()
            _packetHandler = newValue
            core.setPacketHandler(newValue)
            stateLock.unlock()
        }
    }

    var configurationHandler: (([String], [String], Bool, Bool) -> Void)? {
        get {
            stateLock.lock()
            defer { stateLock.unlock() }
            return _configurationHandler
        }
        set {
            stateLock.lock()
            _configurationHandler = newValue
            core.setConfigurationHandler(newValue)
            stateLock.unlock()
        }
    }

    var failureHandler: (((any Error)) -> Void)? {
        get {
            stateLock.lock()
            defer { stateLock.unlock() }
            return _failureHandler
        }
        set {
            stateLock.lock()
            _failureHandler = newValue
            core.setFailureHandler(newValue)
            stateLock.unlock()
        }
    }

    func sendPacket(_ packet: Data, completion: @escaping ((any Error)?) -> Void) {
        nonisolated(unsafe) let cb = completion
        core.sendPacket(packet) { err in cb(err) }
    }

    func sendPackets(_ packets: [Data]) {
        core.sendPackets(packets)
    }

    func cancel() {
        stateLock.lock()
        _packetHandler = nil
        _configurationHandler = nil
        _failureHandler = nil
        core.setPacketHandler(nil)
        core.setConfigurationHandler(nil)
        core.setFailureHandler(nil)
        stateLock.unlock()
        core.cancel()
    }
}
