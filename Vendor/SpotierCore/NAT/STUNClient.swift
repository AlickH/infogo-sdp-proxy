import Darwin
import Foundation

/// STUN（RFC 5389 / RFC 3489）消息编解码。
///
/// 只实现 NAT 行为探测需要的那部分：Binding request/response、
/// XOR-MAPPED-ADDRESS / MAPPED-ADDRESS、CHANGE-REQUEST 以及
/// OTHER-ADDRESS / CHANGED-ADDRESS。
/// 探测方式与官方 EasyTier 的 `stun` crate 一致（同一服务器发三种
/// CHANGE-REQUEST 组合），分类结果才能对齐。
struct STUNMessage: Equatable {
    /// STUN 的 class 是两位（C1/C0），在编码后分别落在 bit8 和 bit4。
    enum MessageClass: UInt8 {
        case request = 0
        case indication = 1
        case successResponse = 2
        case errorResponse = 3
    }

    /// 编解码 STUN 的 14 位 method + 2 位 class 拼成的消息类型。
    /// 不能简单用 `class << 4`：成功响应 0x0101 的 class 位跨了 bit8。
    static func messageType(_ messageClass: MessageClass, method: UInt16) -> UInt16 {
        var type = method & 0x000F
        type |= (method & 0x0070) << 1
        type |= (method & 0x0F80) << 2
        type |= UInt16((messageClass.rawValue >> 1) & 0x1) << 8
        type |= UInt16(messageClass.rawValue & 0x1) << 4
        return type
    }

    static func classOf(_ type: UInt16) -> MessageClass? {
        let raw = UInt8(((type >> 7) & 0x2) | ((type >> 4) & 0x1))
        return MessageClass(rawValue: raw)
    }

    static func methodOf(_ type: UInt16) -> UInt16 {
        (type & 0x000F) | ((type >> 1) & 0x0070) | ((type >> 2) & 0x0F80)
    }

    struct Attribute: Equatable {
        static let mappedAddress: UInt16 = 0x0001
        static let changeRequest: UInt16 = 0x0003
        static let sourceAddress: UInt16 = 0x0004
        static let changedAddress: UInt16 = 0x0005
        static let xorMappedAddress: UInt16 = 0x0020
        static let responseOrigin: UInt16 = 0x802B
        static let otherAddress: UInt16 = 0x802C

        var type: UInt16
        var value: Data
    }

    static let bindingMethod: UInt16 = 0x0001
    static let magicCookie: UInt32 = 0x2112A442

    var messageClass: MessageClass
    var method: UInt16
    var transactionID: Data
    var attributes: [Attribute]

    var mappedEndpoint: TransportEndpoint? {
        for attribute in attributes {
            guard attribute.type == Attribute.xorMappedAddress
                || attribute.type == Attribute.mappedAddress else { continue }
            let xor = attribute.type == Attribute.xorMappedAddress
            if let endpoint = Self.decodeAddress(attribute.value, xor: xor) {
                return endpoint
            }
        }
        return nil
    }

    /// 服务端支持 CHANGE-REQUEST 时给出的备用地址（用于判定 cone 类型）。
    var otherAddress: TransportEndpoint? {
        for attribute in attributes {
            guard attribute.type == Attribute.otherAddress
                || attribute.type == Attribute.changedAddress else { continue }
            if let endpoint = Self.decodeAddress(attribute.value, xor: false) {
                return endpoint
            }
        }
        return nil
    }

    // MARK: - 编码

    static func bindingRequest(transactionID: Data, changeIP: Bool, changePort: Bool) -> Data? {
        guard transactionID.count == 12 else { return nil }
        var attributes: [Attribute] = []
        if changeIP || changePort {
            var flags: UInt32 = 0
            if changeIP { flags |= 0x04 }
            if changePort { flags |= 0x02 }
            var value = Data()
            value.appendUInt32(flags)
            attributes.append(Attribute(type: Attribute.changeRequest, value: value))
        }
        return encode(
            messageClass: .request,
            method: bindingMethod,
            transactionID: transactionID,
            attributes: attributes
        )
    }

    static func encode(
        messageClass: MessageClass,
        method: UInt16,
        transactionID: Data,
        attributes: [Attribute]
    ) -> Data? {
        guard transactionID.count == 12 else { return nil }
        var body = Data()
        for attribute in attributes {
            body.appendUInt16(attribute.type)
            body.appendUInt16(UInt16(attribute.value.count))
            body.append(attribute.value)
            let padding = (4 - attribute.value.count % 4) % 4
            if padding > 0 { body.append(Data(repeating: 0, count: padding)) }
        }

        var message = Data()
        message.appendUInt16(messageType(messageClass, method: method))
        message.appendUInt16(UInt16(body.count))
        message.appendUInt32(magicCookie)
        message.append(transactionID)
        message.append(body)
        return message
    }

    // MARK: - 解码

    static func decode(_ data: Data) -> STUNMessage? {
        guard data.count >= 20 else { return nil }
        guard data.readUInt32(at: 4) == magicCookie else { return nil }
        let rawType = data.readUInt16(at: 0)
        guard let messageClass = classOf(rawType) else { return nil }
        let method = methodOf(rawType)

        let bodyLength = Int(data.readUInt16(at: 2))
        guard data.count >= 20 + bodyLength else { return nil }

        var attributes: [Attribute] = []
        var offset = 20
        let end = 20 + bodyLength
        while offset + 4 <= end {
            let type = data.readUInt16(at: offset)
            let length = Int(data.readUInt16(at: offset + 2))
            let valueStart = offset + 4
            guard valueStart + length <= end else { return nil }
            attributes.append(Attribute(
                type: type,
                value: data.subdata(in: valueStart..<(valueStart + length))
            ))
            offset = valueStart + paddedLength(length)
        }

        return STUNMessage(
            messageClass: messageClass,
            method: method,
            transactionID: data.subdata(in: 8..<20),
            attributes: attributes
        )
    }

    static func decodeAddress(_ value: Data, xor: Bool) -> TransportEndpoint? {
        guard value.count >= 8 else { return nil }
        guard value[1] == 0x01 else { return nil }
        var port = value.readUInt16(at: 2)
        var address = value.readUInt32(at: 4)
        if xor {
            port ^= UInt16(magicCookie >> 16)
            address ^= magicCookie
        }
        return TransportEndpoint(
            host: [
                String((address >> 24) & 0xFF),
                String((address >> 16) & 0xFF),
                String((address >> 8) & 0xFF),
                String(address & 0xFF)
            ].joined(separator: "."),
            port: port
        )
    }

    private static func paddedLength(_ length: Int) -> Int {
        let remainder = length % 4
        return remainder == 0 ? length : length + 4 - remainder
    }
}

/// 一次 STUN Binding 交互的观测结果。
struct STUNObservation: Equatable {
    var server: TransportEndpoint
    /// 请求里带的 CHANGE-REQUEST 标志。
    var changeIP: Bool
    var changePort: Bool
    /// 响应里的映射地址（NAT 外部看到的我们）。
    var mapped: TransportEndpoint?
    /// 服务端返回的备用地址（OTHER-ADDRESS），cone 判定要用。
    var sourceAddress: TransportEndpoint?
    /// 响应实际来自的地址（响应包源地址）。
    var responseSource: TransportEndpoint
    var latency: TimeInterval
}

/// 把 socket 上收到的 STUN 响应按 transaction ID 分发给各自的等待者。
///
/// 同一个 UDP 端口上还有 mesh 帧，必须按事务精确匹配；用一个共享的
/// 分发器而不是给每个请求各注册一个 handler，才能并发探测多个服务器。
final class STUNDemultiplexer: @unchecked Sendable {
    private struct Pending {
        var continuation: CheckedContinuation<UDPSocket.Datagram?, Never>
        var timeoutTask: Task<Void, Never>?
    }

    private let socket: UDPSocket
    private let lock = NSLock()
    private var pending: [Data: Pending] = [:]
    private var token: UUID?
    private var closed = false

    init(socket: UDPSocket) {
        self.socket = socket
        token = socket.addHandler { [weak self] datagram in
            self?.handle(datagram)
        }
    }

    deinit {
        close()
    }

    func close() {
        lock.lock()
        if closed {
            lock.unlock()
            return
        }
        closed = true
        let current = pending
        pending.removeAll()
        let token = self.token
        self.token = nil
        lock.unlock()
        if let token { socket.removeHandler(token) }
        for (_, entry) in current {
            entry.timeoutTask?.cancel()
            entry.continuation.resume(returning: nil)
        }
    }

    /// 发一次 Binding 请求并等响应。超时/无响应返回 nil，不抛错——
    /// NAT 探测本来就是「哪些服务器可达」的一部分。
    func request(
        server: TransportEndpoint,
        changeIP: Bool,
        changePort: Bool,
        timeout: TimeInterval
    ) async -> STUNObservation? {
        let transactionID: Data = {
            var bytes = [UInt8](repeating: 0, count: 12)
            for index in 0..<12 {
                bytes[index] = UInt8.random(in: 0...255)
            }
            return Data(bytes)
        }()
        guard let message = STUNMessage.bindingRequest(
            transactionID: transactionID,
            changeIP: changeIP,
            changePort: changePort
        ) else {
            return nil
        }

        let startedAt = Date()
        let datagram = await withCheckedContinuation { @Sendable continuation in
            lock.lock()
            pending[transactionID] = Pending(continuation: continuation, timeoutTask: nil)
            lock.unlock()

            let timeoutTask = Task { [weak self] in
                try? await Task.sleep(nanoseconds: UInt64(max(1, timeout) * 1_000_000_000))
                guard !Task.isCancelled else { return }
                self?.fail(transactionID)
            }
            lock.lock()
            pending[transactionID]?.timeoutTask = timeoutTask
            lock.unlock()

            do {
                try socket.send(message, to: server)
            } catch {
                fail(transactionID)
            }
        }

        guard let datagram,
              let message = STUNMessage.decode(datagram.data) else {
            return nil
        }
        return STUNObservation(
            server: server,
            changeIP: changeIP,
            changePort: changePort,
            mapped: message.mappedEndpoint,
            sourceAddress: message.otherAddress,
            responseSource: datagram.source,
            latency: Date().timeIntervalSince(startedAt)
        )
    }

    private func handle(_ datagram: UDPSocket.Datagram) {
        guard let message = STUNMessage.decode(datagram.data),
              message.messageClass == .successResponse,
              message.method == STUNMessage.bindingMethod else {
            return
        }
        lock.lock()
        let entry = pending.removeValue(forKey: message.transactionID)
        lock.unlock()
        resume(entry, with: datagram)
    }

    private func fail(_ transactionID: Data) {
        lock.lock()
        let entry = pending.removeValue(forKey: transactionID)
        lock.unlock()
        resume(entry, with: nil)
    }

    private func resume(_ entry: Pending?, with datagram: UDPSocket.Datagram?) {
        guard let entry else { return }
        entry.timeoutTask?.cancel()
        entry.continuation.resume(returning: datagram)
    }
}
