import Foundation

func masqueError(_ code: MASQUEErrorCode, _ message: String) -> NSError {
    NSError(domain: MASQUEErrorDomain, code: code.rawValue,
            userInfo: [NSLocalizedDescriptionKey: message])
}

// MARK: - QUIC varint / capsule（RFC 9000 §16、RFC 9297 §3）

enum MASQUEVarint {
    static func read(_ data: Data, at position: Int) -> (UInt64, Int)? {
        guard position < data.count else { return nil }
        let first = data[data.startIndex + position]
        let length = 1 << Int(first >> 6)
        guard position + length <= data.count else { return nil }
        var value = UInt64(first & 0x3f)
        for index in 1..<length {
            value = (value << 8) | UInt64(data[data.startIndex + position + index])
        }
        return (value, position + length)
    }

    static func encodedLength(_ value: UInt64) -> Int {
        if value < (1 << 6) { return 1 }
        if value < (1 << 14) { return 2 }
        if value < (1 << 30) { return 4 }
        return 8
    }

    static func append(_ value: UInt64, to data: inout Data) {
        if value < (1 << 6) {
            data.append(UInt8(value))
        } else if value < (1 << 14) {
            data.append(UInt8(0x40 | (value >> 8)))
            data.append(UInt8(value & 0xff))
        } else if value < (1 << 30) {
            data.append(UInt8(0x80 | ((value >> 24) & 0x3f)))
            data.append(UInt8((value >> 16) & 0xff))
            data.append(UInt8((value >> 8) & 0xff))
            data.append(UInt8(value & 0xff))
        } else {
            data.append(UInt8(0xc0 | ((value >> 56) & 0x3f)))
            data.append(UInt8((value >> 48) & 0xff))
            data.append(UInt8((value >> 40) & 0xff))
            data.append(UInt8((value >> 32) & 0xff))
            data.append(UInt8((value >> 24) & 0xff))
            data.append(UInt8((value >> 16) & 0xff))
            data.append(UInt8((value >> 8) & 0xff))
            data.append(UInt8(value & 0xff))
        }
    }
}

enum MASQUECapsuleType: UInt64 {
    case datagram = 0x00
    case addressAssign = 0x01
    case addressRequest = 0x02
    case routeAdvertisement = 0x03
}

func masqueCapsuleFrame(type: UInt64, payload: Data) -> Data {
    var frame = Data(capacity: MASQUEVarint.encodedLength(type)
        + MASQUEVarint.encodedLength(UInt64(payload.count))
        + payload.count)
    MASQUEVarint.append(type, to: &frame)
    MASQUEVarint.append(UInt64(payload.count), to: &frame)
    frame.append(payload)
    return frame
}

// MARK: - CONNECT-IP capsule 解析（RFC 9484）

enum MASQUEIPConfiguration {
    static func parseAddressAssign(_ payload: Data) throws -> [String] {
        var out: [String] = []
        var position = 0
        while position < payload.count {
            guard let (_, next) = MASQUEVarint.read(payload, at: position) else {
                throw masqueError(.protocol, "ADDRESS_ASSIGN capsule 格式错误")
            }
            position = next
            guard position < payload.count else {
                throw masqueError(.protocol, "ADDRESS_ASSIGN capsule 格式错误")
            }
            let version = payload[payload.startIndex + position]
            position += 1
            let addressLength = version == 4 ? 4 : (version == 6 ? 16 : 0)
            guard addressLength > 0,
                  position + addressLength + 1 <= payload.count else {
                throw masqueError(.protocol, "ADDRESS_ASSIGN capsule 格式错误")
            }
            let addressStart = payload.startIndex + position
            let address = Array(payload[addressStart..<(addressStart + addressLength)])
            position += addressLength
            let prefixLength = payload[payload.startIndex + position]
            position += 1
            guard prefixLength <= addressLength * 8 else {
                throw masqueError(.protocol, "ADDRESS_ASSIGN 前缀长度非法")
            }
            let text = version == 4
                ? formatIPv4(address)
                : formatIPv6(address)
            out.append("\(text)/\(prefixLength)")
        }
        return out
    }

    static func parseRouteAdvertisement(_ payload: Data) throws -> [String] {
        var out: [String] = []
        var position = 0
        while position < payload.count {
            let version = payload[payload.startIndex + position]
            position += 1
            let addressLength = version == 4 ? 4 : (version == 6 ? 16 : 0)
            guard addressLength > 0,
                  position + addressLength * 2 + 1 <= payload.count else {
                throw masqueError(.protocol, "ROUTE_ADVERTISEMENT capsule 格式错误")
            }
            let startIndex = payload.startIndex + position
            let start = Array(payload[startIndex..<(startIndex + addressLength)])
            position += addressLength
            let endIndex = payload.startIndex + position
            let end = Array(payload[endIndex..<(endIndex + addressLength)])
            position += addressLength
            position += 1  // protocol，本实现按目标地址分路由，不按协议拆
            if version == 4 {
                let startValue = UInt32(start[0]) << 24 | UInt32(start[1]) << 16
                    | UInt32(start[2]) << 8 | UInt32(start[3])
                let endValue = UInt32(end[0]) << 24 | UInt32(end[1]) << 16
                    | UInt32(end[2]) << 8 | UInt32(end[3])
                out.append(contentsOf: try ipv4Prefixes(start: startValue,
                                                        end: endValue))
            } else {
                out.append(contentsOf: try ipv6Prefixes(start: start, end: end))
            }
            if out.count > 4096 {
                throw masqueError(.protocol, "ROUTE_ADVERTISEMENT 前缀过多")
            }
        }
        return out
    }

    /// 客户端声明「我能接收全部 IPv4 + IPv6 目标」（mihomo 的
    /// AdvertiseRoute(0.0.0.0/0, ::/0)）。
    static func clientRouteAdvertisement() -> Data {
        var out = Data()
        out.append(contentsOf: [4, 0, 0, 0, 0, 255, 255, 255, 255, 0])
        out.append(contentsOf: [6])
        out.append(contentsOf: [UInt8](repeating: 0, count: 16))
        out.append(contentsOf: [UInt8](repeating: 0xff, count: 16))
        out.append(0)
        return out
    }

    // MARK: 区间 → 前缀

    private static func ipv4Prefixes(start: UInt32,
                                     end: UInt32) throws -> [String] {
        var current = UInt64(start)
        let limit = UInt64(end)
        var out: [String] = []
        while current <= limit {
            let align = current == 0 ? 32 : current.trailingZeroBitCount
            var length = 32 - align
            var size: UInt64 = 0
            while true {
                guard length <= 32 else {
                    throw masqueError(.protocol, "IPv4 路由区间非法")
                }
                size = UInt64(1) << (32 - length)
                if current + size - 1 <= limit { break }
                length += 1
            }
            out.append("\(formatIPv4(UInt32(current)))/\(length)")
            if out.count > 4096 {
                throw masqueError(.protocol, "ROUTE_ADVERTISEMENT 前缀过多")
            }
            current += size
        }
        return out
    }

    private static func ipv6Prefixes(start: [UInt8],
                                     end: [UInt8]) throws -> [String] {
        func value(_ bytes: [UInt8]) -> UInt128 {
            var result: UInt128 = 0
            for byte in bytes { result = (result << 8) | UInt128(byte) }
            return result
        }
        var current = value(start)
        let limit = value(end)
        guard current <= limit else {
            throw masqueError(.protocol, "IPv6 路由区间非法")
        }
        var out: [String] = []
        while true {
            let align = current == 0 ? 128 : current.trailingZeroBitCount
            var length = 128 - align
            var blockEnd = UInt128.max
            while true {
                guard length <= 128 else {
                    throw masqueError(.protocol, "IPv6 路由区间非法")
                }
                if length == 0 {
                    blockEnd = .max
                    if current == 0 && limit == .max { break }
                } else {
                    let sizeMinusOne = (UInt128(1) << (128 - length)) - 1
                    let (candidate, overflow) =
                        current.addingReportingOverflow(sizeMinusOne)
                    if !overflow && candidate <= limit {
                        blockEnd = candidate
                        break
                    }
                }
                length += 1
            }
            out.append("\(formatIPv6Value(current))/\(length)")
            if out.count > 4096 {
                throw masqueError(.protocol, "ROUTE_ADVERTISEMENT 前缀过多")
            }
            if length == 0 { break }
            let (next, overflow) = blockEnd.addingReportingOverflow(1)
            if overflow || next > limit { break }
            current = next
        }
        return out
    }

    // MARK: 地址格式化（与 inet_ntop 的规范形式一致）

    static func formatIPv4(_ bytes: [UInt8]) -> String {
        guard bytes.count == 4 else { return "0.0.0.0" }
        return "\(bytes[0]).\(bytes[1]).\(bytes[2]).\(bytes[3])"
    }

    static func formatIPv4(_ value: UInt32) -> String {
        "\(value >> 24).\((value >> 16) & 0xff).\((value >> 8) & 0xff).\(value & 0xff)"
    }

    static func formatIPv6(_ bytes: [UInt8]) -> String {
        guard bytes.count == 16 else { return "::" }
        var value: UInt128 = 0
        for byte in bytes { value = (value << 8) | UInt128(byte) }
        return formatIPv6Value(value)
    }

    static func formatIPv6Value(_ value: UInt128) -> String {
        var groups: [UInt16] = []
        groups.reserveCapacity(8)
        for index in 0..<8 {
            let shift = 112 - index * 16
            groups.append(UInt16((value >> UInt128(shift)) & 0xffff))
        }
        var bestStart = -1
        var bestLength = 0
        var index = 0
        while index < 8 {
            if groups[index] == 0 {
                var end = index
                while end < 8 && groups[end] == 0 { end += 1 }
                let length = end - index
                if length >= 2 && length > bestLength {
                    bestStart = index
                    bestLength = length
                }
                index = end
            } else {
                index += 1
            }
        }
        if bestStart < 0 {
            return groups.map { String($0, radix: 16) }.joined(separator: ":")
        }
        var strings = groups.map { String($0, radix: 16) }
        strings.replaceSubrange(bestStart..<(bestStart + bestLength),
                                with: [""])
        var text = strings.joined(separator: ":")
        if bestStart == 0 { text = ":" + text }
        if bestStart + bestLength == 8 { text += ":" }
        return text
    }
}

// MARK: - 连接

/// MASQUE 连接的 Swift 实现。ObjC 包装层（`MASQUEC.mm`）通过
/// `MASQUECore.h` 里的协议调用它。
@objc(MQCoreConnectionImpl)
final class MQCoreConnectionImpl: NSObject, MQCoreConnection,
                                 MQCoreConnectionCreating, @unchecked Sendable {
    private let queue = DispatchQueue(label: "com.alick.flame.masque.core")
    private let host: String
    private let port: UInt16
    private let sni: String?
    private let network: String
    private let privateKeyDER: Data?
    private let certificateDER: Data?
    private let pinnedKeyDER: Data?
    private let skipVerify: Bool
    private let proxyAuthorization: String?
    private let options: MASQUEOptions
    private let configError: Error?

    private var transport: MASQUETransport?
    private var ready = false
    private var starting = false
    private var startCompletions: [(Error?) -> Void] = []
    private var failure: Error?
    private var closed = false
    private var flows: [MASQUEFlowBox] = []

    private let stateLock = NSLock()
    private var dead = false

    required init(host: String, port: UInt16, sni: String?,
                  privateKey: String?, publicKey: String?,
                  skipCertVerify: Bool, network: String?,
                  congestionControl: String?, cwnd: Int,
                  bbrProfile: String?,
                  username: String?, password: String?) {
        self.host = host
        self.port = port
        let sniValue = (sni ?? "").trimmingCharacters(in: .whitespaces)
        if !sniValue.isEmpty {
            self.sni = sniValue
        } else {
            self.sni = masqueIsIPLiteral(host) ? nil : host
        }
        self.network = (network ?? "").lowercased()
        self.skipVerify = skipCertVerify
        let user = (username ?? "").trimmingCharacters(in: .whitespaces)
        let pass = password ?? ""
        if !user.isEmpty || !pass.isEmpty {
            let token = Data("\(user):\(pass)".utf8).base64EncodedString()
            self.proxyAuthorization = "Basic \(token)"
        } else {
            self.proxyAuthorization = nil
        }

        // C 层 API 也能直接构造连接（自检工具），所以这里再解析一次选项：
        // 无效值必须在建连前失败，不能带病往下走。
        var optionValues: [String: String] = [:]
        if let congestionControl, !congestionControl.isEmpty {
            optionValues["congestion-controller"] = congestionControl
        }
        if cwnd > 0 { optionValues["cwnd"] = String(cwnd) }
        if let bbrProfile, !bbrProfile.isEmpty {
            optionValues["bbr-profile"] = bbrProfile
        }
        var parsedOptions = MASQUEOptions()
        var optionsError: Error?
        do {
            parsedOptions = try MASQUEOptions.parse(optionValues)
        } catch {
            optionsError = masqueError(.config,
                                       "选项无效：\(error.localizedDescription)")
        }
        if self.network == "h2", parsedOptions.hasQUICOptions {
            optionsError = optionsError ?? masqueError(.config,
                "network=h2 是 HTTP/2 传输，没有 QUIC 拥塞控制/初始窗口"
                + "（congestion-controller/cwnd 不适用）")
        }
        self.options = parsedOptions

        var configError: Error? = optionsError
        var keyDER: Data?
        var certificate: Data?
        var pinned: Data?
        let privateKeyText = (privateKey ?? "")
            .trimmingCharacters(in: .whitespaces)
        let publicKeyText = (publicKey ?? "")
            .trimmingCharacters(in: .whitespaces)
        if !privateKeyText.isEmpty {
            guard let decoded = Data(base64Encoded: privateKeyText) else {
                configError = masqueError(.config, "private-key 不是合法 base64")
                self.privateKeyDER = nil
                self.certificateDER = nil
                self.pinnedKeyDER = nil
                self.configError = configError
                super.init()
                return
            }
            keyDER = decoded
            var certificateError: NSError?
            certificate = BoringTLSCreateSelfSignedCertificate(decoded,
                                                               &certificateError)
                as Data?
            if certificate == nil {
                configError = certificateError ?? masqueError(
                    .config, "private-key 不是 SEC1/PKCS8 EC 私钥")
            }
        }
        if !publicKeyText.isEmpty {
            guard let decoded = Data(base64Encoded: publicKeyText) else {
                configError = configError ?? masqueError(
                    .config, "public-key 不是合法 base64")
                pinned = nil
                self.pinnedKeyDER = nil
                self.privateKeyDER = keyDER
                self.certificateDER = certificate
                self.configError = configError
                super.init()
                return
            }
            pinned = decoded
        }
        self.privateKeyDER = keyDER
        self.certificateDER = certificate
        self.pinnedKeyDER = pinned
        self.configError = configError
        super.init()
    }

    // MARK: 公开 API

    var usable: Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return !dead
    }

    func openTCP(toHost host: String, port: UInt16,
                 completion: @escaping @Sendable (MQCoreStream?, (any Error)?) -> Void) {
        open(kind: .tcp, host: host, port: port, uri: nil) { result in
            switch result {
            case .failure(let error): completion(nil, error)
            case .success(let object): completion(object as? MQCoreStream, nil)
            }
        }
    }

    func openUDP(toHost host: String, port: UInt16,
                 completion: @escaping @Sendable (MQCoreUDPFlow?, (any Error)?) -> Void) {
        open(kind: .udp, host: host, port: port, uri: nil) { result in
            switch result {
            case .failure(let error): completion(nil, error)
            case .success(let object): completion(object as? MQCoreUDPFlow, nil)
            }
        }
    }

    func openIP(withURI uri: String,
                completion: @escaping @Sendable (MQCoreIPFlow?, (any Error)?) -> Void) {
        let raw = uri.isEmpty ? "https://cloudflareaccess.com" : uri
        guard let components = URLComponents(string: raw),
              let uriHost = components.host, !uriHost.isEmpty else {
            completion(nil, masqueError(.config, "CONNECT-IP 的 uri 缺少 host"))
            return
        }
        let scheme = (components.scheme ?? "https").lowercased()
        guard scheme == "https" else {
            completion(nil, masqueError(.config, "CONNECT-IP 只支持 https URI"))
            return
        }
        let uriPort = UInt16(components.port ?? 443)
        var path = components.percentEncodedPath.isEmpty
            ? "/" : components.percentEncodedPath
        if let query = components.percentEncodedQuery, !query.isEmpty {
            path += "?" + query
        }
        let formattedHost = uriHost.contains(":") ? "[\(uriHost)]" : uriHost
        let h2Authority = "\(formattedHost):\(uriPort)"
        let uriValue = MASQUEIPRequestURI(
            scheme: scheme,
            authority: network == "h2" ? h2Authority : masqueAuthority(uriHost, uriPort),
            path: path)
        open(kind: .ip, host: uriHost, port: uriPort, uri: uriValue) { result in
            switch result {
            case .failure(let error): completion(nil, error)
            case .success(let object): completion(object as? MQCoreIPFlow, nil)
            }
        }
    }

    func getRTTMilliseconds(_ completion: @escaping @Sendable (Double) -> Void) {
        queue.async {
            guard let transport = self.transport, self.ready else {
                completion(0)
                return
            }
            transport.rttMilliseconds { milliseconds in
                self.queue.async { completion(milliseconds) }
            }
        }
    }

    func cancel() {
        queue.async {
            guard !self.closed else { return }
            self.closed = true
            self.setDead()
            let canceled = masqueError(.canceled, "连接已取消")
            let snapshot = self.flows
            self.flows.removeAll()
            for box in snapshot { box.flow?.fail(canceled) }
            self.transport?.close()
            self.transport = nil
            self.ready = false
            let completions = self.startCompletions
            self.startCompletions.removeAll()
            for completion in completions { completion(canceled) }
        }
    }

    // MARK: 内部

    private func setDead() {
        stateLock.lock()
        dead = true
        stateLock.unlock()
    }

    private func open(kind: MASQUERequestKind, host: String, port: UInt16,
                      uri: MASQUEIPRequestURI?,
                      completion: @escaping (Result<MASQUEFlow, Error>) -> Void) {
        queue.async {
            if let failure = self.failure {
                completion(.failure(failure))
                return
            }
            guard !self.closed else {
                completion(.failure(masqueError(.connectionClosed,
                                                "连接已关闭")))
                return
            }
            if let configError = self.configError {
                completion(.failure(configError))
                return
            }
            self.ensureStarted { startError in
                if let startError {
                    completion(.failure(startError))
                    return
                }
                guard let transport = self.transport else {
                    completion(.failure(masqueError(.connectionClosed,
                                                    "连接已关闭")))
                    return
                }
                transport.open(kind: kind, host: host, port: port, uri: uri) {
                    result in
                    self.queue.async {
                        switch result {
                        case .failure(let error):
                            completion(.failure(error))
                        case .success(let request):
                            let flow = self.makeFlow(kind: kind, request: request)
                            request.install(
                                onBody: { [weak flow] data in
                                    flow?.receiveBody(data)
                                },
                                onDatagram: { [weak flow] payload in
                                    flow?.receiveDatagram(payload)
                                },
                                onFailure: { [weak flow] error in
                                    flow?.fail(error)
                                },
                                onFinish: { [weak flow] in
                                    flow?.receiveFinish()
                                })
                            self.flows.removeAll { $0.flow == nil }
                            self.flows.append(MASQUEFlowBox(flow: flow))
                            flow.start()
                            masqueLog("MASQUE 流已建立 kind=\(kind)")
                            completion(.success(flow))
                        }
                    }
                }
            }
        }
    }

    private func makeFlow(kind: MASQUERequestKind,
                          request: MASQUETransportRequest) -> MASQUEFlow {
        switch kind {
        case .tcp:
            return MQCoreStreamImpl(queue: queue, request: request)
        case .udp:
            return MQCoreUDPFlowImpl(queue: queue, request: request)
        case .ip:
            return MQCoreIPFlowImpl(queue: queue, request: request)
        }
    }

    private func ensureStarted(_ completion: @escaping (Error?) -> Void) {
        if let failure = self.failure { completion(failure); return }
        if self.ready { completion(nil); return }
        if let configError = self.configError {
            self.failure = configError
            self.setDead()
            completion(configError)
            return
        }
        self.startCompletions.append(completion)
        guard !self.starting else { return }
        self.starting = true
        let transport: MASQUETransport
        if self.network == "h2" {
            transport = MASQUEH2Transport(
                host: self.host, port: self.port, sni: self.sni,
                privateKeyDER: self.privateKeyDER,
                certificateDER: self.certificateDER,
                pinnedKeyDER: self.pinnedKeyDER,
                skipVerify: self.skipVerify,
                proxyAuthorization: self.proxyAuthorization)
        } else {
            transport = MASQUEH3Transport(
                host: self.host, port: self.port, sni: self.sni,
                privateKeyDER: self.privateKeyDER,
                certificateDER: self.certificateDER,
                pinnedKeyDER: self.pinnedKeyDER,
                skipVerify: self.skipVerify,
                proxyAuthorization: self.proxyAuthorization,
                options: self.options)
        }
        self.transport = transport
        transport.onFailure = { [weak self] error in
            guard let self else { return }
            self.queue.async { self.connectionFailed(error) }
        }
        transport.start { [weak self] error in
            guard let self else { return }
            self.queue.async {
                self.starting = false
                if let error {
                    self.connectionFailed(error)
                    return
                }
                self.ready = true
                let completions = self.startCompletions
                self.startCompletions.removeAll()
                for callback in completions { callback(nil) }
            }
        }
    }

    private func connectionFailed(_ error: Error) {
        if self.failure != nil { return }
        self.failure = error
        self.ready = false
        self.setDead()
        let snapshot = self.flows
        self.flows.removeAll()
        for box in snapshot { box.flow?.fail(error) }
        let completions = self.startCompletions
        self.startCompletions.removeAll()
        for completion in completions { completion(error) }
    }
}

/// 让连接能批量通知流失败，但不强引用 ObjC 包装层。
private final class MASQUEFlowBox {
    weak var flow: MASQUEFlow?
    init(flow: MASQUEFlow) { self.flow = flow }
}

// MARK: - 流基类

protocol MASQUEFlow: AnyObject {
    /// 必须在该流的队列上执行。
    func fail(_ error: Error)
    func receiveBody(_ data: Data)
    func receiveDatagram(_ payload: Data)
    func receiveFinish()
    func start()
}

class MASQUEFlowBase: MASQUEFlow, @unchecked Sendable {
    let queue: DispatchQueue
    let request: MASQUETransportRequest
    var failed = false
    var detached = false
    var failureHandler: ((Error) -> Void)?
    var lastFailure: Error?

    init(queue: DispatchQueue, request: MASQUETransportRequest) {
        self.queue = queue
        self.request = request
    }

    func start() {}

    func receiveBody(_ data: Data) {}

    func receiveDatagram(_ payload: Data) {}

    func receiveFinish() {}

    func fail(_ error: Error) {
        guard !failed else { return }
        failed = true
        lastFailure = error
        notifyFailure(error)
        // 本地协议错误（含接收缓冲超限）同样取消底层流，回收流槽位并停止
        // 对端发送；对端终态时 cancel 幂等，不产生额外回调。
        request.cancel()
    }

    func notifyFailure(_ error: Error) {
        if let handler = failureHandler {
            failureHandler = nil
            handler(error)
        }
    }

    func setFailureHandler(_ handler: ((Error) -> Void)?) {
        queue.async {
            self.failureHandler = handler
            if self.failed, let handler, self.failureHandler != nil {
                self.failureHandler = nil
                handler(self.lastFailure ?? masqueError(.connectionClosed,
                                                        "流已关闭"))
            }
        }
    }

    func cancelFlow() {
        queue.async {
            guard !self.detached else { return }
            self.detached = true
            self.failureHandler = nil
            self.request.cancel()
        }
    }
}

// MARK: - TCP（CONNECT）

@objc(MQCoreStreamImpl)
final class MQCoreStreamImpl: NSObject, MQCoreStream, MASQUEFlow,
                             @unchecked Sendable {
    private static let compactThreshold = 65_536

    private let base: MASQUEFlowBase
    private let queue: DispatchQueue
    private let request: MASQUETransportRequest
    private var rx = Data()
    private var rxOffset: Int = 0
    private var eof = false
    private var pending: ((Data?, Bool, (any Error)?) -> Void)?
    private var pendingMax = 0
    private var sendFinished = false

    init(queue: DispatchQueue, request: MASQUETransportRequest) {
        self.queue = queue
        self.request = request
        self.base = MASQUEFlowBase(queue: queue, request: request)
        super.init()
    }

    // MARK: MASQUEFlow

    func start() {}
    func receiveBody(_ data: Data) {
        queue.async {
            masqueLog("CONNECT 收到 \(data.count)B")
            guard !data.isEmpty else { return }
            // 零拷贝快路径：缓冲为空且有等待中的 receive 且单块不超限时直接交付。
            if self.rxOffset == self.rx.count,
               let completion = self.pending,
               self.pendingMax >= data.count {
                self.pending = nil
                completion(data, self.eof, nil)
                self.request.acknowledgeConsumed(data.count)
                return
            }
            let buffered = self.rx.count - self.rxOffset
            if self.request.transportKind == .h2,
               buffered + data.count > HTTP2Client.tunnelReceiveWindow {
                self.fail(masqueError(.protocol, "CONNECT 接收缓冲超过上限"))
                return
            }
            if self.rxOffset == self.rx.count {
                self.rx = data
                self.rxOffset = 0
            } else {
                self.rx.append(data)
            }
            self.drain()
        }
    }
    func receiveDatagram(_ payload: Data) {}
    func receiveFinish() {
        queue.async {
            self.eof = true
            self.drain()
        }
    }
    func fail(_ error: Error) {
        queue.async {
            guard !self.base.failed else { return }
            self.base.failed = true
            self.base.lastFailure = error
            self.request.cancel()
            if let pending = self.pending {
                self.pending = nil
                pending(nil, true, error)
            } else if let handler = self.base.failureHandler {
                self.base.failureHandler = nil
                handler(error)
            }
        }
    }

    // MARK: MQCoreStream

    func send(_ data: Data, completion: @escaping @Sendable ((any Error)?) -> Void) {
        queue.async {
            guard !self.base.detached else {
                completion(masqueError(.canceled, "流已取消"))
                return
            }
            guard !self.base.failed else {
                completion(self.base.lastFailure
                    ?? masqueError(.connectionClosed, "流已关闭"))
                return
            }
            guard !self.sendFinished else {
                completion(masqueError(.protocol, "写侧已关闭"))
                return
            }
            guard !data.isEmpty else {
                completion(nil)
                return
            }
            self.request.sendBody(data) { error in
                self.queue.async { completion(error) }
            }
        }
    }

    func receiveMaximumLength(_ length: UInt,
                              completion: @escaping @Sendable (Data?, Bool, (any Error)?) -> Void) {
        queue.async {
            guard !self.base.detached else {
                completion(nil, true, masqueError(.canceled, "流已取消"))
                return
            }
            guard self.pending == nil else {
                completion(nil, true, masqueError(.protocol,
                                                  "另一个 receive 还在途"))
                return
            }
            self.pending = completion
            self.pendingMax = Int(length)
            self.drain()
        }
    }

    func finishSend() {
        queue.async {
            guard !self.base.detached, !self.sendFinished else { return }
            self.sendFinished = true
            self.request.finishSend()
        }
    }

    func cancel() {
        queue.async {
            guard !self.base.detached else { return }
            self.base.detached = true
            self.base.failureHandler = nil
            if let pending = self.pending {
                self.pending = nil
                pending(nil, true, masqueError(.canceled, "流已取消"))
            }
            self.request.cancel()
        }
    }

    func setFailureHandler(_ handler: ((any Error) -> Void)?) {
        base.setFailureHandler(handler)
    }

    private func drain() {
        guard let completion = pending, pendingMax > 0 else { return }
        let available = rx.count - rxOffset
        if available > 0 {
            let take = min(available, pendingMax)
            let chunk: Data
            if rxOffset == 0 && take == available {
                chunk = rx
                rx.removeAll(keepingCapacity: true)
                rxOffset = 0
            } else {
                let start = rx.startIndex + rxOffset
                chunk = rx.subdata(in: start..<(start + take))
                rxOffset += take
                if rxOffset == rx.count {
                    rx.removeAll(keepingCapacity: true)
                    rxOffset = 0
                } else if rxOffset >= Self.compactThreshold && rxOffset * 2 >= rx.count {
                    rx.removeFirst(rxOffset)
                    rxOffset = 0
                }
            }
            pending = nil
            let eofNow = (rxOffset == rx.count) && eof
            completion(chunk, eofNow, nil)
            request.acknowledgeConsumed(take)
            return
        }
        if base.failed {
            pending = nil
            completion(nil, true, base.lastFailure
                ?? masqueError(.streamReset, "流已重置"))
            return
        }
        if eof {
            pending = nil
            completion(nil, true, nil)
        }
    }
}

// MARK: - UDP（CONNECT-UDP）

@objc(MQCoreUDPFlowImpl)
final class MQCoreUDPFlowImpl: NSObject, MQCoreUDPFlow, MASQUEFlow,
                              @unchecked Sendable {
    private static let compactThreshold = 65_536

    private let queue: DispatchQueue
    private let request: MASQUETransportRequest
    private let base: MASQUEFlowBase
    private var capsuleBuffer = Data()
    private var capsuleOffset: Int = 0
    private var pendingInbound: [(payload: Data, flowBytes: Int)] = []
    private var receiveHandler: ((Data) -> Void)?

    init(queue: DispatchQueue, request: MASQUETransportRequest) {
        self.queue = queue
        self.request = request
        self.base = MASQUEFlowBase(queue: queue, request: request)
        super.init()
    }

    func start() {}

    func receiveBody(_ data: Data) {
        queue.async {
            guard !data.isEmpty else { return }
            if self.capsuleOffset == self.capsuleBuffer.count {
                self.capsuleBuffer = data
                self.capsuleOffset = 0
            } else {
                self.capsuleBuffer.append(data)
            }
            self.processCapsules()
        }
    }

    func receiveDatagram(_ payload: Data) {
        queue.async { self.deliver(payload, flowBytes: 0) }
    }

    func receiveFinish() {
        queue.async {
            self.base.fail(masqueError(.connectionClosed,
                                        "CONNECT-UDP 流已关闭"))
        }
    }

    func fail(_ error: Error) {
        queue.async { self.base.fail(error) }
    }

    func sendPayload(_ payload: Data,
                     completion: @escaping @Sendable ((any Error)?) -> Void) {
        queue.async {
            guard !self.base.detached, !self.base.failed else {
                completion(self.base.lastFailure
                    ?? masqueError(.canceled, "流已关闭"))
                return
            }
            self.request.sendPayload(payload) { error in
                self.queue.async { completion(error) }
            }
        }
    }

    func setReceiveHandler(_ handler: ((Data) -> Void)?) {
        queue.async {
            self.receiveHandler = handler
            if !self.base.failed { self.deliverPending() }
        }
    }

    func setFailureHandler(_ handler: ((any Error) -> Void)?) {
        base.setFailureHandler(handler)
    }

    func cancel() {
        queue.async {
            guard !self.base.detached else { return }
            self.base.detached = true
            self.base.failureHandler = nil
            self.receiveHandler = nil
            self.pendingInbound.removeAll()
            self.request.cancel()
        }
    }

    private func deliver(_ payload: Data, flowBytes: Int) {
        if let receiveHandler {
            receiveHandler(payload)
            request.acknowledgeConsumed(flowBytes)
        } else if pendingInbound.count < 1024 {
            pendingInbound.append((payload, flowBytes))
        } else {
            base.fail(masqueError(.protocol, "CONNECT-UDP 接收缓冲超过上限"))
        }
    }

    private func deliverPending() {
        guard let receiveHandler else { return }
        let pending = pendingInbound
        pendingInbound.removeAll()
        for item in pending {
            receiveHandler(item.payload)
            request.acknowledgeConsumed(item.flowBytes)
        }
    }

    private func processCapsules() {
        var position = capsuleOffset
        while position < capsuleBuffer.count {
            guard let (type, afterType) =
                    MASQUEVarint.read(capsuleBuffer, at: position),
                  let (length, afterLength) =
                    MASQUEVarint.read(capsuleBuffer, at: afterType)
            else { break }
            let header = afterLength
            guard length <= 1 << 20 else {
                base.fail(masqueError(.protocol, "capsule 长度非法"))
                capsuleBuffer.removeAll()
                capsuleOffset = 0
                return
            }
            guard capsuleBuffer.count - header >= Int(length) else { break }
            let start = capsuleBuffer.startIndex + header
            let payload = capsuleBuffer.subdata(in: start..<(start + Int(length)))
            let rawLength = header - position + Int(length)
            position = header + Int(length)
            if type == MASQUECapsuleType.datagram.rawValue {
                deliver(payload, flowBytes: rawLength)
            } else {
                // 其它 capsule 类型按 RFC 9297 忽略；已消费的字节立即回补窗口。
                request.acknowledgeConsumed(rawLength)
            }
        }
        capsuleOffset = position
        if capsuleOffset == capsuleBuffer.count {
            capsuleBuffer.removeAll(keepingCapacity: true)
            capsuleOffset = 0
        } else if capsuleOffset >= Self.compactThreshold && capsuleOffset * 2 >= capsuleBuffer.count {
            capsuleBuffer.removeFirst(capsuleOffset)
            capsuleOffset = 0
        }
    }
}

// MARK: - CONNECT-IP

@objc(MQCoreIPFlowImpl)
final class MQCoreIPFlowImpl: NSObject, MQCoreIPFlow, MASQUEFlow,
                             @unchecked Sendable {
    private let queue: DispatchQueue
    private let request: MASQUETransportRequest
    private let base: MASQUEFlowBase
    private let packetLock = NSLock()
    private static let compactThreshold = 65_536
    private var fastClosedError: Error?
    private var fastPacketHandler: ((Data) -> Void)?
    private var capsuleBuffer = Data()
    private var capsuleOffset: Int = 0
    private var pendingPackets: [(packet: Data, flowBytes: Int)] = []
    private var packetHandler: ((Data) -> Void)?
    private var configurationHandler:
        (([String], [String], Bool, Bool) -> Void)?
    private var assignedAddresses: [String] = []
    private var advertisedRoutes: [String] = []
    private var addressAssignReceived = false
    private var routeAdvReceived = false
    private var configReceived = false

    init(queue: DispatchQueue, request: MASQUETransportRequest) {
        self.queue = queue
        self.request = request
        self.base = MASQUEFlowBase(queue: queue, request: request)
        super.init()
    }

    var maxPacketSize: UInt {
        if request.kind == .ip {
            if request.maxDatagramPayload > 0 {
                return UInt(request.maxDatagramPayload)
            }
            return request.transportKind == .h2 ? 1280 : 0
        }
        return 0
    }

    func start() {
        queue.async {
            // H2 CONNECT-IP（Cloudflare cf-connect-ip）不发送 ROUTE_ADVERTISEMENT capsule。
            guard self.request.transportKind != .h2 else { return }
            // mihomo 在 CONNECT-IP 建立后 AdvertiseRoute(0.0.0.0/0, ::/0)。
            let routes = MASQUEIPConfiguration.clientRouteAdvertisement()
            self.request.sendBody(masqueCapsuleFrame(
                type: MASQUECapsuleType.routeAdvertisement.rawValue,
                payload: routes)) { _ in }
        }
    }

    func receiveBody(_ data: Data) {
        queue.async {
            guard !data.isEmpty else { return }
            if self.capsuleOffset == self.capsuleBuffer.count {
                self.capsuleBuffer = data
                self.capsuleOffset = 0
            } else {
                self.capsuleBuffer.append(data)
            }
            self.processCapsules()
        }
    }

    func receiveDatagram(_ packet: Data) {
        // 零队列跳转 RX 快路径：packetHandler 已安装时直接在 QUIC 队列同步交付给 MASQUEEngine，
        // 避免每包多一次 masque.core queue.async 调度。
        packetLock.lock()
        let handler = fastPacketHandler
        let closed = fastClosedError != nil
        packetLock.unlock()
        if closed { return }
        if let handler {
            handler(packet)
            return
        }
        queue.async { self.deliverPacket(packet, flowBytes: 0) }
    }

    func receiveFinish() {
        let err = masqueError(.connectionClosed, "CONNECT-IP 流已关闭")
        packetLock.lock()
        if fastClosedError == nil { fastClosedError = err }
        packetLock.unlock()
        queue.async { self.base.fail(err) }
    }

    func fail(_ error: Error) {
        packetLock.lock()
        if fastClosedError == nil { fastClosedError = error }
        packetLock.unlock()
        queue.async { self.base.fail(error) }
    }

    func sendPacket(_ packet: Data,
                    completion: @escaping @Sendable ((any Error)?) -> Void) {
        // 零冗余跳 TX 快路径：直接在调用线程校验状态与递减 TTL/HopLimit，
        // 跳过 masque.core 串行队列往返，直接交给底层传输（QUIC 队列一次入队）。
        packetLock.lock()
        let closedErr = fastClosedError
        packetLock.unlock()
        if let closedErr {
            completion(closedErr)
            return
        }
        guard !packet.isEmpty else {
            completion(nil)
            return
        }
        if request.transportKind == .h3 && request.maxDatagramPayload == 0 {
            completion(masqueError(
                .protocol, "CONNECT-IP 未协商到 HTTP/3 datagram"))
            return
        }
        if request.maxDatagramPayload > 0,
           packet.count > request.maxDatagramPayload {
            completion(masqueError(
                .protocol,
                "IP 包 \(packet.count) 字节超过 QUIC DATAGRAM 上限"
                + " \(request.maxDatagramPayload)"))
            return
        }
        guard let forwarded = Self.decrementHopLimit(packet) else {
            completion(nil)
            return
        }
        request.sendPayload(forwarded, completion: completion)
    }

    func sendPackets(_ packets: [Data]) {
        guard !packets.isEmpty else { return }
        packetLock.lock()
        let closed = fastClosedError != nil
        packetLock.unlock()
        guard !closed else { return }
        if request.transportKind == .h3 && request.maxDatagramPayload == 0 {
            return
        }
        let limit = request.maxDatagramPayload
        var batch: [Data] = []
        batch.reserveCapacity(packets.count)
        for packet in packets {
            guard !packet.isEmpty else { continue }
            if limit > 0 && packet.count > limit { continue }
            if let forwarded = Self.decrementHopLimit(packet) {
                batch.append(forwarded)
            }
        }
        if !batch.isEmpty {
            request.sendPayloads(batch)
        }
    }

    /// RFC 9484 CONNECT-IP 转发：递减 IPv4 TTL / IPv6 HopLimit（<= 1 丢弃，IPv4 重算头校验和）。
    private static func decrementHopLimit(_ packet: Data) -> Data? {
        guard !packet.isEmpty else { return nil }
        let version = packet[packet.startIndex] >> 4
        if version == 4 && packet.count >= 20 {
            let ihl = Int(packet[packet.startIndex] & 0x0f) * 4
            guard ihl >= 20, ihl <= packet.count else { return packet }
            let ttl = packet[packet.startIndex + 8]
            guard ttl > 1 else { return nil }
            var out = packet
            out[out.startIndex + 8] = ttl - 1
            let oldSum = UInt32(out[out.startIndex + 10]) << 8 | UInt32(out[out.startIndex + 11])
            if oldSum == 0 {
                // 测试或上游构造的校验和为 0 的包：回退完整重算，保证输出校验和合法。
                out[out.startIndex + 10] = 0
                out[out.startIndex + 11] = 0
                var sum: UInt32 = 0
                for i in stride(from: 0, to: ihl, by: 2) {
                    let word = UInt32(out[out.startIndex + i]) << 8 | UInt32(out[out.startIndex + i + 1])
                    sum &+= word
                }
                while (sum >> 16) != 0 {
                    sum = (sum & 0xffff) + (sum >> 16)
                }
                let csum = ~UInt16(sum & 0xffff)
                out[out.startIndex + 10] = UInt8(csum >> 8)
                out[out.startIndex + 11] = UInt8(csum & 0xff)
            } else {
                // RFC 1624 增量校验和更新：TTL 减 1 等价于校验和反码加 0x0100。
                let sum = oldSum + 0x0100
                let folded = (sum & 0xffff) + (sum >> 16)
                let csum = UInt16(folded == 0xffff ? 0 : folded)
                out[out.startIndex + 10] = UInt8(csum >> 8)
                out[out.startIndex + 11] = UInt8(csum & 0xff)
            }
            return out
        } else if version == 6 && packet.count >= 40 {
            let hop = packet[packet.startIndex + 7]
            guard hop > 1 else { return nil }
            var out = packet
            out[out.startIndex + 7] = hop - 1
            return out
        }
        return packet
    }

    func setPacketHandler(_ handler: ((Data) -> Void)?) {
        queue.async {
            self.packetHandler = handler
            if !self.base.failed { self.deliverPendingPackets() }
            self.packetLock.lock()
            self.fastPacketHandler = self.base.detached ? nil : handler
            self.packetLock.unlock()
        }
    }

    func setConfigurationHandler(
        _ handler: (([String], [String], Bool, Bool) -> Void)?) {
        queue.async {
            self.configurationHandler = handler
            self.notifyConfiguration()
        }
    }

    func setFailureHandler(_ handler: ((any Error) -> Void)?) {
        base.setFailureHandler(handler)
    }

    func cancel() {
        packetLock.lock()
        if fastClosedError == nil {
            fastClosedError = masqueError(.canceled, "流已关闭")
        }
        fastPacketHandler = nil
        packetLock.unlock()
        queue.async {
            guard !self.base.detached else { return }
            self.base.detached = true
            self.base.failureHandler = nil
            self.packetHandler = nil
            self.configurationHandler = nil
            self.pendingPackets.removeAll()
            self.request.cancel()
        }
    }

    private func deliverPacket(_ packet: Data, flowBytes: Int) {
        if let packetHandler {
            packetHandler(packet)
            request.acknowledgeConsumed(flowBytes)
        } else if pendingPackets.count < 1024 {
            pendingPackets.append((packet, flowBytes))
        } else {
            base.fail(masqueError(.protocol, "CONNECT-IP 接收缓冲超过上限"))
        }
    }

    private func deliverPendingPackets() {
        guard let packetHandler else { return }
        let pending = pendingPackets
        pendingPackets.removeAll()
        for item in pending {
            packetHandler(item.packet)
            request.acknowledgeConsumed(item.flowBytes)
        }
    }

    private func notifyConfiguration() {
        guard let configurationHandler, configReceived else { return }
        configurationHandler(assignedAddresses, advertisedRoutes,
                             addressAssignReceived, routeAdvReceived)
    }

    private func processCapsules() {
        var position = capsuleOffset
        while position < capsuleBuffer.count {
            guard let (type, afterType) =
                    MASQUEVarint.read(capsuleBuffer, at: position),
                  let (length, afterLength) =
                    MASQUEVarint.read(capsuleBuffer, at: afterType)
            else { break }
            let header = afterLength
            guard length <= 1 << 20 else {
                base.fail(masqueError(.protocol, "capsule 长度非法"))
                capsuleBuffer.removeAll()
                capsuleOffset = 0
                return
            }
            guard capsuleBuffer.count - header >= Int(length) else { break }
            let start = capsuleBuffer.startIndex + header
            let payload = capsuleBuffer.subdata(in: start..<(start + Int(length)))
            let rawLength = header - position + Int(length)
            position = header + Int(length)
            switch type {
            case MASQUECapsuleType.datagram.rawValue:
                // HTTP/2 CONNECT-IP（cf-connect-ip）：IP 包走 capsule。
                deliverPacket(payload, flowBytes: rawLength)
            case MASQUECapsuleType.addressAssign.rawValue:
                do {
                    assignedAddresses = try MASQUEIPConfiguration
                        .parseAddressAssign(payload)
                    addressAssignReceived = true
                    configReceived = true
                    notifyConfiguration()
                    request.acknowledgeConsumed(rawLength)
                } catch {
                    base.fail(error)
                    capsuleBuffer.removeAll()
                    capsuleOffset = 0
                    return
                }
            case MASQUECapsuleType.routeAdvertisement.rawValue:
                do {
                    advertisedRoutes = try MASQUEIPConfiguration
                        .parseRouteAdvertisement(payload)
                    routeAdvReceived = true
                    configReceived = true
                    notifyConfiguration()
                    request.acknowledgeConsumed(rawLength)
                } catch {
                    base.fail(error)
                    capsuleBuffer.removeAll()
                    capsuleOffset = 0
                    return
                }
            default:
                request.acknowledgeConsumed(rawLength)
            }
        }
        capsuleOffset = position
        if capsuleOffset == capsuleBuffer.count {
            capsuleBuffer.removeAll(keepingCapacity: true)
            capsuleOffset = 0
        } else if capsuleOffset >= Self.compactThreshold && capsuleOffset * 2 >= capsuleBuffer.count {
            capsuleBuffer.removeFirst(capsuleOffset)
            capsuleOffset = 0
        }
    }
}
