import Foundation
import FlameShared
import Security

/// mihomo Mekya 传输（本轮只接 VMess 的 `network: mekya`）。
///
/// # 协议依据（逐项对照上游源码，wire 必须一致）
///
/// mihomo v1.19.34 的 Mekya **不是** 独立 UDP 协议，而是「mKCP over HTTP 会话」：
///
/// - `transport/mekya/bundle.go`：packet bundle = 大端 u16 长度 + payload；
///   一次 HTTP 请求体/响应体就是一串首尾相接的 bundle。
/// - `transport/mekya/client.go`（`newSession` / `runOnce` / `writePacket` /
///   `roundTrip`）：一条 Mekya 会话 = 16 字节随机 session ID（请求头
///   `X-Session-ID: base64url 无填充`）+ 连续的 HTTPS `POST`。每个 POST 的请求体
///   是一批 bundle（客户端 → 服务端），响应体是服务端写回的 bundle 流；
///   客户端按 `polling-interval-initial` 空轮询、按 `max-write-delay` 聚合、
///   按 `max-request-size` 截断请求体。
/// - `transport/mekya/server.go`（`ServeHTTP` / `ingest` / `writeResponse`）：
///   同一个 session ID 的多个并发 POST 归并到一个 session；每个响应在
///   `max-write-duration-ms` 或 `max-write-size` 到达后结束，客户端随后补新请求。
/// - `transport/mkcp/{segment,packet,header,auth,config,conn}.go`：bundle 里承载的
///   就是 mKCP 段（与 `network: kcp` 完全同一套段格式 / ACK / RTO / seed 混淆 /
///   header 伪装），Mekya 只是把 mKCP 的 `net.PacketConn` 换成「HTTP 会话的
///   bundle 流」。所以本文件复用 MKCP.swift 的 `MKCPSegmentCodec` /
///   `MKCPSecurity` / `MKCPOptions` / `MKCPHeaderMode`，只重写传输层与连接调度。
/// - `adapter/outbound/vmess.go`（`MekyaOptions.Build` / `case "mekya"`）：
///   `url` 缺省 `https://server:port`；`normalizeURL` 要求 scheme 必须是 https；
///   TLS 用 vmess outbound 自己的 `tls` / `servername` / `skip-cert-verify` 参数，
///   默认 ALPN 为 `h2,http/1.1`。
/// - `listener/sing_vmess/server.go`：服务端 `mekya-config.enable` 时把 listener
///   包成 TLS → `mekya.Listen`，TLS ALPN 同时开 `h2` 与 `http/1.1`。
///
/// # 原生实现的传输选择
///
/// 上游用 Go 的 `net/http`（支持 h2c 与任意 net.Conn 上的 h2）。原生实现用
/// 系统 `URLSession`：HTTPS + ALPN 由系统协商（h2 优先），并发 POST 复用到同一条
/// HTTP/2 连接，响应体按 DATA 帧增量回调——正好是 Mekya 需要的「多请求并发 +
/// 流式响应」。因此：
/// - **只支持 `tls: true`**（URL scheme 也必须是 https，与上游一致）。
///   明文 mekya（h2c）需要自写 HTTP/2 栈，本轮明确拒绝，不静默降级。
/// - REALITY / ShadowTLS / Restls / JLS / TLSMirror / ECH / mTLS / pinning 这些
///   需要自写 TLS 的安全模式都明确拒绝：URLSession 不接受自建 TLS 流。
/// - `url` 的 host:port 必须与节点的 `server:port` 一致：上游的 dial 目标取自
///   `server:port`、URL 只用于 `:authority`/Host 头，两者可以不同；URLSession 的
///   连接目标就是 URL 的 host，因此不一致时无法表达，明确拒绝。
///
/// # 参数默认值
///
/// mihomo 的 `mekya.Config` 没有内建默认值，Go 零值语义里
/// `polling-interval-initial: 0` 是忙轮询（每次循环立刻发空请求）、
/// `max-write-duration-ms: 0` 让服务端响应立即结束，实际部署必须显式配置。
/// 原生实现按 mihomo 官方 `docs/config.yaml` 的示例值取缺省
/// （`max-write-delay=80`、`max-request-size=96000`、`polling-interval-initial=200`），
/// 显式写 0 时：`max-write-delay`/`max-request-size` 按上游零值语义生效（立即
/// 发送 / 不限长），`polling-interval-initial` 明确拒绝（忙轮询会打爆
/// 本地与服务端）。KCP 子参数零值仍按 `transport/mkcp` 的包内默认值
/// （MTU 1350 / TTI 50ms / uplink 5MB/s / downlink 20MB/s / 2MB 缓冲）。
enum Mekya {
    /// vmess `network` 字段的唯一取值（mihomo 只认 `mekya`）。
    static let networkName = "mekya"

    static func isMekyaNetwork(_ network: String) -> Bool {
        network.lowercased() == networkName
    }

    static func open(server: String, port: UInt16, options: MekyaOptions,
                     tls: ProxyTLS, queue: DispatchQueue,
                     completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        let connection = MekyaConnection(server: server, port: port,
                                         options: options, tls: tls, queue: queue)
        let stream = MekyaStream(connection: connection, kcp: options.kcp, queue: queue)
        connection.onPayload = { [weak stream] payload in stream?.ingest(payload) }
        connection.onFailure = { [weak stream] error in stream?.connectionFailed(error) }
        connection.onWritable = { [weak stream] in stream?.pumpWrites() }
        connection.onReadStateChanged = { [weak stream] in
            stream?.connectionReadStateChanged()
        }
        connection.start { error in
            if let error {
                completion(.failure(error))
            } else {
                completion(.success(stream))
            }
        }
    }
}

// MARK: - 错误

enum MekyaError: LocalizedError {
    /// 传输层/协议层失败（HTTP 状态、TLS、连接断开、对端不符合 mekya）。
    case transport(String)
    /// 流已关闭（取消/半关闭之后的写）。
    case closed(String)

    var errorDescription: String? {
        switch self {
        case .transport(let message): return message
        case .closed(let message): return message
        }
    }
}

/// `mekya-opts` 参数解析失败原因（可读文本直接带给注册/建连日志）。
struct MekyaConfigError: Error, LocalizedError, Equatable {
    let message: String
    init(_ message: String) { self.message = message }
    var errorDescription: String? { message }
}

// MARK: - 参数

/// `mekya-opts`（mihomo `adapter/outbound/vmess.go` 的 `MekyaOptions`）。
///
/// 字段语义：
/// - `url`：POST 目标，缺省 `https://server:port`；scheme 必须 https，host/port
///   必须与节点 `server:port` 一致（见文件头说明）。
/// - `h2-pool-size`：上游是「h2 连接池大小」。原生实现由 URLSession 管理连接
///   复用，无法按连接数切池；该字段只做参数校验，不改变行为（纯本地优化参数，
///   不影响 wire）。
/// - `max-write-delay`：首包后最多再聚合多少毫秒（0 = 立即发）。
/// - `max-request-size`：单个 POST 请求体上限字节（0 = 不限）。
/// - `polling-interval-initial`：空闲时补空请求的间隔毫秒，必须 ≥1。
/// - `max-write-size` / `max-write-duration-ms` / `max-simultaneous-write-connection`
///   / `packet-writing-buffer`：**服务端**参数。mihomo 的客户端虽然把它们解析进
///   Config，但客户端代码从不使用；这里同样只校验不消费，保持与上游一致。
/// - `kcp`：嵌套的 mKCP 参数（`mekya-opts.kcp.*`，ProfileYAML 会拍平成
///   `kcp.mtu` 这类键）。
struct MekyaOptions: Sendable, Equatable {
    var url = ""
    var h2PoolSize = 0
    var maxWriteDelay = 80
    var maxRequestSize = 96000
    var pollingIntervalInitial = 200
    var maxWriteSize = 0
    var maxWriteDurationMs = 0
    var maxSimultaneousWriteConnection = 0
    var packetWritingBuffer = 0
    var kcp = MKCPOptions()

    /// 从 `mekya-opts` map 解析。失败时返回可读原因，不做静默降级。
    ///
    /// `server`/`port` 用来补 URL 缺省值并校验 URL 与拨号目标一致。
    static func parse(maps: [String: [String: String]],
                      server: String, port: UInt16)
        -> Result<MekyaOptions, MekyaConfigError> {
        var options = MekyaOptions()
        let opts = maps["mekya-opts"] ?? [:]

        let knownKeys: Set<String> = [
            "url", "h2-pool-size", "max-write-delay", "max-request-size",
            "polling-interval-initial", "max-write-size", "max-write-duration-ms",
            "max-simultaneous-write-connection", "packet-writing-buffer",
        ]
        let kcpKeys: Set<String> = [
            "mtu", "tti", "uplink-capacity", "downlink-capacity", "congestion",
            "write-buffer", "read-buffer", "seed", "header",
        ]
        var kcpMap: [String: String] = [:]
        for (key, value) in opts {
            if key.hasPrefix("kcp.") {
                let sub = String(key.dropFirst("kcp.".count))
                guard kcpKeys.contains(sub) else {
                    return .failure(MekyaConfigError(
                        "mekya-opts.kcp 不支持字段「\(sub)」；支持："
                            + kcpKeys.sorted().joined(separator: "/")))
                }
                kcpMap[sub] = value
            } else if knownKeys.contains(key) {
                continue
            } else {
                return .failure(MekyaConfigError(
                    "mekya-opts 不支持字段「\(key)」；支持："
                        + knownKeys.sorted().joined(separator: "/")
                        + " 与 kcp.<mKCP 参数>"))
            }
        }

        // KCP 子参数沿用 mKCP 的同一套校验（mtu 576...1500、tti 1...1000、
        // write-buffer >= mtu 等），避免两处规则漂移。
        switch MKCPOptions.parse(config: [:], maps: ["mkcp-opts": kcpMap]) {
        case .failure(let error):
            return .failure(MekyaConfigError("mekya-opts.kcp 参数无效：\(error.message)"))
        case .success(let kcp):
            options.kcp = kcp
        }

        func parseInt(_ key: String, min: Int) -> Result<Int, MekyaConfigError> {
            let text = (opts[key] ?? "").trimmingCharacters(in: .whitespaces)
            guard !text.isEmpty else { return .success(Int.min) }  // 未配置
            guard let value = Int(text) else {
                return .failure(MekyaConfigError("mekya-opts.\(key)=「\(text)」不是整数"))
            }
            guard value >= min else {
                return .failure(MekyaConfigError(
                    "mekya-opts.\(key)=\(value) 不能小于 \(min)"))
            }
            return .success(value)
        }

        func apply(_ key: String, min: Int, to target: inout Int) -> MekyaConfigError? {
            switch parseInt(key, min: min) {
            case .failure(let error): return error
            case .success(let value):
                if value != Int.min { target = value }
                return nil
            }
        }

        if let error = apply("h2-pool-size", min: 0, to: &options.h2PoolSize) {
            return .failure(error)
        }
        if let error = apply("max-write-delay", min: 0, to: &options.maxWriteDelay) {
            return .failure(error)
        }
        if let error = apply("max-request-size", min: 0, to: &options.maxRequestSize) {
            return .failure(error)
        }
        if let error = apply("polling-interval-initial", min: 1,
                             to: &options.pollingIntervalInitial) {
            return .failure(error)
        }
        if let error = apply("max-write-size", min: 0, to: &options.maxWriteSize) {
            return .failure(error)
        }
        if let error = apply("max-write-duration-ms", min: 0,
                             to: &options.maxWriteDurationMs) {
            return .failure(error)
        }
        if let error = apply("max-simultaneous-write-connection", min: 0,
                             to: &options.maxSimultaneousWriteConnection) {
            return .failure(error)
        }
        if let error = apply("packet-writing-buffer", min: 0,
                             to: &options.packetWritingBuffer) {
            return .failure(error)
        }

        // url：缺省 `https://server:port`，与 mihomo outbound 一致；scheme 必须
        // https（上游 normalizeURL 的要求），host/port 必须与拨号目标一致。
        var urlText = (opts["url"] ?? "").trimmingCharacters(in: .whitespaces)
        if urlText.isEmpty { urlText = "https://\(hostPort(server: server, port: port))" }
        guard var components = URLComponents(string: urlText) else {
            return .failure(MekyaConfigError("mekya-opts.url=「\(urlText)」不是合法 URL"))
        }
        guard components.scheme?.lowercased() == "https" else {
            return .failure(MekyaConfigError(
                "mekya-opts.url 必须是 https（mihomo 的 mekya 客户端也要求 https）：\(urlText)"))
        }
        guard let urlHost = components.host, !urlHost.isEmpty else {
            return .failure(MekyaConfigError("mekya-opts.url 缺少 host：\(urlText)"))
        }
        guard urlHost.lowercased() == normalizedHost(server),
              (components.port ?? 443) == Int(port) else {
            return .failure(MekyaConfigError(
                "mekya-opts.url 的 host:port 必须是节点 server:port（\(server):\(port)）；"
                    + "原生实现用 URLSession 连接 URL 的 host，无法像上游那样分离"
                    + "拨号目标与 :authority。收到 \(urlHost):\(components.port ?? 443)"))
        }
        if components.path.isEmpty { components.path = "/" }
        options.url = components.string ?? urlText
        return .success(options)
    }

    private static func hostPort(server: String, port: UInt16) -> String {
        if server.contains(":") && !server.hasPrefix("[") { return "[\(server)]:\(port)" }
        return "\(server):\(port)"
    }

    private static func normalizedHost(_ server: String) -> String {
        var host = server.lowercased()
        if host.hasPrefix("[") && host.hasSuffix("]") {
            host = String(host.dropFirst().dropLast())
        }
        return host
    }
}

// MARK: - packet bundle

/// `transport/mekya/bundle.go`：bundle = 大端 u16 长度 + payload。
enum MekyaBundle {
    static let overhead = 2

    static func append(_ packet: Data, to body: inout Data) {
        mkcpAppendU16BE(&body, UInt16(packet.count))
        body.append(packet)
    }
}

// MARK: - header 伪装

/// mKCP 的 header 伪装写入（`transport/mkcp/header.go`）。与 MKCP.swift 里
/// 的实现同一套字节；这里只支持 none/srtp，其余类型在参数解析阶段拒绝。
private struct MekyaHeaderWriter {
    let mode: MKCPHeaderMode
    private var sequence: UInt16

    init(mode: MKCPHeaderMode) {
        self.mode = mode
        self.sequence = UInt16.random(in: 0...UInt16.max)
    }

    mutating func serialize() -> Data {
        switch mode {
        case .none:
            return Data()
        case .srtp:
            sequence &+= 1
            var out = Data(capacity: 4)
            mkcpAppendU16BE(&out, 0xb5e8)
            mkcpAppendU16BE(&out, sequence)
            return out
        }
    }
}

// MARK: - KCP 连接（ARQ 状态机 + Mekya 传输）

/// 一条 Mekya 会话的 mKCP 连接。
///
/// 段格式/窗口/RTO/关闭状态机与 MKCP.swift 的 `MKCPConnection` 逐项一致
/// （同一套 `transport/mkcp` wire），差别只在「一个段怎么发出去」：这里把
/// `header 伪装 + seed 混淆` 后的包交给 `MekyaHTTPSession`，由它按 Mekya 的
/// 请求体/响应体 bundle 流收发。
///
/// 所有状态都在 `queue` 上串行访问；对外回调也在 `queue` 上。
final class MekyaConnection: @unchecked Sendable {
    private enum State: Int32 {
        case active = 0
        case readyToClose = 1
        case peerClosed = 2
        case terminating = 3
        case peerTerminating = 4
        case terminated = 5
    }

    private struct AckItem {
        var number: UInt32
        var timestamp: UInt32
        var nextFlush: UInt32
    }

    /// 传输层就绪超时：Mekya 的「连接」就是 HTTP 会话，第一个 POST 拿到 200
    /// 才能说明 TLS/URL/HTTP 层都通了。超时给明确错误，不让上层挂死。
    private static let startTimeout: TimeInterval = 6
    /// 首个入站 bundle 超时：HTTP 200 只证明 HTTP 层通，seed/header 不匹配时
    /// 服务端 mKCP 解不开段、不会回 ACK。这里用首包超时把「对端是 mekya 但
    /// 参数不一致」变成明确失败。
    private static let firstInboundTimeoutMs: UInt32 = 10_000

    private let options: MKCPOptions
    private let security: MKCPSecurity
    private let transport: MekyaHTTPSession
    private let queue: DispatchQueue
    private let conv: UInt16
    private let address: String

    private var timer: DispatchSourceTimer?
    private var startTimer: DispatchSourceTimer?
    private var started = false
    private var transportReady = false
    private var finished = false
    private var startCompletion: ((Error?) -> Void)?
    private var headerWriter: MekyaHeaderWriter

    private let createdMs: UInt32 = MekyaConnection.nowMs()

    // 对端可观察状态
    var onPayload: ((Data) -> Void)?
    var onFailure: ((Error) -> Void)?
    var onWritable: (() -> Void)?
    var onReadStateChanged: (() -> Void)?

    // 状态机
    private var state: State = .active
    private var stateBegin: UInt32 = 0
    private var lastIncoming: UInt32 = 0
    private var lastPing: UInt32 = 0

    // RTT
    private var rto: UInt32 = 100
    private var srtt: UInt32 = 0
    private var rttVariation: UInt32 = 0
    private var minRTT: UInt32
    private var rtoUpdated: UInt32 = 0

    // 接收侧
    private var receiveCache: [UInt32: Data] = [:]
    private var receiveNext: UInt32 = 0
    private var ackList: [AckItem] = []
    private var ackDirty = false

    // 发送侧
    private var sendWindow: [MKCPDataSegment] = []
    private var sendNext: UInt32 = 0
    private var firstUnacked: UInt32 = 0
    private var remoteReceiveNext: UInt32 = 32
    private var totalInFlightSize: UInt32 = 0
    private var controlWindow: UInt32 = 0
    private var firstUnackedUpdated = false

    // 首包存活探测
    private var firstDataSentAt: UInt32 = 0
    private var receivedAnyInbound = false

    init(server: String, port: UInt16, options: MekyaOptions,
         tls: ProxyTLS, queue: DispatchQueue) {
        self.options = options.kcp
        self.security = MKCPSecurity(seed: options.kcp.seed)
        self.queue = queue
        self.address = "\(server):\(port)"
        self.minRTT = UInt32(options.kcp.tti)
        self.controlWindow = UInt32(options.kcp.sendingInFlightSize)
        self.headerWriter = MekyaHeaderWriter(mode: options.kcp.header)
        var conv = UInt16.random(in: 0...UInt16.max)
        if conv == 0 { conv = 1 }
        self.conv = conv
        self.transport = MekyaHTTPSession(urlText: options.url, options: options,
                                          tls: tls, queue: queue)
    }

    private static func nowMs() -> UInt32 {
        UInt32(truncatingIfNeeded: DispatchTime.now().uptimeNanoseconds / 1_000_000)
    }

    private func elapsed() -> UInt32 {
        MekyaConnection.nowMs() &- createdMs
    }

    // MARK: 建立

    /// 启动传输层并立刻就绪，让首条 mKCP 包马上发出（不再发空 POST 死等 HTTP 200，
    /// 避免对接 max-write-duration-ms >= 6000 的 mihomo 服务端必超时）。
    func start(completion: @escaping (Error?) -> Void) {
        queue.async { [self] in
            guard !started else { return }
            started = true
            startCompletion = completion
            transport.onPacket = { [weak self] packet in
                guard let self else { return }
                self.queue.async { self.input(packet: packet) }
            }
            transport.onFailure = { [weak self] error in
                guard let self else { return }
                self.queue.async { self.fail(error) }
            }
            transport.onReady = { [weak self] in
                guard let self else { return }
                self.queue.async { self.transportDidBecomeReady() }
            }
            transport.start()
            transportDidBecomeReady()
        }
    }

    private func transportDidBecomeReady() {
        guard !transportReady, !finished else { return }
        transportReady = true
        startTimer?.cancel()
        startTimer = nil
        finishStart(nil)
        let source = DispatchSource.makeTimerSource(queue: queue)
        source.schedule(deadline: .now(), repeating: .milliseconds(options.tti),
                        leeway: .milliseconds(1))
        source.setEventHandler { [weak self] in self?.flush() }
        source.resume()
        timer = source
    }

    private func finishStart(_ error: Error?) {
        guard let callback = startCompletion else { return }
        startCompletion = nil
        callback(error)
    }

    // MARK: 对外写

    /// 把一段明文排进发送窗口。返回 false 表示窗口满（调用方稍后重试；
    /// `onWritable` 会在窗口腾出时回调）。数据必须按调用顺序发送。
    func push(_ data: Data) -> Bool {
        guard state == .active else { return false }
        guard sendWindow.count <= options.sendingBufferSize else { return false }
        guard !data.isEmpty else { return true }
        var segment = MKCPDataSegment()
        segment.conv = conv
        segment.number = sendNext
        segment.payload = data
        sendNext &+= 1
        sendWindow.append(segment)
        firstUnackedUpdated = true
        flush()
        return true
    }

    var isClosed: Bool {
        state != .active || finished
    }

    /// 关闭写侧：进入 ReadyToClose，把剩余数据带着 Close 标记发完，之后按
    /// 状态机发 terminate。读侧仍可取出已缓存的数据。
    func closeWrite() {
        guard state == .active else { return }
        setState(.readyToClose)
        flush()
    }

    /// 立刻销毁（cancel 路径）：不走协议关闭握手，直接取消 HTTP 会话。
    func cancel() {
        guard !finished else { return }
        finished = true
        timer?.cancel()
        timer = nil
        startTimer?.cancel()
        startTimer = nil
        transport.cancel()
        state = .terminated
        signalRead()
        signalWrite()
        finishStart(nil)
    }

    // MARK: 输入

    private func input(packet: Data) {
        guard !finished else { return }
        let headerSize = options.header.size
        guard packet.count > headerSize else { return }
        let cipher = headerSize > 0
            ? Data(packet[(packet.startIndex + headerSize)..<packet.endIndex])
            : packet
        guard let plain = try? security.open(cipher), !plain.isEmpty else { return }
        let segments = MKCPSegmentCodec.parse([UInt8](plain))
        guard !segments.isEmpty else { return }
        input(segments)
    }

    private func input(_ segments: [MKCPSegment]) {
        guard !finished else { return }
        let current = elapsed()
        lastIncoming = current
        receivedAnyInbound = true

        var terminateNow = false
        for segment in segments {
            switch segment {
            case .data(let seg):
                guard seg.conv == conv else { continue }
                handleOption(seg.option)
                processSendingNext(seg.sendingNext)
                let index = seg.number &- receiveNext
                if index < UInt32(options.receivingInFlightSize) {
                    if let existingIdx = ackList.firstIndex(where: { $0.number == seg.number }) {
                        ackList[existingIdx].timestamp = seg.timestamp
                        ackList[existingIdx].nextFlush = 0
                    } else if ackList.count < max(options.receivingInFlightSize, 256) {
                        ackList.append(AckItem(number: seg.number,
                                               timestamp: seg.timestamp, nextFlush: 0))
                    }
                    ackDirty = true
                    if receiveCache[seg.number] == nil {
                        receiveCache[seg.number] = seg.payload
                    }
                }
                deliver()
            case .ack(let seg):
                guard seg.conv == conv else { continue }
                handleOption(seg.option)
                if seg.receivingWindow > remoteReceiveNext {
                    remoteReceiveNext = seg.receivingWindow
                }
                processReceivingNext(seg.receivingNext)
                if !seg.numberList.isEmpty {
                    var maxAck: UInt32 = 0
                    var maxAckRemoved = false
                    for number in seg.numberList {
                        let removed = processAck(number)
                        if maxAck < number {
                            maxAck = number
                            maxAckRemoved = removed
                        }
                    }
                    if maxAckRemoved {
                        handleFastAck(maxAck)
                        if current &- seg.timestamp < 10_000 {
                            updateRTT(current &- seg.timestamp, current: current)
                        }
                    }
                }
            case .cmd(let seg):
                guard seg.conv == conv else { continue }
                handleOption(seg.option)
                if seg.command == .terminate {
                    switch state {
                    case .active, .peerClosed:
                        setState(.peerTerminating)
                    case .readyToClose:
                        setState(.terminating)
                    case .terminating:
                        setState(.terminated)
                        terminateNow = true
                    default:
                        break
                    }
                }
                if seg.option == mKCPOptionClose || seg.command == .terminate {
                    signalRead()
                    signalWrite()
                }
                processReceivingNext(seg.receivingNext)
                processSendingNext(seg.sendingNext)
                updatePeerRTO(seg.peerRTO, current: current)
            }
        }
        if terminateNow {
            terminate()
        } else {
            flush()
        }
    }

    private func handleOption(_ option: UInt8) {
        guard option & mKCPOptionClose == mKCPOptionClose else { return }
        switch state {
        case .readyToClose: setState(.terminating)
        case .active: setState(.peerClosed)
        default: break
        }
    }

    private func deliver() {
        while let payload = receiveCache[receiveNext] {
            receiveCache.removeValue(forKey: receiveNext)
            receiveNext &+= 1
            onPayload?(payload)
        }
    }

    // MARK: 窗口

    private func processSendingNext(_ next: UInt32) {
        guard !ackList.isEmpty else { return }
        var kept: [AckItem] = []
        kept.reserveCapacity(ackList.count)
        var changed = false
        for item in ackList {
            if item.number >= next {
                kept.append(item)
            } else {
                changed = true
            }
        }
        ackList = kept
        if changed { ackDirty = true }
    }

    private func processReceivingNext(_ next: UInt32) {
        var changed = false
        var kept: [MKCPDataSegment] = []
        kept.reserveCapacity(sendWindow.count)
        for segment in sendWindow {
            if segment.number < next {
                changed = true
                continue
            }
            kept.append(segment)
        }
        sendWindow = kept
        findFirstUnacked()
        if changed { signalWrite() }
    }

    private func processAck(_ number: UInt32) -> Bool {
        if number &- firstUnacked > 0x7fff_ffff || number &- sendNext < 0x7fff_ffff {
            return false
        }
        guard let index = sendWindow.firstIndex(where: { $0.number == number }) else {
            return false
        }
        if totalInFlightSize > 0 { totalInFlightSize -= 1 }
        sendWindow.remove(at: index)
        findFirstUnacked()
        signalWrite()
        return true
    }

    private func handleFastAck(_ number: UInt32) {
        guard !sendWindow.isEmpty else { return }
        let reduction = rto / 3
        guard reduction > 0 else { return }
        for index in sendWindow.indices {
            let segmentNumber = sendWindow[index].number
            if number == segmentNumber || number &- segmentNumber > 0x7fff_ffff {
                return
            }
            if sendWindow[index].transmit > 0, sendWindow[index].timeout > reduction {
                sendWindow[index].timeout -= reduction
            }
        }
    }

    private func findFirstUnacked() {
        let first = firstUnacked
        if let head = sendWindow.first {
            firstUnacked = head.number
        } else {
            firstUnacked = sendNext
        }
        if first != firstUnacked { firstUnackedUpdated = true }
    }

    // MARK: 刷新

    private func flush() {
        guard !finished else { return }
        let current = elapsed()

        if state == .active && current &- lastIncoming >= 30_000 {
            closeWrite()
        }
        if state == .readyToClose && sendWindow.isEmpty {
            setState(.terminating)
        }
        if state == .terminating {
            sendPing(current: current, command: .terminate)
            if current &- stateBegin > 8_000 {
                setState(.terminated)
                terminate()
            }
            return
        }
        if state == .peerTerminating && current &- stateBegin > 4_000 {
            setState(.terminating)
        }
        if state == .readyToClose && current &- stateBegin > 15_000 {
            setState(.terminating)
        }

        flushAcks(current: current)
        flushSend(current: current)

        if firstDataSentAt != 0, !receivedAnyInbound,
           current &- firstDataSentAt > Self.firstInboundTimeoutMs {
            fail(MekyaError.transport(
                "mekya 对端无响应：已发送首个 KCP 数据段，但 "
                    + "\(Self.firstInboundTimeoutMs / 1000) 秒内没有任何入站 bundle"
                    + "（mekya-opts.kcp.seed/header 与服务端不一致，或"
                    + " \(address) 不是 mihomo mekya 服务端）"))
            return
        }

        if current &- lastPing >= 3_000 {
            sendPing(current: current, command: .ping)
        }
    }

    private func flushAcks(current: UInt32) {
        guard !ackList.isEmpty else { return }
        var candidates: [UInt32] = []
        candidates.reserveCapacity(128)

        var ack = newAckSegment()
        var index = 0
        while index < ackList.count {
            var item = ackList[index]
            if item.nextFlush > current {
                if candidates.count < 128 { candidates.append(item.number) }
                index += 1
                continue
            }
            ack.numberList.append(item.number)
            if item.timestamp &- ack.timestamp < 0x7fff_ffff {
                ack.timestamp = item.timestamp
            }
            var timeout = rto / 2
            if timeout < 20 { timeout = 20 }
            item.nextFlush = current &+ timeout
            ackList[index] = item

            if ack.numberList.count == 128 {
                sendSegment(.ack(ack))
                ack = newAckSegment()
                ackDirty = false
            }
            index += 1
        }
        if ackDirty || !ack.numberList.isEmpty {
            for number in candidates {
                if ack.numberList.count == 128 { break }
                ack.numberList.append(number)
            }
            sendSegment(.ack(ack))
            ackDirty = false
        }
    }

    private func flushSend(current: UInt32) {
        guard !sendWindow.isEmpty else {
            if firstUnackedUpdated {
                firstUnackedUpdated = false
                sendPing(current: current, command: .ping)
            }
            return
        }

        var cwnd = UInt32(options.sendingInFlightSize)
        let remoteWindow = remoteReceiveNext &- firstUnacked
        if cwnd > remoteWindow { cwnd = remoteWindow }
        if options.congestion, cwnd > controlWindow { cwnd = controlWindow }
        cwnd &*= 20

        var lost: UInt32 = 0
        var inFlight: UInt32 = 0
        var index = 0
        while index < sendWindow.count {
            var segment = sendWindow[index]
            if current &- segment.timeout >= 0x7fff_ffff {
                index += 1
                continue
            }
            if segment.transmit == 0 {
                totalInFlightSize &+= 1
            } else {
                lost &+= 1
            }
            segment.conv = conv
            segment.timestamp = current
            segment.sendingNext = firstUnacked
            segment.option = state == .readyToClose ? mKCPOptionClose : 0
            segment.transmit &+= 1
            var timeout = rto
            if timeout < UInt32(options.tti) { timeout = UInt32(options.tti) }
            segment.timeout = current &+ timeout
            sendWindow[index] = segment
            sendSegment(.data(segment))
            if firstDataSentAt == 0 { firstDataSentAt = current }
            inFlight &+= 1
            index += 1
            if inFlight >= cwnd { break }
        }

        if options.congestion, inFlight > 0, totalInFlightSize != 0 {
            let rate = lost &* 100 / totalInFlightSize
            onPacketLoss(rate)
        }
        firstUnackedUpdated = false
    }

    private func newAckSegment() -> MKCPAckSegment {
        var ack = MKCPAckSegment()
        ack.conv = conv
        ack.receivingNext = receiveNext
        ack.receivingWindow = receiveNext &+ UInt32(options.receivingInFlightSize)
        if state == .readyToClose { ack.option = mKCPOptionClose }
        return ack
    }

    private func sendPing(current: UInt32, command: MKCPCommand) {
        var segment = MKCPCmdSegment()
        segment.conv = conv
        segment.command = command
        segment.receivingNext = receiveNext
        segment.sendingNext = firstUnacked
        segment.peerRTO = rto
        if state == .readyToClose { segment.option = mKCPOptionClose }
        lastPing = current
        sendSegment(.cmd(segment))
    }

    private func sendSegment(_ segment: MKCPSegment) {
        let seralized: Data
        switch segment {
        case .data(let data): seralized = data.serialize()
        case .ack(let ack): seralized = ack.serialize()
        case .cmd(let cmd): seralized = cmd.serialize()
        }
        var packet = headerWriter.serialize()
        do {
            packet.append(try security.seal(seralized))
        } catch {
            fail(MekyaError.transport("mekya 发包混淆失败：\(error.localizedDescription)"))
            return
        }
        transport.send(packet)
    }

    // MARK: RTT / 拥塞

    private func updateRTT(_ rtt: UInt32, current: UInt32) {
        guard rtt <= 0x7fff_ffff else { return }
        if srtt == 0 {
            srtt = rtt
            rttVariation = rtt / 2
        } else {
            var delta = rtt &- srtt
            if srtt > rtt { delta = srtt &- rtt }
            rttVariation = (3 &* rttVariation &+ delta) / 4
            srtt = (7 &* srtt &+ rtt) / 8
            if srtt < minRTT { srtt = minRTT }
        }
        var value: UInt32
        if minRTT < 4 &* rttVariation {
            value = srtt &+ 4 &* rttVariation
        } else {
            value = srtt &+ rttVariation
        }
        if value > 10_000 { value = 10_000 }
        rto = value &* 5 / 4
        rtoUpdated = current
    }

    private func updatePeerRTO(_ peerRTO: UInt32, current: UInt32) {
        guard peerRTO != 0, current &- rtoUpdated >= 3_000 else { return }
        rtoUpdated = current
        rto = peerRTO
    }

    private func onPacketLoss(_ lossRate: UInt32) {
        guard rto != 0 else { return }
        if lossRate >= 15 {
            controlWindow = 3 &* controlWindow / 4
        } else if lossRate <= 5 {
            controlWindow = controlWindow &+ controlWindow / 4
        }
        if controlWindow < 16 { controlWindow = 16 }
        let maximum = 2 &* UInt32(options.sendingInFlightSize)
        if controlWindow > maximum { controlWindow = maximum }
    }

    // MARK: 状态 / 失败

    private func setState(_ newState: State) {
        guard state != newState else { return }
        state = newState
        stateBegin = elapsed()
        switch newState {
        case .readyToClose:
            signalRead()
            signalWrite()
        case .peerClosed:
            sendWindow.removeAll()
            signalWrite()
        case .terminating, .peerTerminating:
            sendWindow.removeAll()
            signalRead()
            signalWrite()
        case .terminated:
            sendWindow.removeAll()
            signalRead()
            signalWrite()
        case .active:
            break
        }
    }

    /// 协议正常终止：停掉定时器与 HTTP 会话。
    private func terminate() {
        guard !finished else { return }
        finished = true
        timer?.cancel()
        timer = nil
        startTimer?.cancel()
        startTimer = nil
        transport.cancel()
        state = .terminated
        signalRead()
        signalWrite()
    }

    private func fail(_ error: Error) {
        guard !finished else { return }
        finished = true
        timer?.cancel()
        timer = nil
        startTimer?.cancel()
        startTimer = nil
        transport.cancel()
        state = .terminated
        finishStart(error)
        onFailure?(error)
        signalRead()
        signalWrite()
    }

    private func signalRead() {
        onReadStateChanged?()
    }

    private func signalWrite() {
        onWritable?()
    }

    var readFinished: Bool {
        state == .readyToClose || state == .terminating || state == .terminated
    }
}

// MARK: - HTTP 会话传输

/// Mekya 的传输层：一条 HTTPS 会话 + 并发 POST。
///
/// 对应 `transport/mekya/client.go` 的 `requestClientSession`：
/// - 每个 bundle 一个 2 字节长度前缀；请求体是一批 bundle，响应体是 bundle 流；
/// - 空闲时按 `polling-interval-initial` 补空请求（服务端要靠一个打开的响应把
///   下行 bundle 写回来）；
/// - 有数据时先等 `max-write-delay` 聚合，再按 `max-request-size` 切成多个 POST；
/// - 首个 200 视为「传输层就绪」，之后的 HTTP 错误/非 200 让整条连接明确失败。
///
/// 所有状态只在 `queue` 上访问；URLSession 的 delegate 回调先切到 `queue` 再改状态。
final class MekyaHTTPSession: @unchecked Sendable {
    /// 空闲时最多同时挂多少个「只为收下行」的响应。服务端的响应会在
    /// max-write-duration 后结束，这里保持少量常驻即可；太多了浪费服务端的
    /// 写回连接配额（`max-simultaneous-write-connection`）。
    private static let maxIdleInFlight = 8

    private let options: MekyaOptions
    private let tls: ProxyTLS
    private let url: URL
    private let urlText: String
    private let sessionIDText: String
    private let queue: DispatchQueue
    private let requestTimeout: TimeInterval

    private var session: URLSession?
    private var started = false
    private var cancelled = false
    private var failed = false
    private var ready = false
    private var outQueue: [Data] = []
    private var outQueueHead = 0
    private var inFlight = 0
    private var batchWork: DispatchWorkItem?
    private var idleWork: DispatchWorkItem?

    /// 单个 bundle 的长度上限。mihomo 服务端的会话读缓冲是 2000 字节
    /// （`transport/mekya/packetconn.go` 的 `readSession`），正常 bundle 是
    /// 「header + seed 混淆 + mKCP 段」远小于它；超出上限说明对端不是 mekya
    /// 服务端（例如普通 HTTPS 站点返回 200 网页），立刻明确失败。
    private static let maxBundleSize = 2048

    private struct TaskState {
        var buffer = Data()
        var offset = 0
        var status: Int?
    }
    private var tasks: [Int: TaskState] = [:]
    private var taskObjects: [Int: URLSessionDataTask] = [:]

    var onPacket: ((Data) -> Void)?
    var onFailure: ((Error) -> Void)?
    var onReady: (() -> Void)?

    init(urlText: String, options: MekyaOptions, tls: ProxyTLS,
         queue: DispatchQueue) {
        self.options = options
        self.tls = tls
        self.urlText = urlText
        self.url = URL(string: urlText) ?? URL(string: "https://invalid.invalid/")!
        self.queue = queue
        let sessionID = Data((0..<16).map { _ in UInt8.random(in: 0...255) })
        self.sessionIDText = sessionID.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
        // 服务端的单个响应最多挂 max-write-duration-ms；客户端请求超时要大于它，
        // 否则正常的「长响应」会被 URLSession 先掐断。该字段本实现只在服务端
        // 生效，但节点配置里通常两侧一起写，作为超时提示使用。
        let durationHint = Double(options.maxWriteDurationMs) / 1000
        self.requestTimeout = max(120, durationHint + 60)
    }

    // MARK: 生命周期

    func start() {
        guard !started else { return }
        started = true
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = requestTimeout
        // 单个空闲 POST 的响应可能被服务端挂到 max-write-duration-ms 才结束；
        // 资源超时给足（1 小时），避免把正常的「长响应」当成失败。
        configuration.timeoutIntervalForResource = 3600
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        configuration.urlCache = nil
        configuration.httpCookieStorage = nil
        configuration.urlCredentialStorage = nil
        configuration.httpShouldSetCookies = false
        // mekya 的连接必须直连节点；系统的代理设置不能掺进来。
        configuration.connectionProxyDictionary = [:]
        configuration.waitsForConnectivity = false
        let delegateQueue = OperationQueue()
        delegateQueue.maxConcurrentOperationCount = 1
        delegateQueue.name = "mekya.http.delegate"
        let delegate = MekyaHTTPDelegate(transport: self, queue: queue,
                                         skipVerify: tls.skipVerify,
                                         serverName: tls.serverName,
                                         urlHost: url.host ?? "")
        session = URLSession(configuration: configuration, delegate: delegate,
                             delegateQueue: delegateQueue)
        // 不再在启动时先发空 POST 死等 200；首包 mKCP 数据会通过 send() 立即发出，
        // 空闲轮询负责在无上行数据时拉取下行。
        scheduleIdle()
    }

    /// 取消整条会话（连接关闭/失败路径）。
    func cancel() {
        guard !cancelled else { return }
        cancelled = true
        batchWork?.cancel()
        batchWork = nil
        idleWork?.cancel()
        idleWork = nil
        for task in taskObjects.values { task.cancel() }
        taskObjects.removeAll()
        tasks.removeAll()
        session?.invalidateAndCancel()
        session = nil
    }

    // MARK: 发送

    /// 交给传输层一个已混淆好的 bundle packet。必须在 `queue` 上调用。
    func send(_ packet: Data) {
        guard !cancelled, !failed else { return }
        outQueue.append(packet)
        // 有数据就不能让空闲轮询把「发送窗口」拖后；取消待触发的空轮询，
        // 按 max-write-delay 聚合后发。
        idleWork?.cancel()
        idleWork = nil
        if batchWork == nil {
            scheduleBatch(after: options.maxWriteDelay)
        }
    }

    private func scheduleBatch(after milliseconds: Int) {
        let work = DispatchWorkItem { [weak self] in self?.flushBatch() }
        batchWork = work
        let delay = DispatchTimeInterval.milliseconds(max(0, milliseconds))
        queue.asyncAfter(deadline: .now() + delay, execute: work)
    }

    private func flushBatch() {
        batchWork = nil
        guard !cancelled, !failed, session != nil else { return }
        var body = Data()
        var packetCount = 0
        while outQueueHead < outQueue.count {
            let packet = outQueue[outQueueHead]
            let size = MekyaBundle.overhead + packet.count
            if options.maxRequestSize > 0,
               packetCount > 0,
               body.count + size > options.maxRequestSize {
                break
            }
            outQueueHead += 1
            MekyaBundle.append(packet, to: &body)
            packetCount += 1
        }
        if outQueueHead == outQueue.count {
            outQueue.removeAll(keepingCapacity: true)
            outQueueHead = 0
        } else if outQueueHead >= 64 && outQueueHead * 2 >= outQueue.count {
            outQueue.removeFirst(outQueueHead)
            outQueueHead = 0
        }
        post(body: body)
        if outQueueHead < outQueue.count {
            // 还有积压：立刻继续切下一批，不额外等 max-write-delay。
            scheduleBatch(after: 0)
        } else {
            scheduleIdle()
        }
    }

    private func scheduleIdle() {
        guard idleWork == nil, !cancelled, !failed else { return }
        let work = DispatchWorkItem { [weak self] in
            guard let self else { return }
            self.idleWork = nil
            guard !self.cancelled, !self.failed else { return }
            if self.inFlight < Self.maxIdleInFlight,
               self.outQueueHead >= self.outQueue.count, self.batchWork == nil {
                self.post(body: Data())
            }
            self.scheduleIdle()
        }
        idleWork = work
        let delay = DispatchTimeInterval.milliseconds(max(1, options.pollingIntervalInitial))
        queue.asyncAfter(deadline: .now() + delay, execute: work)
    }

    private func post(body: Data) {
        guard let session, !cancelled, !failed else { return }
        var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData,
                                 timeoutInterval: requestTimeout)
        request.httpMethod = "POST"
        request.setValue(sessionIDText, forHTTPHeaderField: "X-Session-ID")
        request.setValue("identity", forHTTPHeaderField: "Accept-Encoding")
        request.httpBody = body
        let task = session.dataTask(with: request)
        let id = task.taskIdentifier
        tasks[id] = TaskState()
        taskObjects[id] = task
        inFlight += 1
        task.resume()
    }

    // MARK: delegate 事件（都由 MekyaHTTPDelegate 切到 queue 后调用）

    /// TLS 证书校验被系统信任链拒绝。直接给出明确失败（而不是让 URLSession
    /// 反复取消请求、等启动超时），并把常用排查项写进错误文本。
    fileprivate func handle(trustRejected host: String) {
        guard !cancelled, !failed else { return }
        fail(MekyaError.transport(
            "mekya TLS 证书校验失败（\(host)）；自签证书需要 skip-cert-verify: true，"
                + "或改用能被系统信任的证书/servername"))
    }

    fileprivate func handle(responseStatus status: Int, taskID: Int) {
        guard !cancelled, !failed, tasks[taskID] != nil else { return }
        tasks[taskID]?.status = status
        guard status == 200 else {
            fail(MekyaError.transport(
                "mekya 服务端返回 HTTP \(status)（\(urlText)）；"
                    + "检查 mekya-config 是否启用、url/path 是否正确"))
            return
        }
        if !ready {
            ready = true
            onReady?()
        }
    }

    fileprivate func handle(data: Data, taskID: Int) {
        guard !cancelled, !failed, var state = tasks[taskID] else { return }
        if state.status != nil, state.status != 200 { return }
        if !data.isEmpty {
            if state.offset == state.buffer.count {
                state.buffer = data
                state.offset = 0
            } else {
                state.buffer.append(data)
            }
        }
        while state.buffer.count - state.offset >= MekyaBundle.overhead {
            let base = state.buffer.startIndex + state.offset
            let length = (Int(state.buffer[base]) << 8) | Int(state.buffer[base + 1])
            guard length <= Self.maxBundleSize else {
                fail(MekyaError.transport(
                    "mekya 服务端返回的 bundle 长度 \(length) 超过上限"
                        + " \(Self.maxBundleSize)（\(urlText) 不是 mihomo mekya 服务端？）"))
                return
            }
            guard state.buffer.count - state.offset - MekyaBundle.overhead >= length else { break }
            let start = base + MekyaBundle.overhead
            let packet = length > 0 ? Data(state.buffer[start..<(start + length)]) : Data()
            state.offset += MekyaBundle.overhead + length
            if !packet.isEmpty { onPacket?(packet) }
        }
        if state.offset == state.buffer.count {
            state.buffer = Data()
            state.offset = 0
        } else if state.offset >= 65_536 && state.offset * 2 >= state.buffer.count {
            state.buffer.removeFirst(state.offset)
            state.offset = 0
        }
        tasks[taskID] = state
    }

    fileprivate func handle(complete taskID: Int, error: Error?) {
        guard tasks.removeValue(forKey: taskID) != nil else { return }
        taskObjects.removeValue(forKey: taskID)
        inFlight = max(0, inFlight - 1)
        guard !cancelled, !failed else { return }
        if let error {
            let nsError = error as NSError
            if nsError.domain == NSURLErrorDomain,
               nsError.code == NSURLErrorCancelled {
                // 走到这里说明不是我们自己取消的（cancel/fail 已在上面跳过）；
                // 其它来源的 cancelled（例如 delegate 拒绝了 server-trust）
                // 必须当成失败报出来，不能等启动超时。
                fail(MekyaError.transport(
                    "mekya HTTP 请求被取消：\(error.localizedDescription)（\(urlText)）"))
                return
            }
            if !ready {
                fail(MekyaError.transport(
                    "mekya HTTP 请求失败：\(error.localizedDescription)（\(urlText)）"))
                return
            }
            // 会话已建立后的单次 POST 瞬态网络错误：丢弃该次轮询，让 mKCP 重传与
            // 后续空闲轮询自愈，不直接杀死整条会话。
            return
        }
        // 正常结束：服务端写回到 max-write-duration / max-write-size 后关闭响应。
        // 下行是否还有数据由空闲轮询补的新请求继续接，这里不算失败。
    }

    private func fail(_ error: Error) {
        guard !failed, !cancelled else { return }
        failed = true
        batchWork?.cancel()
        batchWork = nil
        idleWork?.cancel()
        idleWork = nil
        let pending = taskObjects.values
        taskObjects.removeAll()
        tasks.removeAll()
        session?.invalidateAndCancel()
        session = nil
        for task in pending { task.cancel() }
        onFailure?(error)
    }
}

// MARK: - URLSession delegate

/// 只做三件事：把 server-trust 质询按节点 TLS 参数处理、把响应状态/数据/
/// 结束事件切回 `queue`。
private final class MekyaHTTPDelegate: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private weak var transport: MekyaHTTPSession?
    private let queue: DispatchQueue
    private let skipVerify: Bool
    private let serverName: String
    private let urlHost: String

    init(transport: MekyaHTTPSession, queue: DispatchQueue,
         skipVerify: Bool, serverName: String, urlHost: String) {
        self.transport = transport
        self.queue = queue
        self.skipVerify = skipVerify
        self.serverName = serverName
        self.urlHost = urlHost
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask,
                    didReceive response: URLResponse,
                    completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        let taskID = dataTask.taskIdentifier
        queue.async { [weak self] in
            self?.transport?.handle(responseStatus: status, taskID: taskID)
        }
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask,
                    didReceive data: Data) {
        let taskID = dataTask.taskIdentifier
        queue.async { [weak self] in
            self?.transport?.handle(data: data, taskID: taskID)
        }
    }

    func urlSession(_ session: URLSession, task: URLSessionTask,
                    didCompleteWithError error: Error?) {
        let taskID = task.taskIdentifier
        queue.async { [weak self] in
            self?.transport?.handle(complete: taskID, error: error)
        }
    }

    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition,
                                                  URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod
                == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust else {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        if skipVerify {
            completionHandler(.useCredential, URLCredential(trust: trust))
            return
        }
        // 证书名字校验用节点的 servername/sni（与上游 tlsConfig.Host 一致）；
        // 没配时用 URL host。自签证书会在这里被系统信任链校验拒绝。
        let host = serverName.isEmpty ? urlHost : serverName
        if !host.isEmpty {
            SecTrustSetPolicies(trust, SecPolicyCreateSSL(true, host as CFString))
        }
        var error: CFError?
        if SecTrustEvaluateWithError(trust, &error) {
            completionHandler(.useCredential, URLCredential(trust: trust))
        } else {
            queue.async { [weak self] in
                self?.transport?.handle(trustRejected: host)
            }
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }
}

// MARK: - ProxyStream 封装

/// 把一条 Mekya 会话暴露成 `ProxyStream`（字节流 + 半关闭）。
///
/// 与 MKCP.swift 的 `MKCPStream` 同一套语义：`send` 由调用方串行调用，数据按
/// mKCP 的 mss 切段进发送窗口；`receive` 同时只有一个在途。连接级失败通过
/// `onFailure` 和待处理的 `receive` 一起报出来。
final class MekyaStream: ProxyStream, @unchecked Sendable {
    private struct PendingWrite {
        var data: Data
        var offset: Int
        var completion: (Error?) -> Void
    }

    private let connection: MekyaConnection
    private let kcp: MKCPOptions
    private let queue: DispatchQueue

    private var inbound = Data()
    private var inboundOffset = 0
    private var pendingReceive: ((Data?, Bool, Error?) -> Void)?
    private var pendingMaximum = 0
    private var pendingWrites: [PendingWrite] = []
    private var pendingWriteHead = 0
    private var failure: Error?
    private var closed = false
    private var sendClosed = false
    private var finishRequested = false

    var onFailure: ((Error) -> Void)?

    init(connection: MekyaConnection, kcp: MKCPOptions, queue: DispatchQueue) {
        self.connection = connection
        self.kcp = kcp
        self.queue = queue
    }

    // MARK: 连接回调（连接保证在 queue 上调用）

    fileprivate func ingest(_ payload: Data) {
        if !payload.isEmpty {
            if inboundOffset == inbound.count {
                if let completion = pendingReceive, payload.count <= max(1, pendingMaximum) {
                    pendingReceive = nil
                    pendingMaximum = 0
                    completion(payload, false, nil)
                    return
                }
                inbound = payload
                inboundOffset = 0
            } else {
                inbound.append(payload)
            }
        }
        deliverReceive()
    }

    fileprivate func connectionReadStateChanged() {
        deliverReceive()
    }

    fileprivate func connectionFailed(_ error: Error) {
        guard failure == nil else { return }
        failure = error
        let pending = pendingReceive
        pendingReceive = nil
        pendingMaximum = 0
        let writes = pendingWriteHead < pendingWrites.count
            ? Array(pendingWrites[pendingWriteHead...])
            : []
        pendingWrites.removeAll()
        pendingWriteHead = 0
        for write in writes { write.completion(error) }
        pending?(nil, false, error)
        onFailure?(error)
    }

    fileprivate func pumpWrites() {
        guard failure == nil, !closed else { return }
        if connection.isClosed {
            let error = MekyaError.closed("mekya 连接已关闭")
            let writes = pendingWriteHead < pendingWrites.count
                ? Array(pendingWrites[pendingWriteHead...])
                : []
            pendingWrites.removeAll()
            pendingWriteHead = 0
            for write in writes { write.completion(error) }
            return
        }
        while pendingWriteHead < pendingWrites.count {
            var write = pendingWrites[pendingWriteHead]
            let available = write.data.count - write.offset
            let count = min(kcp.mss, available)
            let s = write.data.startIndex + write.offset
            let chunk = Data(write.data[s..<(s + count)])
            guard connection.push(chunk) else { return }
            write.offset += count
            if write.offset == write.data.count {
                pendingWriteHead += 1
                write.completion(nil)
            } else {
                pendingWrites[pendingWriteHead] = write
            }
        }
        if pendingWriteHead == pendingWrites.count {
            pendingWrites.removeAll(keepingCapacity: true)
            pendingWriteHead = 0
        } else if pendingWriteHead >= 64 && pendingWriteHead * 2 >= pendingWrites.count {
            pendingWrites.removeFirst(pendingWriteHead)
            pendingWriteHead = 0
        }
        if finishRequested, pendingWriteHead >= pendingWrites.count {
            finishRequested = false
            sendClosed = true
        }
    }

    // MARK: ProxyStream

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        guard !data.isEmpty else {
            completion(nil)
            return
        }
        queue.async { [self] in
            if let failure {
                completion(failure)
                return
            }
            if closed || sendClosed || connection.isClosed {
                completion(MekyaError.closed("mekya 流已关闭"))
                return
            }
            pendingWrites.append(PendingWrite(data: data, offset: 0,
                                              completion: completion))
            pumpWrites()
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        queue.async { [self] in
            if let failure {
                completion(nil, false, failure)
                return
            }
            if inbound.count > inboundOffset {
                let chunk = takeInbound(maxLen: max(1, maximumLength))
                completion(chunk, false, nil)
                return
            }
            if closed || connection.readFinished {
                completion(nil, true, nil)
                return
            }
            pendingReceive = completion
            pendingMaximum = maximumLength
            deliverReceive()
        }
    }

    /// 半关闭写侧：mKCP 无独立半关闭帧（Close 会拆除整条双向连接），因此不发
    /// closeWrite 也不提前让 receive 返回 EOF，只停止接受后续 send。
    func finishSend() {
        queue.async { [self] in
            guard !sendClosed, !closed else { return }
            if pendingWriteHead >= pendingWrites.count {
                sendClosed = true
            } else {
                finishRequested = true
                pumpWrites()
            }
        }
    }

    func cancel() {
        queue.async { [self] in
            guard !closed else { return }
            closed = true
            let error = MekyaError.closed("mekya 流已取消")
            let pending = pendingReceive
            pendingReceive = nil
            pendingMaximum = 0
            let writes = pendingWriteHead < pendingWrites.count
                ? Array(pendingWrites[pendingWriteHead...])
                : []
            pendingWrites.removeAll()
            pendingWriteHead = 0
            inbound = Data()
            inboundOffset = 0
            connection.cancel()
            for write in writes { write.completion(error) }
            pending?(nil, false, error)
        }
    }

    private func takeInbound(maxLen: Int) -> Data {
        let avail = inbound.count - inboundOffset
        if avail <= maxLen && inboundOffset == 0 {
            let out = inbound
            inbound = Data()
            return out
        }
        let count = min(avail, maxLen)
        let s = inbound.startIndex + inboundOffset
        let chunk = Data(inbound[s..<(s + count)])
        inboundOffset += count
        if inboundOffset == inbound.count {
            inbound = Data()
            inboundOffset = 0
        } else if inboundOffset >= 65_536 && inboundOffset * 2 >= inbound.count {
            inbound.removeFirst(inboundOffset)
            inboundOffset = 0
        }
        return chunk
    }

    private func deliverReceive() {
        guard let completion = pendingReceive else { return }
        if inbound.count > inboundOffset {
            let chunk = takeInbound(maxLen: max(1, pendingMaximum))
            pendingReceive = nil
            pendingMaximum = 0
            completion(chunk, false, nil)
            return
        }
        if failure != nil || closed || connection.readFinished {
            pendingReceive = nil
            pendingMaximum = 0
            completion(nil, true, failure)
        }
    }
}
