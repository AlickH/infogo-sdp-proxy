import Foundation
import Security

/// mihomo 的 Restls 客户端（`restls-opts`），AnyTLS 用它取代普通 TLS 建连。
///
/// 协议依据：`github.com/metacubex/restls-client-go@v0.1.9`（mihomo 的
/// `transport/restls` 就是它的薄封装，服务端在同仓库 `restls_server.go`）。
/// Restls 不是一条独立隧道，而是：
///
///   1. **真 TLS 1.3 握手**：客户端与「伪装目标」（mihomo listener 侧 `res-tls.dest`）
///      完成一次真正的 TLS 1.3 握手。mihomo 的 restls listener 把 ClientHello /
///      ServerHello 与握手记录中转给目标站点，因此这条 TLS 的对端是目标站点
///      本身（证书、key share、Finished 全部真实）。
///   2. **客户端认证**：ClientHello 的 legacy_session_id（32 字节）前 16 字节 =
///      BLAKE3 keyed_hash(密码派生密钥, ClientHello 里 key_share 列表的
///      `group||key_exchange` 拼接)[:16]（`restls_server.go:checkTLS13ClientAuth` /
///      `u_conn.go:generateSessionIDForTLS13`）。
///   3. **服务端认证**：listener 把目标站点发来的第一条加密记录（TLS 1.3 的
///      EncryptedExtensions）密文 XOR 上 `BLAKE3 keyed_hash(密钥, serverRandom)[:16]`
///      （`restls_server.go:maskServerAuth`）；客户端用同一个 mask 还原后再走
///      正常 TLS 解密（`conn.go:readRecordOrCCS` 的 expectServerAuth 分支）。
///   4. **记录层**：握手完成后双方不再用 TLS 记录层，而是把应用数据装进
///      「TLS applicationData 记录外壳 + 密码学认证头」的 Restls 记录
///      （`conn.go:writeRestlsApplicationRecord` / `extractRestlsAppData`、
///      `restls_server.go:readRestlsAppData` / `writeOneRestlsRecord`）。
///      认证头 12 字节：8B BLAKE3 MAC + 2B 数据长度 + 2B 命令；长度/命令被
///      mask（BLAKE3 对记录尾部 32 字节采样）覆盖。双方各有一个方向计数器，
///      计数器（8 字节大端）参与 MAC/mask 的 key 派生。第一条客户端记录还要把
///      client Finished 记录的线上原文算进 MAC。
///   5. **记录脚本**（restls-script）：控制每个记录的目标长度与「命令」。
///      `<n` = 我方发完这条记录后要等服务端回 n 条记录（写侧挂起、后续数据
///      先缓冲）；`~n` 目标长度随机化；`?n` 解析时随机一次。默认脚本沿用
///      mihomo/restls-client-go 的 `250?100<1,350~100<1,600~100,300~200,300~100`。
///
/// 本文件只实现 TLS 1.3 版本提示（mihomo 的 `version-hint: tls13`）。
/// `tls12` 需要另一套 ClientKeyExchange 前置 ECDHE 认证（`restls_utils.go`
/// 的 generateSessionIDForTLS12 + `restls_server.go:checkTLS12ClientKeyExchange`），
/// 本实现明确拒绝而不是静默按 1.3 处理。
///
/// TLS 1.3 握手本身复用 `RealityTLSStream` 的 plain 模式（自建 ClientHello +
/// 自算 key schedule），只通过三个可选 hook 注入 Restls 的协议差异，没有重写
/// TLS 状态机。

// MARK: - 记录脚本

/// restls 记录脚本里的一行：目标长度 + 命令。
struct RestlsScriptLine: Sendable, Equatable {
    /// 目标长度下界（`?` 已在解析时随机化，此时 range 为 0）。
    var targetLow: Int
    /// `~n` 的随机区间宽度；0 表示固定长度。
    var targetRange: Int
    var command: RestlsCommand

    /// 与 Go 侧 `TargetLength.Len()` 一致：`~` 每次采样，`?` 已在解析时定值。
    func sampledTargetLength() -> Int {
        guard targetRange > 0 else { return targetLow }
        return targetLow + Int.random(in: 0..<targetRange)
    }
}

/// restls 记录命令：noop 或「请对端回 n 条记录」。
enum RestlsCommand: Sendable, Equatable {
    case noop
    case respond(Int)

    var bytes: [UInt8] {
        switch self {
        case .noop: return [0x00, 0x00]
        case .respond(let n): return [0x01, UInt8(n & 0xff)]
        }
    }

    var needsInterrupt: Bool {
        if case .respond = self { return true }
        return false
    }

    var responseCount: Int {
        if case .respond(let n) = self { return n }
        return 0
    }
}

// MARK: - 选项解析（mihomo `restls-opts`）

/// Restls 客户端配置（字段名/默认值与 mihomo `adapter/outbound.RestlsOptions` 对齐）。
struct RestlsClientOptions: Sendable, Equatable {
    /// 与 mihomo 相同的默认脚本（restls-client-go `defaultRestlsScript`）。
    static let defaultScriptText = "250?100<1,350~100<1,600~100,300~200,300~100"

    let password: String
    let versionHint: String
    let scriptText: String
    /// BLAKE3 derive_key("restls-traffic-key", password)，32 字节。
    let secret: [UInt8]
    let script: [RestlsScriptLine]

    struct Parsed {
        /// 不是 restls 节点时为 nil。
        let options: RestlsClientOptions?
        /// 非 nil = 该节点的 restls-opts 必须拒绝（注册与建连阶段都用）。
        let error: String?
    }

    /// 从节点配置解析。没有 `restls-opts`（或为空）返回 nil 配置、无错误。
    static func parse(config: [String: String],
                      maps: [String: [String: String]]) -> Parsed {
        let opts = maps["restls-opts"] ?? [:]
        if opts.isEmpty {
            if config.bool("restls") {
                // mihomo 的字段是 restls-opts；平铺布尔开关没有语义，
                // 静默忽略会让节点按普通 TLS 连接。
                return Parsed(options: nil, error:
                    "restls 是平铺开关，不支持；请用 restls-opts"
                    + "（password/version-hint/restls-script）")
            }
            return Parsed(options: nil, error: nil)
        }
        // mihomo：version-hint 只接受 tls12/tls13（不区分大小写）。
        let versionText = (opts["version-hint"] ?? "")
            .trimmingCharacters(in: .whitespaces).lowercased()
        guard versionText == "tls13" else {
            if versionText == "tls12" {
                return Parsed(options: nil, error:
                    "version-hint=tls12 未实现（本实现只支持 tls13；"
                    + "tls12 需要另一套 ClientKeyExchange 认证，不静默降级）")
            }
            return Parsed(options: nil, error:
                "version-hint 必须是 tls13（mihomo 只接受 tls12/tls13；"
                + "收到「\(versionText.isEmpty ? "缺省" : versionText)」）")
        }
        let password = opts["password"] ?? ""
        guard !password.isEmpty else {
            return Parsed(options: nil, error: "需要 password（Restls 认证密码）")
        }
        let scriptText = (opts["restls-script"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        let effectiveScript = scriptText.isEmpty ? defaultScriptText : scriptText
        do {
            let script = try parseScript(effectiveScript)
            let secret = Blake3.deriveKey(context: "restls-traffic-key",
                                          material: Array(password.utf8))
            return Parsed(options: RestlsClientOptions(
                password: password, versionHint: versionText,
                scriptText: effectiveScript, secret: secret, script: script),
                error: nil)
        } catch {
            return Parsed(options: nil,
                          error: "restls-script 无效：\(error.localizedDescription)")
        }
    }

    /// 外层 TLS 握手请求的 ALPN（mihomo `vmess.TLSConfig.NextProtos` 的语义）。
    ///
    /// Restls 的外层 TLS 对象是伪装目标站点（mihomo listener 的 `res-tls.dest`）：
    /// 协商结果既不参与 Restls 记录层、也不影响内层 ws/grpc/h2 传输，所以这里
    /// 只保持与 mihomo 相同的握手形态——ws/httpupgrade 请求 http/1.1，
    /// grpc/h2/xhttp 请求 h2，其余（tcp）用节点配置的 alpn（缺省不请求）。
    static func handshakeALPN(config: [String: String]) -> [String] {
        let network = (config["network"] ?? "tcp").lowercased()
        switch network {
        case "ws", "httpupgrade":
            return ["http/1.1"]
        case "grpc", "h2", "xhttp":
            return ["h2"]
        default:
            return (config["alpn"] ?? "")
                .split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
        }
    }

    struct ScriptError: LocalizedError {
        let message: String
        var errorDescription: String? { message }
    }

    /// 记录 payload 上限：TLS 明文记录上限 16384 减去认证头。
    static var maxTargetLength: Int {
        16384 - RestlsRecordLayer.authHeaderLength
    }

    /// 解析记录脚本，语法照 restls-client-go `parseRecordScript`：
    /// `target[~range|?range][<n]`，逗号分隔。空格会被去掉。
    static func parseScript(_ text: String) throws -> [RestlsScriptLine] {
        var lines: [RestlsScriptLine] = []
        let compact = text.replacingOccurrences(of: " ", with: "")
        for rawLine in compact.split(separator: ",", omittingEmptySubsequences: true) {
            var bytes = Array(rawLine.utf8)
            let target = try readInteger(&bytes, raw: rawLine)
            guard target <= 32767 else {
                throw ScriptError(message: "「\(rawLine)」target len > 32767")
            }
            var low = target
            var range = 0
            if let first = bytes.first,
               first == UInt8(ascii: "~") || first == UInt8(ascii: "?") {
                bytes.removeFirst()
                let value = try readInteger(&bytes, raw: rawLine)
                guard value <= 32767 else {
                    throw ScriptError(message: "「\(rawLine)」随机区间 > 32767")
                }
                guard value + low <= 32768 else {
                    throw ScriptError(message: "「\(rawLine)」随机目标长度 > 32768")
                }
                if first == UInt8(ascii: "?") {
                    // Go 在解析时就采样一次并固定下来。
                    low = value > 0 ? low + Int.random(in: 0..<value) : low
                    range = 0
                } else {
                    range = value
                }
            }
            var command = RestlsCommand.noop
            if bytes.isEmpty {
                // 没有命令。
            } else if bytes.first == UInt8(ascii: "<") {
                bytes.removeFirst()
                let count = try readInteger(&bytes, raw: rawLine)
                guard bytes.isEmpty else {
                    throw ScriptError(message: "「\(rawLine)」命令后有多余内容")
                }
                guard count < 255 else {
                    throw ScriptError(message: "「\(rawLine)」响应条数必须 < 255")
                }
                command = .respond(count)
            } else {
                throw ScriptError(message: "「\(rawLine)」无法识别的命令 \(String(decoding: bytes, as: UTF8.self))")
            }
            // restls-client-go 在目标长度 > 16384-12 时会在写记录时 panic
            // （payloadLen 截到 maxPlaintext 后 dataLen 变负）。这里在配置阶段
            // 就明确拒绝，而不是留一个运行期崩溃。
            guard low + range <= maxTargetLength else {
                throw ScriptError(message:
                    "「\(rawLine)」目标长度上限 \(low + range) 超过 \(maxTargetLength)")
            }
            lines.append(RestlsScriptLine(targetLow: low, targetRange: range,
                                          command: command))
        }
        return lines
    }

    private static func readInteger(_ bytes: inout [UInt8], raw: Substring) throws -> Int {
        var value = 0
        var index = 0
        while index < bytes.count {
            let byte = bytes[index]
            guard byte >= UInt8(ascii: "0"), byte <= UInt8(ascii: "9") else { break }
            value = value * 10 + Int(byte - UInt8(ascii: "0"))
            index += 1
            if value > 32768 {
                throw ScriptError(message: "「\(raw)」数字超过 32768")
            }
        }
        bytes.removeFirst(index)
        return value
    }
}

// MARK: - 记录层

/// Restls 应用数据记录层（TLS 1.3 版本）。
///
/// 与 Go 客户端逐函数对应：`writeRestlsApplicationRecord` /
/// `actAccordingToScript` / `write0x17AuthHeader` / `extractRestlsAppData` /
/// `handleRestlsCommand` / `restlsAuthHeaderHash`。只在该流的串行工作队列上访问。
final class RestlsRecordLayer {
    /// 认证头长度（restls-client-go `restlsAppDataAuthHeaderLength`）：
    /// 8B MAC + 2B 数据长度 + 2B 命令 = 12；数据紧随其后。
    static let authHeaderLength = 12
    static let macLength = 8
    static let maskLength = 4
    static let authSampleLength = 32
    /// 客户端发「对端要的假响应」时用的占位内容（与 Go 的 restlsRandomResponseMagic 一致）。
    static let randomResponseMagic = Data("restls-random-response".utf8)

    let secret: [UInt8]
    let script: [RestlsScriptLine]
    let serverRandom: [UInt8]

    /// 上/下行记录计数器（8 字节大端参与 BLAKE3 key 派生）。
    private(set) var toServerCounter: UInt64 = 0
    private(set) var toClientCounter: UInt64 = 0
    /// 握手完成时捕获的 client Finished 记录原文，只用一次（第一条记录）。
    private var clientFinished: Data?
    /// 写侧挂起：脚本命令要求等对端记录，期间应用数据先缓冲。
    private(set) var writePending = false
    private var sendBuffer = Data()

    init(options: RestlsClientOptions, serverRandom: Data,
         clientFinished: Data?) {
        self.secret = options.secret
        self.script = options.script
        self.serverRandom = [UInt8](serverRandom)
        self.clientFinished = clientFinished
    }

    /// 非 Restls 记录（目标站点的会话票据、CCS、加密 alert 等）也要占一个
    /// 下行计数：mihomo 侧对 early target 记录用 `accountTLS13EarlyTargetRecords`
    /// 把这些记录补进计数器，两边必须一致。
    func noteForeignRecord() {
        toClientCounter += 1
    }

    // MARK: 写

    /// 把应用数据编码成 Restls 记录（可能 0 条：写侧挂起时只缓冲）。
    /// 语义照 Go `writeRestlsApplicationRecord`：调用方看到的是「数据已被接收」。
    func encode(_ input: Data) -> [Data] {
        var dataNew = input
        var fakeResponse = false
        if input == Self.randomResponseMagic {
            // Go 用 magic 内容表示「这是一条给对端的假响应」，载荷为空。
            fakeResponse = true
            dataNew = Data()
            writePending = false
        }
        if writePending {
            sendBuffer.append(dataNew)
            return []
        }
        var data: Data
        if !sendBuffer.isEmpty {
            sendBuffer.append(dataNew)
            data = sendBuffer
            sendBuffer = Data()
        } else {
            data = dataNew
        }
        var records: [Data] = []
        while !data.isEmpty || fakeResponse {
            guard let plan = planRecord(dataCount: data.count) else { return records }
            guard plan.payloadLength > 0 else { return records }
            let body = data.prefix(plan.dataLength)
            let padding = randomBytes(plan.paddingLength)
            records.append(buildRecord(body: Data(body), padding: padding,
                                       command: plan.command))
            if plan.command.needsInterrupt && !fakeResponse {
                writePending = true
            }
            toServerCounter += 1
            data = data.dropFirst(plan.dataLength)
            if plan.command.needsInterrupt && !fakeResponse { break }
            fakeResponse = false
        }
        sendBuffer = data
        return records
    }

    /// 清掉写侧挂起并把缓冲的数据编码出来（对应 Go 读路径里的
    /// `if restlsWritePending.Swap(false) { c.Write([]byte{}) }`）。
    func clearPendingAndFlush() -> [Data] {
        guard writePending else { return [] }
        writePending = false
        return encode(Data())
    }

    private struct RecordPlan {
        let payloadLength: Int
        let dataLength: Int
        let paddingLength: Int
        let command: RestlsCommand
    }

    /// Go `actAccordingToScript`：按脚本给出记录目标长度、数据长度、填充与命令。
    private func planRecord(dataCount: Int) -> RecordPlan? {
        var dataLength = dataCount
        var paddingLength = 0
        var command = RestlsCommand.noop
        if Int(toServerCounter) < script.count {
            let line = script[Int(toServerCounter)]
            dataLength = line.sampledTargetLength()
            command = line.command
        }
        if dataLength == 0 {
            paddingLength = 19 + Int.random(in: 0..<100)
        }
        if dataCount < dataLength {
            paddingLength = dataLength - dataCount
            dataLength = dataCount
        }
        var payloadLength = dataLength + paddingLength + Self.authHeaderLength
        if payloadLength > 16384 { payloadLength = 16384 }
        dataLength = payloadLength - Self.authHeaderLength - paddingLength
        guard dataLength >= 0 else { return nil }
        return RecordPlan(payloadLength: payloadLength, dataLength: dataLength,
                          paddingLength: paddingLength, command: command)
    }

    /// Go `write0x17AuthHeader` + 记录头：把明文数据封成 Restls 记录。
    ///
    /// 记录 payload 布局（12 字节认证头 + 数据 + 填充）：
    ///   [0..8)   BLAKE3 MAC（本字段不参与 MAC 计算）
    ///   [8..10)  数据长度（BE16，被 mask 覆盖）
    ///   [10..12) 命令（被 mask 覆盖）
    ///   [12..)   数据 + 随机填充
    private func buildRecord(body: Data, padding: Data,
                             command: RestlsCommand) -> Data {
        var payloadBytes = [UInt8](repeating: 0, count: Self.authHeaderLength)
        payloadBytes.append(contentsOf: body)
        payloadBytes.append(contentsOf: padding)
        let header: [UInt8] = [0x17, 0x03, 0x03,
                               UInt8((payloadBytes.count >> 8) & 0xff),
                               UInt8(payloadBytes.count & 0xff)]

        // mask：BLAKE3(密钥, serverRandom || "client-to-server" || counter || 采样)，
        // 采样是 payload[12...] 的前 32 字节（即数据 + 填充）。
        let sampleCount = min(Self.authSampleLength,
                              payloadBytes.count - Self.authHeaderLength)
        let sampleStart = Self.authHeaderLength
        let sample = Array(payloadBytes[sampleStart..<(sampleStart + sampleCount)])
        let maskPrefix = authPrefix(toClient: false)
        let mask = Blake3.keyed(key: secret, data: maskPrefix + sample)
        // 明文长度与命令写进 payload[8..12)，再整体 XOR mask 的前 4 字节。
        payloadBytes[Self.macLength] = UInt8((body.count >> 8) & 0xff)
        payloadBytes[Self.macLength + 1] = UInt8(body.count & 0xff)
        let commandBytes = command.bytes
        payloadBytes[Self.macLength + 2] = commandBytes[0]
        payloadBytes[Self.macLength + 3] = commandBytes[1]
        for i in 0..<Self.maskLength {
            payloadBytes[Self.macLength + i] ^= mask[i]
        }

        // MAC：BLAKE3(密钥, serverRandom || "client-to-server" || counter
        //          [|| clientFinished 原文] || 记录头 || payload[8...])
        var macInput = maskPrefix
        if let finished = clientFinished {
            macInput.append(contentsOf: finished)
            clientFinished = nil
        }
        macInput.append(contentsOf: header)
        macInput.append(contentsOf: payloadBytes[Self.macLength...])
        let mac = Blake3.keyed(key: secret, data: macInput)
        for i in 0..<Self.macLength {
            payloadBytes[i] = mac[i]
        }
        return Data(header) + Data(payloadBytes)
    }

    // MARK: 读

    /// 校验并解出一行服务端 Restls 记录。返回 nil = 不是（合法的）Restls 记录，
    /// 调用方按「目标站点记录」处理（只计数、不交付）。
    func decode(_ record: Data) -> (data: Data, command: RestlsCommand)? {
        let bytes = [UInt8](record)
        guard bytes.count >= 5 + Self.authHeaderLength,
              bytes[0] == 0x17, bytes[1] == 0x03, bytes[2] == 0x03 else {
            return nil
        }
        let header = Array(bytes[0..<5])
        // 注意：ArraySlice 保留原数组下标，这里统一转 Array 再按下标访问。
        let payload = Array(bytes[5...])
        var macInput = authPrefix(toClient: true)
        macInput.append(contentsOf: header)
        macInput.append(contentsOf: payload[Self.macLength...])
        let expected = Blake3.keyed(key: secret, data: macInput)
        for i in 0..<Self.macLength where expected[i] != payload[i] {
            RestlsLog.write("非 Restls 记录或 MAC 不匹配：len=\(bytes.count)B "
                + "toClient=\(toClientCounter)")
            return nil
        }
        let sampleCount = min(Self.authSampleLength,
                              payload.count - Self.authHeaderLength)
        let sampleStart = Self.authHeaderLength
        let sample = Array(payload[sampleStart..<(sampleStart + sampleCount)])
        let mask = Blake3.keyed(key: secret, data: authPrefix(toClient: true) + sample)
        var lengthBytes = Array(payload[Self.macLength..<(Self.macLength + Self.maskLength)])
        for i in 0..<Self.maskLength {
            lengthBytes[i] ^= mask[i]
        }
        let dataLength = (Int(lengthBytes[0]) << 8) | Int(lengthBytes[1])
        guard let command = Self.parseCommand(lengthBytes[2], lengthBytes[3]) else {
            return nil
        }
        guard dataLength <= payload.count - Self.authHeaderLength else {
            return nil
        }
        toClientCounter += 1
        let start = Self.authHeaderLength
        let data = Data(payload[start..<(start + dataLength)])
        return (data, command)
    }

    private static func parseCommand(_ first: UInt8, _ second: UInt8) -> RestlsCommand? {
        switch first {
        case 0: return .noop
        case 1: return .respond(Int(second))
        default: return nil
        }
    }

    /// Go `restlsAuthHeaderHash` 的前缀部分：
    /// `serverRandom || 方向标签 || 8 字节大端 counter`。
    private func authPrefix(toClient: Bool) -> [UInt8] {
        var prefix = serverRandom
        prefix.append(contentsOf: (toClient ? "server-to-client" : "client-to-server").utf8)
        var counter = toClient ? toClientCounter : toServerCounter
        var counterBytes = [UInt8](repeating: 0, count: 8)
        for i in (0..<8).reversed() {
            counterBytes[i] = UInt8(counter & 0xff)
            counter >>= 8
        }
        prefix.append(contentsOf: counterBytes)
        return prefix
    }

    private func randomBytes(_ count: Int) -> Data {
        guard count > 0 else { return Data() }
        var generator = SystemRandomNumberGenerator()
        var data = Data(capacity: count)
        for _ in 0..<count { data.append(UInt8.random(in: .min ... .max, using: &generator)) }
        return data
    }
}

// MARK: - 调试日志
//
// 协议层排障靠日志：Restls 的握手/记录层状态机出错时，只看「回显超时」没法
// 定位是认证、脚本挂起还是命令响应错。SDP_RESTLS_LOG=/path 打开；NE/生产不设。
enum RestlsLog {
    static let handle: FileHandle? = {
        guard let path = ProcessInfo.processInfo.environment["SDP_RESTLS_LOG"],
              !path.isEmpty else { return nil }
        FileManager.default.createFile(atPath: path, contents: nil)
        return FileHandle(forWritingAtPath: path)
    }()

    /// 单调时钟（µs），用于记录级排障时对齐两端时间线。0 表示进程启动时刻。
    private static let epochUptime = ProcessInfo.processInfo.systemUptime

    static func write(_ message: String) {
        guard let handle else { return }
        let micros = Int((ProcessInfo.processInfo.systemUptime - epochUptime) * 1_000_000)
        let line = "[restls] t=\(micros)us " + message + "\n"
        if let data = line.data(using: .utf8) { handle.write(data) }
    }
}

// MARK: - 客户端流

/// Restls over TLS-1.3 的 `ProxyStream`：握手走 RealityTLS 的 plain 模式，
/// 握手完成后这条流上是 Restls 记录层（不再是 TLS）。
final class RestlsStream: ProxyStream, @unchecked Sendable {
    private let tls: RealityTLSStream
    private let workQueue: DispatchQueue
    private let lock = NSLock()

    // 以下状态只在 workQueue 上访问。
    private var layer: RestlsRecordLayer?
    private var ready = false
    private var closed = false
    private var failure: Error?
    private var rawBuffer = Data()
    private var prefix = Data()
    private var pendingOutput = Data()
    private var pendingMaximum = 1
    private var pendingReceive: ((Data?, Bool, Error?) -> Void)?
    private var startupRetain: RestlsStream?
    private var serverRandomSnapshot: Data?
    private var clientFinishedLength = 0
    private let options: RestlsClientOptions

    var onFailure: ((Error) -> Void)?

    /// 自检用：握手拿到的 ServerHello.random（32 字节）与 client Finished
    /// 记录长度，证明 Restls 的两段认证真的发生。状态只在该流的工作队列上，
    /// 所以必须异步取。
    func diagnosticsSnapshot(_ completion: @escaping (Data?, Int, UInt64) -> Void) {
        workQueue.async { [weak self] in
            guard let self else { completion(nil, 0, 0); return }
            completion(self.serverRandomSnapshot, self.clientFinishedLength,
                       self.layer?.toServerCounter ?? 0)
        }
    }

    init(host: String, port: UInt16, sni: String, options: RestlsClientOptions,
         alpn: [String], skipVerify: Bool, queue: DispatchQueue,
         completion: @escaping @Sendable (Result<RestlsStream, Error>) -> Void) {
        self.workQueue = queue
        self.options = options
        // 握手阶段的三个 hook 都运行在 RealityTLS 的内部串行队列上；
        // client Finished 原文用带锁的盒子传递（只写一次、ready 时读取）。
        let box = RestlsHandshakeBlock()
        let secret = options.secret
        let tls = RealityTLSStream(
            host: host, port: port, sni: sni,
            alpn: alpn, skipVerify: skipVerify,
            restlsSessionId: { hello, _ in
                // session_id = BLAKE3(密钥, 所有 key_share 的 group||data)[:16] + 16 字节 0。
                guard let sessionId = RestlsSessionId.compute(hello: hello, secret: secret) else {
                    return Data()
                }
                return sessionId
            },
            restlsFirstRecordMask: { serverRandom in
                // 服务端把第一条加密记录的密文 XOR 了这个 mask。
                let digest = Blake3.keyed(key: secret, data: [UInt8](serverRandom))
                return Data(digest[0..<16])
            },
            restlsClientFinished: { record in
                box.set(record)
            })
        self.tls = tls
        self.startupRetain = self
        tls.whenReady { [weak self] error in
            if let error {
                self?.startupRetain = nil
                completion(.failure(RestlsStream.wrap(error, phase: "Restls TLS 握手")))
                return
            }
            guard let self else {
                completion(.failure(DialerError.transport("Restls 初始化对象已释放")))
                return
            }
            self.workQueue.async {
                self.finishHandshake(box: box, completion: completion)
            }
        }
        tls.failureHandler = { [weak self] error in
            self?.workQueue.async {
                self?.fail(RestlsStream.wrap(error, phase: "Restls TLS 握手"))
            }
        }
    }

    /// 握手完成：校验 Restls 的握手产物（server random / client Finished），
    /// 切裸字节流，然后进入 Restls 记录层。
    private func finishHandshake(box: RestlsHandshakeBlock,
                                 completion: @escaping @Sendable
                                 (Result<RestlsStream, Error>) -> Void) {
        guard !closed, failure == nil else {
            startupRetain = nil
            completion(.failure(failure ?? DialerError.transport("Restls 连接已关闭")))
            return
        }
        guard let serverRandom = tls.serverRandom, serverRandom.count == 32 else {
            startupRetain = nil
            completion(.failure(DialerError.transport(
                "Restls 握手缺少 ServerHello.random")))
            return
        }
        guard let finished = box.get(), !finished.isEmpty else {
            startupRetain = nil
            completion(.failure(DialerError.transport(
                "Restls 握手没有捕获到 client Finished 记录（无法构造第一条认证记录）")))
            return
        }
        let layer = RestlsRecordLayer(options: options, serverRandom: serverRandom,
                                      clientFinished: finished)
        self.layer = layer
        self.ready = true
        self.serverRandomSnapshot = serverRandom
        self.clientFinishedLength = finished.count
        // 握手期间可能多读进了 Restls 记录（服务端握手后立刻写第一条记录），
        // 切裸流时把它们交回来；后续读由 Restls 记录层解析。
        let leftover = tls.switchToRawReadAndTakeLeftover()
        tls.switchToRawWrite()
        if !leftover.isEmpty { prefix.append(leftover) }
        RestlsLog.write("handshake ready clientFinished=\(finished.count)B "
            + "script=\(options.script.count) lines "
            + "serverRandom=\(serverRandom.map { String(format: "%02x", $0) }.joined())")
        startupRetain = nil
        completion(.success(self))
    }

    // MARK: - ProxyStream

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        workQueue.async { [weak self] in
            guard let self else {
                completion(DialerError.transport("Restls 流已释放"))
                return
            }
            if let failure = self.failure {
                completion(failure)
                return
            }
            guard self.ready, !self.closed, let layer = self.layer else {
                completion(DialerError.transport("Restls 连接尚未就绪或已关闭"))
                return
            }
            self.sendRecords(layer.encode(data), completion: completion)
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        workQueue.async { [weak self] in
            guard let self else {
                completion(nil, true, DialerError.transport("Restls 流已释放"))
                return
            }
            if let failure = self.failure {
                completion(nil, true, failure)
                return
            }
            if self.pendingReceive != nil {
                completion(nil, true, DialerError.transport("Restls 重复 receive"))
                return
            }
            self.pendingReceive = completion
            self.pendingMaximum = max(1, maximumLength)
            self.deliverIfPossible()
        }
    }

    func finishSend() {
        workQueue.async { [weak self] in
            self?.tls.finishSend()
        }
    }

    func cancel() {
        workQueue.async { [weak self] in
            guard let self, !self.closed else { return }
            self.closed = true
            self.failure = self.failure ?? DialerError.transport("Restls 连接已取消")
            if let completion = self.pendingReceive {
                self.pendingReceive = nil
                completion(nil, true, self.failure)
            }
            self.tls.cancel()
        }
    }

    // MARK: - 写

    private func sendRecords(_ records: [Data], completion: @escaping (Error?) -> Void) {
        if records.isEmpty {
            completion(nil)
            return
        }
        var payload = Data()
        for record in records { payload.append(record) }
        RestlsLog.write("send \(records.count) record(s) "
            + records.map { "\($0.count)B" }.joined(separator: ",")
            + " toServer=\(layer?.toServerCounter ?? 0)")
        tls.sendBytes(payload) { error in
            completion(error.map {
                DialerError.transport("Restls 写入失败：\($0.localizedDescription)")
            })
        }
    }

    // MARK: - 读

    private enum ParseStep {
        case payload(Data)
        /// 消费掉一条记录但不交付数据（foreign / 控制记录），可以继续解析缓冲里的下一条。
        case consumed
        /// 缓冲里的字节还不够一条完整记录，需要再读。
        case needMore
    }

    private func deliverIfPossible() {
        guard pendingReceive != nil else { return }
        if pendingOutput.isEmpty {
            if !prefix.isEmpty {
                rawBuffer.append(prefix)
                prefix = Data()
            }
            while pendingOutput.isEmpty {
                var needMore = false
                switch nextPayload() {
                case .payload(let payload):
                    pendingOutput.append(payload)
                case .consumed:
                    if failure != nil || closed {
                        needMore = true
                    } else {
                        continue
                    }
                case .needMore:
                    needMore = true
                }
                if needMore {
                    if let failure {
                        deliver(data: nil, done: true, error: failure)
                        return
                    }
                    if closed {
                        deliver(data: nil, done: true, error: nil)
                        return
                    }
                    fillBuffer()
                    return
                }
            }
        }
        let count = min(pendingOutput.count, pendingMaximum)
        let chunk = Data(pendingOutput.prefix(count))
        pendingOutput.removeFirst(count)
        deliver(data: chunk, done: false)
    }

    /// 解析缓冲里的下一条记录。
    private func nextPayload() -> ParseStep {
        guard rawBuffer.count >= 5 else { return .needMore }
        let headerBytes = [UInt8](rawBuffer.prefix(5))
        let type = headerBytes[0]
        let length = (Int(headerBytes[3]) << 8) | Int(headerBytes[4])
        guard rawBuffer.count >= 5 + length else { return .needMore }
        let record = Data(rawBuffer.prefix(5 + length))
        rawBuffer.removeFirst(5 + length)

        switch type {
        case 0x17:
            guard let layer else { return .needMore }
            if let decoded = layer.decode(record) {
                RestlsLog.write("recv restls data=\(decoded.data.count)B "
                    + "command=\(decoded.command) toClient=\(layer.toClientCounter)")
                if layer.writePending {
                    let flushed = layer.clearPendingAndFlush()
                    if !flushed.isEmpty { sendRecords(flushed, completion: { _ in }) }
                }
                for _ in 0..<decoded.command.responseCount {
                    let records = layer.encode(RestlsRecordLayer.randomResponseMagic)
                    if !records.isEmpty { sendRecords(records, completion: { _ in }) }
                }
                return decoded.data.isEmpty ? .consumed : .payload(decoded.data)
            }
            // 不是 Restls 记录：mihomo listener 会把目标站点的握手后记录
            // （NewSessionTicket / 加密 alert 等）原样转发过来。用握手期导出的
            // TLS 1.3 serverApp 密钥做 AEAD 解密验真：MAC 不匹配必须报错断连
            // （alertBadRecordMAC），加密 close_notify 触发 EOF，其余真实外源记录
            // 才推进下行计数器并忽略。
            var innerType: UInt8 = 0
            guard let plain = tls.decryptServerAppRecord(record, innerType: &innerType) else {
                fail(DialerError.transport("Restls: 外源 TLS 记录解密失败 (alertBadRecordMAC)"))
                return .consumed
            }
            if innerType == 0x15 {
                if plain.count >= 2 {
                    let desc = plain[plain.startIndex + 1]
                    if desc == 0 {
                        closed = true
                    } else {
                        fail(DialerError.transport("Restls: 收到加密 alert desc=\(desc)"))
                    }
                } else {
                    closed = true
                }
                return .consumed
            }
            RestlsLog.write("recv foreign record \(record.count)B type=\(type) inner=\(innerType)")
            layer.noteForeignRecord()
            return .consumed
        case 0x15:
            // 明文 alert：只可能是 listener 缓存的 close_notify。
            if length >= 2, headerBytes.count == 5 {
                let desc = [UInt8](record)[6]
                if desc != 0 {
                    fail(DialerError.transport("Restls: 服务端发送 alert desc=\(desc)"))
                } else {
                    closed = true
                }
            } else {
                closed = true
            }
            return .consumed
        case 0x14:
            // 握手已经结束；迟到的兼容 CCS 不参与 Restls 记录，但仍占记录计数。
            layer?.noteForeignRecord()
            return .consumed
        default:
            fail(DialerError.transport("Restls: 未知记录类型 \(type)"))
            return .consumed
        }
    }

    private func fillBuffer() {
        guard pendingReceive != nil, !closed, failure == nil else { return }
        tls.receiveMaximumLength(65536) { [weak self] data, done, error in
            guard let self else { return }
            self.workQueue.async {
                if let error {
                    self.fail(RestlsStream.wrap(error, phase: "Restls 读取"))
                    return
                }
                if let data, !data.isEmpty { self.rawBuffer.append(data) }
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

    // MARK: - 失败处理

    private func fail(_ error: Error) {
        lock.lock()
        if failure == nil { failure = error }
        let handler = onFailure
        lock.unlock()
        if let completion = pendingReceive {
            pendingReceive = nil
            completion(nil, true, error)
        }
        handler?(error)
        tls.cancel()
    }

    private static func wrap(_ error: Error, phase: String) -> Error {
        if let dialer = error as? DialerError { return dialer }
        return DialerError.transport("\(phase)：\(error.localizedDescription)")
    }
}

/// 握手盒（RealityTLS 的 hook 与 RestlsStream 之间传递 client Finished 原文）。
final class RestlsHandshakeBlock: @unchecked Sendable {
    private let lock = NSLock()
    private var value: Data?
    func set(_ record: Data) {
        lock.lock(); value = record; lock.unlock()
    }
    func get() -> Data? {
        lock.lock(); defer { lock.unlock() }
        return value
    }
}

/// ClientHello 的 key_share 解析 + Restls session_id 计算。
enum RestlsSessionId {
    /// 照 restls-client-go `generateSessionIDForTLS13`：
    /// 对 ClientHello 中按出现顺序的每个 key_share 写 group(2B BE) + key_exchange，
    /// 再写每个 PSK identity 的 label；整体做 BLAKE3 keyed hash，取前 16 字节
    /// 写入 session_id 前 16 字节（后 16 字节保持 ClientHello 里的占位 0）。
    static func compute(hello: Data, secret: [UInt8]) -> Data? {
        let bytes = [UInt8](hello)
        guard bytes.count >= 4 + 2 + 32 + 1, bytes[0] == 0x01 else { return nil }
        var offset = 4 + 2 + 32
        let sessionIdLength = Int(bytes[offset])
        offset += 1 + sessionIdLength
        guard offset + 2 <= bytes.count else { return nil }
        let cipherSuitesLength = (Int(bytes[offset]) << 8) | Int(bytes[offset + 1])
        offset += 2 + cipherSuitesLength
        guard offset + 1 <= bytes.count else { return nil }
        let compressionLength = Int(bytes[offset])
        offset += 1 + compressionLength
        guard offset + 2 <= bytes.count else { return nil }
        let extensionsLength = (Int(bytes[offset]) << 8) | Int(bytes[offset + 1])
        offset += 2
        guard offset + extensionsLength <= bytes.count else { return nil }
        let extensionsEnd = offset + extensionsLength

        var materials = [UInt8]()
        while offset + 4 <= extensionsEnd {
            let extType = (Int(bytes[offset]) << 8) | Int(bytes[offset + 1])
            let extLength = (Int(bytes[offset + 2]) << 8) | Int(bytes[offset + 3])
            let bodyStart = offset + 4
            guard bodyStart + extLength <= extensionsEnd else { return nil }
            if extType == 0x0033 {  // key_share
                guard extLength >= 2 else { return nil }
                let listLength = (Int(bytes[bodyStart]) << 8) | Int(bytes[bodyStart + 1])
                var cursor = bodyStart + 2
                let listEnd = cursor + listLength
                guard listEnd <= bodyStart + extLength else { return nil }
                while cursor + 4 <= listEnd {
                    let group = (Int(bytes[cursor]) << 8) | Int(bytes[cursor + 1])
                    let keyLength = (Int(bytes[cursor + 2]) << 8) | Int(bytes[cursor + 3])
                    cursor += 4
                    guard cursor + keyLength <= listEnd else { return nil }
                    materials.append(UInt8((group >> 8) & 0xff))
                    materials.append(UInt8(group & 0xff))
                    materials.append(contentsOf: bytes[cursor..<(cursor + keyLength)])
                    cursor += keyLength
                }
            } else if extType == 0x0029 {  // pre_shared_key（本实现不发，但按规范算进去）
                if extLength >= 2 {
                    let listLength = (Int(bytes[bodyStart]) << 8) | Int(bytes[bodyStart + 1])
                    var cursor = bodyStart + 2
                    let listEnd = cursor + listLength
                    guard listEnd <= bodyStart + extLength else { return nil }
                    while cursor + 2 <= listEnd {
                        let labelLength = (Int(bytes[cursor]) << 8) | Int(bytes[cursor + 1])
                        cursor += 2
                        guard cursor + labelLength + 4 <= listEnd else { return nil }
                        materials.append(contentsOf: bytes[cursor..<(cursor + labelLength)])
                        cursor += labelLength + 4
                    }
                }
            }
            offset = bodyStart + extLength
        }
        let digest = Blake3.keyed(key: secret, data: materials)
        var sessionId = Data(digest[0..<16])
        var tail = [UInt8](repeating: 0, count: 16)
        if SecRandomCopyBytes(kSecRandomDefault, tail.count, &tail) != errSecSuccess {
            for i in 0..<tail.count { tail[i] = UInt8.random(in: 0...255) }
        }
        sessionId.append(contentsOf: tail)
        return sessionId
    }
}
