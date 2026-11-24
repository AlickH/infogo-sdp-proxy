import CryptoKit
import Foundation

/// AnyTLS 的客户端填充规则。
///
/// 服务器不校验填充，只校验 `padding-md5`；不匹配时它会下发自己的一套规则。
/// 这里实现的是 anytls-go 的默认规则，目的是让本实现的流量形状与官方客户端一致，
/// 而不是"能不能连上"。
struct AnyTLSPadding {
    private enum Item {
        case check          // `c`：载荷已经发完就停止，否则继续
        case range(Int, Int)
    }

    private var rules: [UInt32: [Item]] = [:]
    private var stop: UInt32 = 0
    private(set) var md5 = ""
    private(set) var rawScheme = ""
    private var counter: UInt32 = 0
    private var sendPadding = true

    private static let defaultScheme = """
    stop=8
    0=30-30
    1=100-400
    2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000
    3=9-9,500-1000
    4=500-1000
    5=500-1000
    6=500-1000
    7=500-1000
    """

    init(scheme: String? = nil) {
        update(scheme: Self.defaultScheme, resetCounter: true)
        if let scheme, !scheme.isEmpty {
            update(scheme: scheme, resetCounter: true)
        }
    }

    mutating func update(scheme: String, resetCounter: Bool = true) {
        var parsed: [UInt32: [Item]] = [:]
        var newStop: UInt32?
        for line in scheme.split(separator: "\n") {
            let parts = line.split(separator: "=", maxSplits: 1).map(String.init)
            guard parts.count == 2 else { continue }
            if parts[0] == "stop" {
                newStop = UInt32(parts[1])
                continue
            }
            guard let pkt = UInt32(parts[0]) else { continue }
            var items: [Item] = []
            for token in parts[1].split(separator: ",") {
                if token == "c" {
                    items.append(.check)
                    continue
                }
                let bounds = token.split(separator: "-").compactMap { Int($0) }
                guard bounds.count == 2 else { continue }
                let lo = min(bounds[0], bounds[1])
                let hi = max(bounds[0], bounds[1])
                guard lo > 0 else { continue }
                items.append(.range(lo, hi))
            }
            parsed[pkt] = items
        }
        guard let newStop, !parsed.isEmpty else { return }
        stop = newStop
        rules = parsed
        md5 = Self.md5Hex(scheme)
        rawScheme = scheme
        if resetCounter {
            counter = 0
            sendPadding = true
        }
    }

    /// 认证阶段的填充长度：规则 0 的第一个区间下限（默认 30）。
    var authPaddingLength: Int {
        for item in rules[0] ?? [] {
            if case .range(let lo, _) = item { return lo }
        }
        return 0
    }

    /// 把一段已编码的帧按当前包序号做填充，返回值整段写到连接上。
    mutating func shape(_ payload: Data) -> Data {
        guard sendPadding else { return payload }
        counter += 1
        let pkt = counter
        if pkt >= stop { sendPadding = false; return payload }
        guard let spec = rules[pkt] else { return payload }

        var body = payload
        var out = Data()
        for item in spec {
            switch item {
            case .check:
                if body.isEmpty { return out }
            case .range(let lo, let hi):
                let l = hi > lo ? Int.random(in: lo..<hi) : lo
                if body.count > l {
                    out.append(body.prefix(l))
                    body.removeFirst(l)
                } else if !body.isEmpty {
                    let paddingLen = l - body.count - 7
                    if paddingLen > 0 {
                        body.append(Self.wasteFrame(paddingLen))
                    }
                    out.append(body)
                    body = Data()
                } else {
                    out.append(Self.wasteFrame(l))
                }
            }
        }
        if !body.isEmpty { out.append(body) }
        return out
    }

    private static func wasteFrame(_ n: Int) -> Data {
        var out = Data(capacity: 7 + n)
        out.append(0)                        // cmdWaste
        out.append(contentsOf: [0, 0, 0, 0]) // sid
        out.append(UInt8((n >> 8) & 0xff))
        out.append(UInt8(n & 0xff))
        out.append(Data(repeating: 0, count: n))
        return out
    }

    private static func md5Hex(_ s: String) -> String {
        Insecure.MD5.hash(data: Data(s.utf8))
            .map { String(format: "%02x", $0) }
            .joined()
    }
}
