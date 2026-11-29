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
        for line in scheme.split(separator: "\n").prefix(256) {
            let parts = line.split(separator: "=", maxSplits: 1).map(String.init)
            guard parts.count == 2 else { continue }
            if parts[0] == "stop" {
                newStop = UInt32(parts[1])
                continue
            }
            guard let pkt = UInt32(parts[0]) else { continue }
            var items: [Item] = []
            for token in parts[1].split(separator: ",").prefix(64) {
                if token == "c" {
                    items.append(.check)
                    continue
                }
                let bounds = token.split(separator: "-").compactMap { Int($0) }
                guard bounds.count == 2 else { continue }
                let lo = min(bounds[0], bounds[1])
                let hi = min(max(bounds[0], bounds[1]), 65535)
                guard lo > 0, lo <= 65535 else { continue }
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

    /// 认证阶段的填充长度：规则 0 的第一个区间下限（默认 30，封顶 65535）。
    var authPaddingLength: Int {
        for item in rules[0] ?? [] {
            if case .range(let lo, _) = item { return min(max(lo, 0), 65535) }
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

        var offset = 0
        let total = payload.count
        var out = Data(capacity: total + 512)
        for item in spec {
            switch item {
            case .check:
                if offset >= total { return out }
            case .range(let lo, let hi):
                let l = hi > lo ? Int.random(in: lo..<hi) : lo
                let remaining = total - offset
                if remaining > l {
                    let s = payload.startIndex + offset
                    out.append(payload[s..<(s + l)])
                    offset += l
                } else if remaining > 0 {
                    let s = payload.startIndex + offset
                    out.append(payload[s..<payload.endIndex])
                    offset = total
                    let paddingLen = l - remaining - 7
                    if paddingLen > 0 {
                        Self.appendWasteFrame(paddingLen, to: &out)
                    }
                } else {
                    Self.appendWasteFrame(l, to: &out)
                }
            }
        }
        if offset < total {
            let s = payload.startIndex + offset
            out.append(payload[s..<payload.endIndex])
        }
        return out
    }

    private static func appendWasteFrame(_ n: Int, to out: inout Data) {
        let clamped = min(max(n, 0), 65535)
        var hdr: (UInt8, UInt8, UInt8, UInt8, UInt8, UInt8, UInt8) = (
            0, 0, 0, 0, 0,
            UInt8((clamped >> 8) & 0xff),
            UInt8(clamped & 0xff)
        )
        withUnsafeBytes(of: &hdr) { out.append(contentsOf: $0) }
        if clamped > 0 {
            out.append(contentsOf: repeatElement(UInt8(0), count: clamped))
        }
    }

    private static func md5Hex(_ s: String) -> String {
        Insecure.MD5.hash(data: Data(s.utf8))
            .map { String(format: "%02x", $0) }
            .joined()
    }
}
