import Foundation
import FlameShared

@main
struct CrashWitnessesMain {
    static func main() {
        let args = CommandLine.arguments
        guard args.count >= 2 else {
            fputs("Usage: CrashWitnesses <id>\n", stderr)
            exit(2)
        }
        switch args[1] {
        case "CRASH-01":
            // ProxyProviderLoader.swift:26: Int64(Double("nan")) fatal trap
            _ = SubscriptionUserinfo.parse(header: "upload=nan; total=100")
        case "CRASH-02":
            // RuleSet.swift:206: RuleSetIndex crafted 55-byte .idx with OOB offset -> traps in contains()
            var d = Data()
            d.append(contentsOf: Array("RSX1".utf8))
            var v: UInt32 = 1
            d.append(Data(bytes: &v, count: 4))
            var mtime: Double = 100.0
            d.append(Data(bytes: &mtime, count: 8))
            var size: Int64 = 10
            d.append(Data(bytes: &size, count: 8))
            var fp: UInt64 = 0
            d.append(Data(bytes: &fp, count: 8))
            var count: UInt32 = 1
            d.append(Data(bytes: &count, count: 4))
            var blobLen: UInt32 = 1
            d.append(Data(bytes: &blobLen, count: 4))
            // Entry: hash(8) + offset(4)=9999 + len(2)=10 + kind(1)=0 = 15 bytes
            var hash: UInt64 = 0
            d.append(Data(bytes: &hash, count: 8))
            var off: UInt32 = 9999
            d.append(Data(bytes: &off, count: 4))
            var len: UInt16 = 10
            d.append(Data(bytes: &len, count: 2))
            d.append(0)
            d.append(0x61) // 1 byte blob
            let idx = RuleSetIndex(data: d, mtime: 100.0, size: 10)!
            _ = idx.contains("a.com")
        case "CRASH-03":
            // MMDB.swift:570: 2-byte self-pointer 0x20 0x00 right after metadata marker -> infinite recursion
            var d = Data(repeating: 0, count: 32)
            d.append(contentsOf: [0xAB, 0xCD, 0xEF, 0x4D, 0x61, 0x78, 0x4D, 0x69, 0x6E, 0x64, 0x2E, 0x63, 0x6F, 0x6D])
            d.append(contentsOf: [0x20, 0x00]) // pointer to dataSectionStart + 0 == itself!
            _ = MMDBReader(data: d)
        case "CRASH-04":
            // MITMConfig.swift:174: ConfigValue.int on 1e300 -> Double to Int fatal trap
            var issues: [ConfigIssue] = []
            _ = ConfigValue.int(["k": 1e300], "k", path: "k", fallback: 0, issues: &issues)
        case "CRASH-05":
            // QUICCongestionControl.swift:306: CUBIC float-to-Int overflow after long idle
            let cubic = QUICCubicCongestionControl()
            cubic.onPacketsLost(bytes: 1200, packets: 1, now: 1.0)
            cubic.onPacketsAcked(ackedBytes: 1200, packets: 1, now: 2.0) // sets epochStart = 2.0
            cubic.onPacketsAcked(ackedBytes: 1200, packets: 1, now: 600_000.0)
        default:
            fputs("Unknown crash id: \(args[1])\n", stderr)
            exit(2)
        }
        // If we reach here, the crash did NOT reproduce
        exit(0)
    }
}
