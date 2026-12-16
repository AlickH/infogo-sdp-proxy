import Foundation
import Network

final class PhysicalPath: @unchecked Sendable {
    static let shared = PhysicalPath()
    var interface: NWInterface? { nil }
    @discardableResult
    static func bind(_ fd: Int32, family: Int32 = AF_INET) -> Bool { false }
}

enum SharedStore {
    static var dataDirectory: URL? { nil }
}

final class HostsResolver: @unchecked Sendable {
    enum Hit {
        case ipv4([String])
        case upstream(String)
        case none
    }
    func configure(entries: [(host: String, value: String)], readEtcHosts: Bool) {}
    func lookup(_ domain: String) -> Hit { .none }
}

private func check(_ cond: Bool, _ msg: String) {
    if !cond {
        fputs("FAIL: \(msg)\n", stderr)
        exit(1)
    }
    print("PASS: \(msg)")
}

/// Build a minimal DNS response with A record + optional EDNS0 OPT RR (type 41).
private func makeAResponse(txID: UInt16, domain: String, ip: [UInt8], ttl: UInt32, includeOPT: Bool) -> Data {
    var d = Data()
    d.append(UInt8(txID >> 8)); d.append(UInt8(txID & 0xFF))
    d.append(contentsOf: [0x81, 0x80]) // QR=1, RD=1, RA=1, NOERROR
    d.append(contentsOf: [0x00, 0x01]) // QDCOUNT=1
    d.append(contentsOf: [0x00, 0x01]) // ANCOUNT=1
    d.append(contentsOf: [0x00, 0x00]) // NSCOUNT=0
    d.append(contentsOf: [0x00, includeOPT ? 0x01 : 0x00]) // ARCOUNT
    // Question
    for label in domain.split(separator: ".") {
        d.append(UInt8(label.utf8.count))
        d.append(contentsOf: label.utf8)
    }
    d.append(0x00)
    d.append(contentsOf: [0x00, 0x01, 0x00, 0x01]) // A, IN
    // Answer (compressed name 0xC0 0x0C)
    d.append(contentsOf: [0xC0, 0x0C])
    d.append(contentsOf: [0x00, 0x01, 0x00, 0x01]) // A, IN
    d.append(UInt8((ttl >> 24) & 0xFF))
    d.append(UInt8((ttl >> 16) & 0xFF))
    d.append(UInt8((ttl >> 8) & 0xFF))
    d.append(UInt8(ttl & 0xFF))
    d.append(contentsOf: [0x00, 0x04])
    d.append(contentsOf: ip)
    if includeOPT {
        // Root name 0x00, type=41 (0x0029), class=4096 (0x1000), extRCODE/DO TTL=0x00008000, rdlen=0
        d.append(0x00)
        d.append(contentsOf: [0x00, 0x29, 0x10, 0x00])
        d.append(contentsOf: [0x00, 0x00, 0x80, 0x00])
        d.append(contentsOf: [0x00, 0x00])
    }
    return d
}

/// Build an NXDOMAIN response with an SOA record in Authority section.
private func makeNXDomainWithSOA(txID: UInt16, domain: String, soaTTL: UInt32, soaMinimum: UInt32) -> Data {
    var d = Data()
    d.append(UInt8(txID >> 8)); d.append(UInt8(txID & 0xFF))
    d.append(contentsOf: [0x81, 0x83]) // NXDOMAIN (rcode=3)
    d.append(contentsOf: [0x00, 0x01]) // QDCOUNT=1
    d.append(contentsOf: [0x00, 0x00]) // ANCOUNT=0
    d.append(contentsOf: [0x00, 0x01]) // NSCOUNT=1
    d.append(contentsOf: [0x00, 0x00]) // ARCOUNT=0
    for label in domain.split(separator: ".") {
        d.append(UInt8(label.utf8.count))
        d.append(contentsOf: label.utf8)
    }
    d.append(0x00)
    d.append(contentsOf: [0x00, 0x01, 0x00, 0x01])
    // Authority SOA
    d.append(contentsOf: [0xC0, 0x0C])
    d.append(contentsOf: [0x00, 0x06, 0x00, 0x01]) // SOA, IN
    d.append(UInt8((soaTTL >> 24) & 0xFF))
    d.append(UInt8((soaTTL >> 16) & 0xFF))
    d.append(UInt8((soaTTL >> 8) & 0xFF))
    d.append(UInt8(soaTTL & 0xFF))
    // RDATA: mname(1 byte 0x00) + rname(1 byte 0x00) + 5x uint32 (20 bytes) = 22 bytes
    d.append(contentsOf: [0x00, 22])
    d.append(0x00); d.append(0x00)
    for _ in 0..<4 { d.append(contentsOf: [0x00, 0x00, 0x00, 0x01]) }
    d.append(UInt8((soaMinimum >> 24) & 0xFF))
    d.append(UInt8((soaMinimum >> 16) & 0xFF))
    d.append(UInt8((soaMinimum >> 8) & 0xFF))
    d.append(UInt8(soaMinimum & 0xFF))
    return d
}

@main
struct DNSCacheSelfTest {
    static func main() {
        // 1. TTL decrement & txID rewrite & EDNS0 OPT preservation
        let resp = makeAResponse(txID: 0x1122, domain: "example.com", ip: [93, 184, 216, 34], ttl: 120, includeOPT: true)
        let rewritten = DnsMessage.rewriteIDAndDecrementTTL(resp, txID: 0xABCD, elapsedSeconds: 35)
        check(DnsMessage.be16(rewritten, 0) == 0xABCD, "txID rewritten to 0xABCD")
        // Answer TTL is right before rdlen(2) + ip(4) + OPT(11) = last 17 bytes -> TTL at count - 17 - 4
        let ansTTLOffset = rewritten.count - 11 - 4 - 2 - 4
        check(DnsMessage.be32(rewritten, ansTTLOffset) == 85, "Answer TTL decremented 120 - 35 = 85")
        // OPT TTL/extRCODE at count - 6 .. count - 2 must remain 0x00008000
        let optTTLOffset = rewritten.count - 6
        check(DnsMessage.be32(rewritten, optTTLOffset) == 0x00008000, "EDNS0 OPT (type 41) TTL/flags untouched")

        // 2. Negative cache SOA minimum
        let nx = makeNXDomainWithSOA(txID: 0x0001, domain: "nope.test", soaTTL: 600, soaMinimum: 45)
        if let info = DnsMessage.extractCacheTTL(nx) {
            check(info.cacheable && info.ttl == 45, "NXDOMAIN SOA minimum=45 extracted")
        } else {
            check(false, "extractCacheTTL failed for NXDOMAIN")
        }

        // 3. Non-cacheable SERVFAIL and TC=1
        var sf = resp
        sf[3] = 0x82 // rcode=2 (SERVFAIL)
        check(DnsMessage.extractCacheTTL(sf)?.cacheable == false, "SERVFAIL is not cacheable")
        var tc = resp
        tc[2] = 0x83 // TC=1
        check(DnsMessage.extractCacheTTL(tc)?.cacheable == false, "TC=1 is not cacheable")

        // 4. LRU eviction
        let lru = DNSResponseCache(capacity: 2, serveStaleEnabled: true, staleWindow: 3600)
        let rA = makeAResponse(txID: 1, domain: "a.test", ip: [1, 1, 1, 1], ttl: 60, includeOPT: false)
        let rB = makeAResponse(txID: 2, domain: "b.test", ip: [2, 2, 2, 2], ttl: 60, includeOPT: false)
        let rC = makeAResponse(txID: 3, domain: "c.test", ip: [3, 3, 3, 3], ttl: 60, includeOPT: false)
        let t0 = Date()
        lru.insert(key: "a.test|1|1", response: rA, now: t0)
        lru.insert(key: "b.test|1|1", response: rB, now: t0)
        // Touch a.test so b.test becomes LRU
        if case .hit = lru.lookup(key: "a.test|1|1", txID: 10, now: t0.addingTimeInterval(1)) {
            check(true, "a.test cache hit")
        } else {
            check(false, "a.test should hit")
        }
        lru.insert(key: "c.test|1|1", response: rC, now: t0.addingTimeInterval(2))
        if case .miss = lru.lookup(key: "b.test|1|1", txID: 11, now: t0.addingTimeInterval(2)) {
            check(true, "b.test evicted as LRU")
        } else {
            check(false, "b.test should have been evicted")
        }

        // 5. Serve-stale returns TTL=1 and clear() empties cache
        if case .stale(let staleResp) = lru.lookup(key: "a.test|1|1", txID: 0x2233, now: t0.addingTimeInterval(120)) {
            check(DnsMessage.be16(staleResp, 0) == 0x2233, "stale response txID rewritten")
            let ansOff = staleResp.count - 4 - 2 - 4
            check(DnsMessage.be32(staleResp, ansOff) == 1, "stale response TTL forced to 1")
        } else {
            check(false, "expected stale hit for expired entry within staleWindow")
        }
        lru.clear()
        check(lru.stats().count == 0, "clear() empties cache")

        // 6. Singleflight coalescing via DnsProxy.handle (50 concurrent queries -> 1 upstream call)
        let pool = FakeIPPool()
        let proxy = DnsProxy(pool: pool, upstreams: ["1.1.1.1"])
        let callLock = NSLock()
        nonisolated(unsafe) var upstreamCalls = 0
        proxy.testUpstreamOverride = { query, domain, completion in
            callLock.lock(); upstreamCalls += 1; callLock.unlock()
            DispatchQueue.global().asyncAfter(deadline: .now() + 0.05) {
                let txID = DnsMessage.be16(query, 0)
                completion(makeAResponse(txID: txID, domain: domain, ip: [93, 184, 216, 34], ttl: 60, includeOPT: false))
            }
        }
        let sfGroup = DispatchGroup()
        nonisolated(unsafe) var okResponses = 0
        for i in 0..<50 {
            sfGroup.enter()
            let tx = UInt16(1000 + i)
            var q = DnsMessage.buildQuery("sf.example.com")
            q[0] = UInt8(tx >> 8); q[1] = UInt8(tx & 0xFF)
            _ = proxy.handle(query: q) { resp in
                if let resp, DnsMessage.be16(resp, 0) == tx {
                    callLock.lock(); okResponses += 1; callLock.unlock()
                }
                sfGroup.leave()
            }
        }
        sfGroup.wait()
        check(okResponses == 50, "singleflight delivered all 50 responses with matching txID (\(okResponses)/50)")
        check(upstreamCalls == 1, "singleflight coalesced 50 concurrent queries into 1 upstream call (got \(upstreamCalls))")
        let m = proxy.metrics()
        let merged = (m["inflightMerged"] as? Int) ?? 0
        check(merged == 49, "inflightMerged == 49 (got \(merged))")

        // Second query hits cache -> upstreamCalls stays 1
        let hitSem = DispatchSemaphore(value: 0)
        var qHit = DnsMessage.buildQuery("sf.example.com")
        qHit[0] = 0x55; qHit[1] = 0x66
        nonisolated(unsafe) var hitOK = false
        _ = proxy.handle(query: qHit) { resp in
            if let resp, DnsMessage.be16(resp, 0) == 0x5566 { hitOK = true }
            hitSem.signal()
        }
        _ = hitSem.wait(timeout: .now() + 2)
        check(hitOK && upstreamCalls == 1, "subsequent query served from cache without upstream call")

        // 7. P1: FakeIPPool O(1) LRU eviction, active-IP skip, and persistence round-trip
        let tmpFile = FileManager.default.temporaryDirectory
            .appendingPathComponent("fakeip-lru-test-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: tmpFile) }
        let smallPool = FakeIPPool(capacity: 4, fileURL: tmpFile)
        let ip1 = smallPool.allocate(domain: "d1.test")!
        let ip2 = smallPool.allocate(domain: "d2.test")!
        let ip3 = smallPool.allocate(domain: "d3.test")!
        let ip4 = smallPool.allocate(domain: "d4.test")!
        check(smallPool.count == 4 && smallPool.evictionCount == 0, "FakeIPPool filled to capacity 4")
        // Touch d1 via fast-path IPv4 lookup so d2 becomes the LRU tail
        let ip1U32 = IPPrefix.parseIP(ip1)!
        check(smallPool.lookup(fakeIPv4: ip1U32)?.domain == "d1.test", "touch d1 via lookup(fakeIPv4:)")
        // Allocate d5 -> should evict d2 and reuse ip2
        let ip5 = smallPool.allocate(domain: "d5.test")
        check(ip5 == ip2 && smallPool.evictionCount == 1, "LRU evicted d2 and reused \(ip2)")
        check(smallPool.lookup(fakeIP: ip1)?.domain == "d1.test", "d1 preserved after touch")
        check(smallPool.lookup(fakeIP: ip2)?.domain == "d5.test", "ip2 now maps to d5.test")

        // Mark d3 (now oldest) as active -> allocating d6 should skip d3 and evict d4
        let ip3U32 = IPPrefix.parseIP(ip3)!
        smallPool.isIPInUse = { $0 == ip3U32 }
        let ip6 = smallPool.allocate(domain: "d6.test")
        check(ip6 == ip4 && smallPool.evictionCount == 2, "isIPInUse skipped active d3 and evicted d4")
        check(smallPool.lookup(fakeIP: ip3)?.domain == "d3.test", "active d3 remained intact")

        // All active -> allocate returns nil (SERVFAIL)
        smallPool.isIPInUse = { _ in true }
        check(smallPool.allocate(domain: "d7.test") == nil, "all-active full pool returns nil")
        smallPool.isIPInUse = nil

        // Persistence round-trip preserves mappings and LRU order
        smallPool.setRealIPs(domain: "d5.test", ips: ["1.2.3.4"])
        smallPool.flushToDiskForTesting()
        let reloaded = FakeIPPool(capacity: 4, fileURL: tmpFile)
        check(reloaded.count == 4, "reloaded pool has 4 entries")
        check(reloaded.lookup(fakeIP: ip2)?.domain == "d5.test"
              && reloaded.lookup(fakeIP: ip2)?.realIPs == ["1.2.3.4"],
              "reloaded pool preserved mapping and realIPs")

        // 8. P2: IPv6 Fake-IP (rewriteAAAARecord, FakeIPPool IPv6 LRU, DnsProxy fakeIPv6, makeIPv6Settings)
        let q6 = DnsMessage.buildQuery("ipv6.example.com", qtype: 28)
        let sampleFake6: [UInt8] = [0xFD, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x00, 0x00,
                                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02]
        let aaaaResp = DnsMessage.rewriteAAAARecord(q6, ip6: sampleFake6, ttl: 60)
        check(aaaaResp != nil, "P2: rewriteAAAARecord produces non-nil response")
        let parsedAAAA = DnsMessage.parseAnswers(aaaaResp!)
        check(parsedAAAA.count == 1 && parsedAAAA[0].ip == "fdfe:dcba:9876::2" && parsedAAAA[0].ttl == 60,
              "P2: DnsMessage.parseAnswers decodes AAAA fdfe:dcba:9876::2 (got \(parsedAAAA.first?.ip ?? "nil"))")

        // isFakeIPv6 boundary checks
        check(FakeIPPool.isFakeIPv6(sampleFake6), "P2: isFakeIPv6 accepts fdfe:dcba:9876::2")
        check(!FakeIPPool.isFakeIPv6([0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
              "P2: isFakeIPv6 rejects 2001:db8::1")
        check(!FakeIPPool.isFakeIPv6([0xFD, 0xFE, 0xDC, 0xBA, 0x98, 0x77, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]),
              "P2: isFakeIPv6 rejects fdfe:dcba:9877::2")
        check(!FakeIPPool.isFakeIPv6([0xFD, 0xFE]), "P2: isFakeIPv6 rejects short byte array")

        // FakeIPPool IPv6 allocation, reverse lookup & O(1) LRU eviction
        let v6Pool = FakeIPPool(capacity: 4, capacity6: 3, fileURL: nil)
        let v6a = v6Pool.allocateIPv6(domain: "a.v6.test")!
        let v6b = v6Pool.allocateIPv6(domain: "b.v6.test")!
        _ = v6Pool.allocateIPv6(domain: "c.v6.test")!
        check(IPv6Prefix.string(v6a) == "fdfe:dcba:9876::2", "P2: first fake IPv6 skips ::0 and ::1 -> ::2")
        check(v6Pool.count6 == 3 && v6Pool.evictionCount6 == 0, "P2: IPv6 pool filled to capacity 3")
        v6Pool.setRealIPv6s(domain: "a.v6.test", ips: ["2606:2800:220:1:248:1893:25c8:1946"])
        let hitV6a = v6Pool.lookup(fakeIPv6: v6a)
        check(hitV6a?.domain == "a.v6.test" && hitV6a?.realIPs6.first == "2606:2800:220:1:248:1893:25c8:1946",
              "P2: lookup(fakeIPv6:) returns domain+realIPs6 and touches LRU")
        let v6d = v6Pool.allocateIPv6(domain: "d.v6.test")
        check(v6d == v6b && v6Pool.evictionCount6 == 1, "P2: IPv6 LRU evicted b.v6.test and reused its IP")
        check(v6Pool.lookup(fakeIPv6: v6b)?.domain == "d.v6.test", "P2: reused IPv6 maps to d.v6.test")

        // DnsProxy fakeIPv6 default OFF -> NODATA; ON -> fake AAAA and NOT cached in DNSResponseCache
        let v6Proxy = DnsProxy(pool: FakeIPPool(capacity: 16, capacity6: 16, fileURL: nil), upstreams: ["1.1.1.1"])
        v6Proxy.decide = { _, _ in .proxy }
        check(!v6Proxy.isFakeIPv6Enabled, "P2: fakeIPv6 defaults to false")

        let semOff = DispatchSemaphore(value: 0)
        nonisolated(unsafe) var offResp: Data?
        _ = v6Proxy.handle(query: q6) { resp in offResp = resp; semOff.signal() }
        _ = semOff.wait(timeout: .now() + 2)
        check(offResp != nil && DnsMessage.parseAnswers(offResp!).isEmpty && DnsMessage.responseCode(offResp!) == 0,
              "P2: fakeIPv6=false returns NODATA for proxy AAAA")

        v6Proxy.setFakeIPv6Enabled(true)
        let cacheCountBefore = (v6Proxy.metrics()["cacheCount"] as? Int) ?? -1
        let semOn = DispatchSemaphore(value: 0)
        nonisolated(unsafe) var onResp: Data?
        _ = v6Proxy.handle(query: q6) { resp in onResp = resp; semOn.signal() }
        _ = semOn.wait(timeout: .now() + 2)
        let onAns = onResp.map { DnsMessage.parseAnswers($0) } ?? []
        let cacheCountAfter = (v6Proxy.metrics()["cacheCount"] as? Int) ?? -1
        check(onAns.count == 1 && onAns[0].ip == "fdfe:dcba:9876::2",
              "P2: fakeIPv6=true returns synthetic AAAA fdfe:dcba:9876::2")
        check(cacheCountBefore == cacheCountAfter,
              "P2: synthetic fake AAAA is NOT inserted into DNSResponseCache (\(cacheCountBefore) -> \(cacheCountAfter))")

        // makeIPv6Settings with fakeIPv6 flag
        let noV6 = makeIPv6Settings(engines: [], extraExcludes: [], fakeIPv6: false)
        check(noV6 == nil, "P2: makeIPv6Settings returns nil when no v6 engines and fakeIPv6=false")
        let withV6 = makeIPv6Settings(engines: [], extraExcludes: [], fakeIPv6: true)
        check(withV6 != nil
              && withV6?.addresses == ["fdfe:dcba:9876::1"]
              && withV6?.includedRoutes?.contains(where: {
                  $0.destinationAddress == "fdfe:dcba:9876::"
                  && $0.destinationNetworkPrefixLength.intValue == 64
              }) == true,
              "P2: makeIPv6Settings(fakeIPv6: true) adds fdfe:dcba:9876::1/64 and fdfe:dcba:9876::/64 route")

        // 9. noDataResponse strips EDNS0 OPT additional section (no trailing extra bytes)
        var qWithOPT = DnsMessage.buildQuery("google.com", qtype: 65)
        let qNoOPTLen = qWithOPT.count
        qWithOPT[10] = 0x00; qWithOPT[11] = 0x01 // ARCOUNT = 1
        // Append 11-byte EDNS0 OPT record (root name 0x00, type=41, UDP=4096, ext=0, rdlen=0)
        qWithOPT.append(contentsOf: [0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        let nodataClean = DnsMessage.noDataResponse(qWithOPT)
        check(nodataClean != nil && nodataClean!.count == qNoOPTLen && DnsMessage.be16(nodataClean!, 10) == 0,
              "noDataResponse strips EDNS0 OPT trailing bytes (len=\(nodataClean?.count ?? -1), expected=\(qNoOPTLen))")

        // 10. proxyFast returns FakeIP immediately without querying upstream
        let fastProxy = DnsProxy(pool: FakeIPPool(capacity: 16, capacity6: 16, fileURL: nil), upstreams: ["1.1.1.1"])
        fastProxy.decide = { _, _ in .proxyFast }
        nonisolated(unsafe) var upstreamCalled = false
        fastProxy.testUpstreamOverride = { _, _, cb in
            upstreamCalled = true
            cb(nil)
        }
        let qFast = DnsMessage.buildQuery("fast.example.com", qtype: 1)
        let semFast = DispatchSemaphore(value: 0)
        nonisolated(unsafe) var fastResp: Data?
        _ = fastProxy.handle(query: qFast) { resp in fastResp = resp; semFast.signal() }
        _ = semFast.wait(timeout: .now() + 2)
        let fastAns = fastResp.map { DnsMessage.parseAnswers($0) } ?? []
        check(!upstreamCalled && fastAns.count == 1 && fastAns[0].ip.hasPrefix("198.18."),
              "proxyFast returns FakeIP immediately without upstream query (\(fastAns.first?.ip ?? "nil"))")

        print("ALL DNS CACHE TESTS PASSED")
    }
}
