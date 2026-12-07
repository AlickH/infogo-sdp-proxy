import Foundation
import Darwin

/// 纯沙盒可用的局域网设备名称与型号发现服务（无需本地后台服务 / root 权限）。
///
/// 结合四种零特权机制为「局域网代理设备」补充真实设备名称与类型：
/// 1. Bonjour / mDNS 服务浏览（Apple 设备、Mac、电视、NAS、打印机等）
/// 2. 系统反向 DNS / mDNS 解析（`getnameinfo`）
/// 3. 单播 NetBIOS NBSTAT 查询（UDP 137，识别 Windows 电脑名与 Samba 主机名）
/// 4. 单播 iOS `lockdownd` 端口探测（TCP 62078，识别未广播 Bonjour 的 iPhone / iPad）
@MainActor
final class LANProxyDeviceDiscovery: ObservableObject {
    static let shared = LANProxyDeviceDiscovery()

    struct Info: Equatable, Sendable {
        var name: String?
        var model: String?
        var osHint: String?
    }

    @Published private(set) var infoByIP: [String: Info] = [:]

    private let engine = Engine()

    private init() {
        engine.onUpdate = { [weak self] ip, info in
            Task { @MainActor [weak self] in
                guard let self else { return }
                if self.infoByIP[ip] != info {
                    self.infoByIP[ip] = info
                }
            }
        }
    }

    func start() {
        engine.start()
    }

    func stop() {
        engine.stop()
    }

    func rescan(ips: [String]) {
        engine.rescan()
        for ip in ips {
            engine.probeIfNeeded(ip: ip, force: true)
        }
    }

    func probeIfNeeded(ip: String, force: Bool = false) {
        engine.probeIfNeeded(ip: ip, force: force)
    }

    /// 轻量反向 DNS 名称刷新（供 3 秒轮询调用）：
    /// 仅走系统 `getnameinfo`（命中 `mDNSResponder` 缓存耗时 <1ms），不触发 NetBIOS/TCP 62078 主动探测；
    /// 内置同 IP 防重入与反查失败 60 秒退避，避免不支持反查的设备反复超时。
    func refreshReverseDNS(ip: String) {
        engine.refreshReverseDNS(ip: ip)
    }

    nonisolated static func nameRichness(_ name: String) -> Int {
        var score = 0
        if name.contains(".") || name.contains(" ") || name.contains("'") || name.contains("’") {
            score += 2
        }
        if name.unicodeScalars.contains(where: { !$0.isASCII }) {
            score += 2
        }
        return score
    }

    /// 判断名称是否为无可读性的系统内部标识符（如 `_rdlink` / `_remotepairing` 广播的 UUID、纯十六进制串或 MAC 地址）。
    nonisolated static func isOpaqueIdentifierName(_ name: String) -> Bool {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return false }
        if UUID(uuidString: trimmed) != nil { return true }
        if trimmed.count >= 12 {
            var hexCount = 0
            var allHexOrSep = true
            for ch in trimmed {
                if ch.isHexDigit {
                    hexCount += 1
                } else if ch == "-" || ch == ":" {
                    continue
                } else {
                    allHexOrSep = false
                    break
                }
            }
            if allHexOrSep && hexCount >= 12 { return true }
        }
        return false
    }

    /// 将设备显示名或 `.local` 主机名归一化为字母数字小写键（如 `A.Phone` 与 `APhone.local.` 均归一为 `aphone`），
    /// 用于将仅携带 IPv6 地址的 Bonjour 服务显示名关联到对应 IPv4 设备。
    nonisolated static func normalizedHostKey(_ name: String) -> String {
        var s = name.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.hasSuffix(".") { s.removeLast() }
        if s.lowercased().hasSuffix(".local") { s = String(s.dropLast(6)) }
        if s.lowercased().hasSuffix(".lan") { s = String(s.dropLast(4)) }
        let scalars = s.lowercased().unicodeScalars.filter { CharacterSet.alphanumerics.contains($0) }
        return String(String.UnicodeScalarView(scalars))
    }

    // MARK: - 后台发现引擎

    private final class Engine: NSObject, NetServiceBrowserDelegate, NetServiceDelegate, @unchecked Sendable {
        var onUpdate: (@Sendable (String, Info) -> Void)?

        private static let serviceTypes = [
            "_companion-link._tcp.",
            "_airplay._tcp.",
            "_raop._tcp.",
            "_rdlink._tcp.",
            "_remotepairing._tcp.",
            "_device-info._tcp.",
            "_apple-mobdev2._tcp.",
            "_smb._tcp.",
            "_googlecast._tcp.",
            "_hap._tcp.",
            "_ipp._tcp.",
        ]

        private let lock = NSLock()
        private let probeQueue = DispatchQueue(
            label: "com.alick.flame.lanproxy.probe",
            qos: .utility,
            attributes: .concurrent
        )

        private var byIP: [String: Info] = [:]
        private var byHostKey: [String: Info] = [:]
        private var lastProbe: [String: Double] = [:]
        private var inFlightRDNS: Set<String> = []
        private var rdnsFailBackoffUntil: [String: Double] = [:]
        private var browsers: [NetServiceBrowser] = []
        private var activeServices: [NetService] = []
        private var browserThread: Thread?
        private var browserRunLoop: RunLoop?
        private var stopRequested = false

        func start() {
            lock.lock()
            guard browserThread == nil else {
                lock.unlock()
                return
            }
            stopRequested = false
            lock.unlock()

            let thread = Thread { [weak self] in
                self?.runBrowserLoop()
            }
            thread.name = "com.alick.flame.lanproxy.bonjour"
            thread.qualityOfService = .utility
            lock.lock()
            browserThread = thread
            lock.unlock()
            thread.start()
        }

        func stop() {
            lock.lock()
            stopRequested = true
            let rl = browserRunLoop
            let bList = browsers
            let sList = activeServices
            browsers.removeAll()
            activeServices.removeAll()
            browserThread = nil
            browserRunLoop = nil
            lock.unlock()

            if let rl {
                CFRunLoopPerformBlock(rl.getCFRunLoop(), CFRunLoopMode.defaultMode.rawValue) {
                    for b in bList { b.stop() }
                    for s in sList { s.stop() }
                    CFRunLoopStop(rl.getCFRunLoop())
                }
                CFRunLoopWakeUp(rl.getCFRunLoop())
            }
        }

        func rescan() {
            lock.lock()
            lastProbe.removeAll()
            rdnsFailBackoffUntil.removeAll()
            let rl = browserRunLoop
            lock.unlock()

            guard let rl else {
                start()
                return
            }
            CFRunLoopPerformBlock(rl.getCFRunLoop(), CFRunLoopMode.defaultMode.rawValue) { [weak self] in
                guard let self else { return }
                self.lock.lock()
                let oldBrowsers = self.browsers
                let oldServices = self.activeServices
                self.browsers.removeAll()
                self.activeServices.removeAll()
                let stopped = self.stopRequested
                self.lock.unlock()

                for b in oldBrowsers { b.stop() }
                for s in oldServices { s.stop() }
                guard !stopped else { return }

                var created: [NetServiceBrowser] = []
                for svcType in Self.serviceTypes {
                    let browser = NetServiceBrowser()
                    browser.delegate = self
                    browser.schedule(in: rl, forMode: .default)
                    browser.searchForServices(ofType: svcType, inDomain: "local.")
                    created.append(browser)
                }
                self.lock.lock()
                self.browsers = created
                self.lock.unlock()
            }
            CFRunLoopWakeUp(rl.getCFRunLoop())
        }

        func probeIfNeeded(ip: String, force: Bool = false) {
            guard Self.parseIPv4(ip) != nil else { return }
            let now = Date().timeIntervalSince1970
            lock.lock()
            if !force, let last = lastProbe[ip], now - last < 300 {
                lock.unlock()
                return
            }
            if lastProbe.count > 128 {
                lastProbe = lastProbe.filter { now - $0.value < 300 }
            }
            lastProbe[ip] = now
            let existing = byIP[ip]
            lock.unlock()

            let needsName = force || (existing?.name?.isEmpty ?? true)
            let needsModel = force || (existing?.model?.isEmpty ?? true)
            guard needsName || needsModel else { return }

            probeQueue.async { [weak self] in
                guard let self else { return }
                var resolvedName = existing?.name
                if needsName {
                    if let rdns = Self.querySystemReverseDNS(ip: ip), !rdns.isEmpty {
                        resolvedName = rdns
                        self.record(
                            ip: ip,
                            name: rdns,
                            model: Self.modelHintFromHostname(rdns),
                            osHint: Self.osHintFromHostname(rdns)
                        )
                    } else if let nbName = Self.queryNetBIOSName(ip: ip), !nbName.isEmpty {
                        resolvedName = nbName
                        self.record(
                            ip: ip,
                            name: nbName,
                            model: Self.modelHintFromHostname(nbName),
                            osHint: Self.osHintFromHostname(nbName) ?? "Windows"
                        )
                    }
                }
                if needsModel {
                    let alreadyHasModel = resolvedName.flatMap { Self.modelHintFromHostname($0) } != nil
                    if !alreadyHasModel && Self.probeTCPPort(ip: ip, port: 62078, timeoutMs: 200) {
                        self.record(ip: ip, name: nil, model: "iPhone / iPad", osHint: "iOS")
                    }
                }
            }
        }

        func refreshReverseDNS(ip: String) {
            guard Self.parseIPv4(ip) != nil else { return }
            let now = Date().timeIntervalSince1970
            lock.lock()
            if inFlightRDNS.contains(ip) {
                lock.unlock()
                return
            }
            if let until = rdnsFailBackoffUntil[ip], now < until {
                lock.unlock()
                return
            }
            inFlightRDNS.insert(ip)
            lock.unlock()

            probeQueue.async { [weak self] in
                guard let self else { return }
                let rdns = Self.querySystemReverseDNS(ip: ip)
                let finishedAt = Date().timeIntervalSince1970
                self.lock.lock()
                self.inFlightRDNS.remove(ip)
                if let rdns, !rdns.isEmpty {
                    self.rdnsFailBackoffUntil.removeValue(forKey: ip)
                } else {
                    self.rdnsFailBackoffUntil[ip] = finishedAt + 60
                    if self.rdnsFailBackoffUntil.count > 128 {
                        self.rdnsFailBackoffUntil = self.rdnsFailBackoffUntil.filter { finishedAt < $0.value }
                    }
                }
                self.lock.unlock()

                if let rdns, !rdns.isEmpty {
                    self.record(
                        ip: ip,
                        name: rdns,
                        model: Self.modelHintFromHostname(rdns),
                        osHint: Self.osHintFromHostname(rdns)
                    )
                }
            }
        }

        private func runBrowserLoop() {
            let rl = RunLoop.current
            lock.lock()
            if stopRequested {
                lock.unlock()
                return
            }
            browserRunLoop = rl
            var created: [NetServiceBrowser] = []
            for svcType in Self.serviceTypes {
                let browser = NetServiceBrowser()
                browser.delegate = self
                browser.schedule(in: rl, forMode: .default)
                browser.searchForServices(ofType: svcType, inDomain: "local.")
                created.append(browser)
            }
            browsers = created
            lock.unlock()

            while true {
                lock.lock()
                let shouldStop = stopRequested
                lock.unlock()
                if shouldStop { break }
                _ = rl.run(mode: .default, before: Date(timeIntervalSinceNow: 1.0))
            }
        }

        // MARK: - NetServiceBrowserDelegate

        func netServiceBrowser(_ browser: NetServiceBrowser, didFind service: NetService, moreComing: Bool) {
            service.delegate = self
            lock.lock()
            if activeServices.count >= 128 {
                activeServices.removeFirst()
            }
            activeServices.append(service)
            lock.unlock()
            service.schedule(in: RunLoop.current, forMode: .default)
            service.resolve(withTimeout: 3.0)
        }

        // MARK: - NetServiceDelegate

        func netServiceDidResolveAddress(_ sender: NetService) {
            let txt = sender.txtRecordData().map { NetService.dictionary(fromTXTRecord: $0) } ?? [:]
            func txtString(_ keys: [String]) -> String? {
                for key in keys {
                    if let data = txt[key] {
                        let val = Self.decodeLANHostname(Array(data))
                        if !val.isEmpty { return val }
                    }
                }
                return nil
            }

            let svcType = sender.type.lowercased()
            let svcName = sender.name.trimmingCharacters(in: .whitespacesAndNewlines)
            var rawName = txtString(["fn"]) ?? svcName

            if svcType.contains("_apple-mobdev2") || svcType.contains("_rdlink") || svcType.contains("_remotepairing") {
                if let hn = sender.hostName {
                    let stripped = Self.stripLocalSuffix(hn)
                    rawName = LANProxyDeviceDiscovery.isOpaqueIdentifierName(stripped) ? "" : stripped
                } else if svcName.contains("@") || LANProxyDeviceDiscovery.isOpaqueIdentifierName(rawName) {
                    rawName = ""
                }
            } else if svcType.contains("_raop"), let atIdx = svcName.firstIndex(of: "@") {
                let afterAt = String(svcName[svcName.index(after: atIdx)...])
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                if !afterAt.isEmpty {
                    rawName = afterAt
                }
            }
            if LANProxyDeviceDiscovery.isOpaqueIdentifierName(rawName) {
                if let hn = sender.hostName {
                    let stripped = Self.stripLocalSuffix(hn)
                    rawName = LANProxyDeviceDiscovery.isOpaqueIdentifierName(stripped) ? "" : stripped
                } else {
                    rawName = ""
                }
            }

            let rawModel = txtString(["rpMd", "model", "md", "am", "ty"])
            var friendlyModel = rawModel.map { Self.friendlyAppleModel($0) }
            if (friendlyModel?.isEmpty ?? true), !rawName.isEmpty {
                friendlyModel = Self.modelHintFromHostname(rawName)
            }

            var osHint: String? = nil
            if svcType.contains("_apple-mobdev2") {
                osHint = "iOS"
                if friendlyModel == nil { friendlyModel = "iPhone / iPad" }
            } else if svcType.contains("_companion-link") || svcType.contains("_airplay") ||
                        svcType.contains("_device-info") || svcType.contains("_raop") ||
                        svcType.contains("_rdlink") || svcType.contains("_remotepairing") {
                osHint = "Apple"
            } else if svcType.contains("_googlecast") {
                osHint = "Cast"
            } else if svcType.contains("_ipp") {
                osHint = "Printer"
            }

            let finalName = rawName.isEmpty ? nil : rawName
            let hostName = sender.hostName?.trimmingCharacters(in: .whitespacesAndNewlines)
            var hostKeys = Set<String>()
            if let hostName, !hostName.isEmpty {
                let k = LANProxyDeviceDiscovery.normalizedHostKey(hostName)
                if !k.isEmpty { hostKeys.insert(k) }
            }
            if let finalName {
                let k = LANProxyDeviceDiscovery.normalizedHostKey(finalName)
                if !k.isEmpty { hostKeys.insert(k) }
            }
            if !hostKeys.isEmpty {
                recordHostAliases(keys: hostKeys, name: finalName, model: friendlyModel, osHint: osHint)
            }

            let ips = Self.extractIPv4Addresses(from: sender)
            if !ips.isEmpty {
                for ip in ips {
                    record(ip: ip, name: finalName, model: friendlyModel, osHint: osHint)
                }
                cleanupService(sender)
                return
            }

            // 首轮回调可能仅带 IPv6 (fe80::) 地址：不要立即 stop()，保留等待后续 IPv4 回调，
            // 同时异步对 hostName 做 IPv4 正向解析以补齐映射。
            if let hostName, !hostName.isEmpty {
                let capturedName = finalName
                let capturedModel = friendlyModel
                let capturedOS = osHint
                probeQueue.async { [weak self] in
                    guard let self else { return }
                    let resolvedIPs = Self.resolveIPv4Addresses(forHost: hostName)
                    for ip in resolvedIPs {
                        self.record(ip: ip, name: capturedName, model: capturedModel, osHint: capturedOS)
                    }
                }
            }
        }

        func netService(_ sender: NetService, didNotResolve errorDict: [String: NSNumber]) {
            cleanupService(sender)
        }

        private func cleanupService(_ service: NetService) {
            service.stop()
            lock.lock()
            activeServices.removeAll { $0 === service }
            lock.unlock()
        }

        private func recordHostAliases(keys: Set<String>, name: String?, model: String?, osHint: String?) {
            let safeName = name.flatMap { LANProxyDeviceDiscovery.isOpaqueIdentifierName($0) ? nil : $0 }
            var upgraded: [(String, Info)] = []
            lock.lock()
            for key in keys {
                var cached = byHostKey[key] ?? Info(name: nil, model: nil, osHint: nil)
                if let name = safeName, !name.isEmpty {
                    if let existing = cached.name, !existing.isEmpty {
                        if LANProxyDeviceDiscovery.nameRichness(name) >= LANProxyDeviceDiscovery.nameRichness(existing) {
                            cached.name = name
                        }
                    } else {
                        cached.name = name
                    }
                }
                if let model, !model.isEmpty {
                    let isGeneric = (model == "iPhone / iPad")
                    let existingIsSpecific = (cached.model != nil && !cached.model!.isEmpty && cached.model != "iPhone / iPad")
                    if !isGeneric || !existingIsSpecific {
                        cached.model = model
                    }
                }
                if let osHint, !osHint.isEmpty {
                    if cached.osHint == nil || osHint == "iOS" {
                        cached.osHint = osHint
                    }
                }
                byHostKey[key] = cached
            }
            if byHostKey.count > 256 {
                byHostKey.removeValue(forKey: byHostKey.keys.first!)
            }
            // 若已有 IP 记录仅解析到简化的 .local 主机名（如 APhone），立即用同键的 Bonjour 富显示名（如 A.Phone）升级
            for (ip, existing) in byIP {
                guard let existingName = existing.name, !existingName.isEmpty else { continue }
                let k = LANProxyDeviceDiscovery.normalizedHostKey(existingName)
                guard keys.contains(k), let richer = byHostKey[k] else { continue }
                var next = existing
                if let rName = richer.name, !rName.isEmpty,
                   LANProxyDeviceDiscovery.nameRichness(rName) > LANProxyDeviceDiscovery.nameRichness(existingName) {
                    next.name = rName
                }
                if let rModel = richer.model, !rModel.isEmpty {
                    let isGeneric = (rModel == "iPhone / iPad")
                    let existingIsSpecific = (next.model != nil && !next.model!.isEmpty && next.model != "iPhone / iPad")
                    if !isGeneric || !existingIsSpecific {
                        next.model = rModel
                    }
                }
                if let rOS = richer.osHint, !rOS.isEmpty, next.osHint == nil || rOS == "iOS" {
                    next.osHint = rOS
                }
                if next != existing {
                    byIP[ip] = next
                    upgraded.append((ip, next))
                }
            }
            let callback = onUpdate
            lock.unlock()
            for (ip, info) in upgraded {
                callback?(ip, info)
            }
        }

        private func record(ip: String, name: String?, model: String?, osHint: String?) {
            lock.lock()
            var effectiveName = name.flatMap { LANProxyDeviceDiscovery.isOpaqueIdentifierName($0) ? nil : $0 }
            var effectiveModel = model
            var effectiveOS = osHint
            if let n = effectiveName, !n.isEmpty {
                let key = LANProxyDeviceDiscovery.normalizedHostKey(n)
                if !key.isEmpty, let cached = byHostKey[key] {
                    if let cName = cached.name, !cName.isEmpty,
                       LANProxyDeviceDiscovery.nameRichness(cName) > LANProxyDeviceDiscovery.nameRichness(n) {
                        effectiveName = cName
                    }
                    if (effectiveModel?.isEmpty ?? true) || effectiveModel == "iPhone / iPad",
                       let cModel = cached.model, !cModel.isEmpty {
                        effectiveModel = cModel
                    }
                    if effectiveOS == nil || cached.osHint == "iOS", let cOS = cached.osHint {
                        effectiveOS = cOS
                    }
                }
            }
            var info = byIP[ip] ?? Info(name: nil, model: nil, osHint: nil)
            if let effectiveName, !effectiveName.isEmpty {
                if let existing = info.name, !existing.isEmpty {
                    // 仅当去标点后为同一名称（如 A.Pad 与 APad）时阻止降级覆盖；设备真正改名后直接更新
                    let sameLogicalName = LANProxyDeviceDiscovery.normalizedHostKey(effectiveName) == LANProxyDeviceDiscovery.normalizedHostKey(existing)
                    if !sameLogicalName || LANProxyDeviceDiscovery.nameRichness(effectiveName) >= LANProxyDeviceDiscovery.nameRichness(existing) {
                        info.name = effectiveName
                    }
                } else {
                    info.name = effectiveName
                }
            }
            if let effectiveModel, !effectiveModel.isEmpty {
                let isGeneric = (effectiveModel == "iPhone / iPad")
                let existingIsSpecific = (info.model != nil && !info.model!.isEmpty && info.model != "iPhone / iPad")
                if !isGeneric || !existingIsSpecific {
                    info.model = effectiveModel
                }
            }
            if let effectiveOS, !effectiveOS.isEmpty {
                if info.osHint == nil || effectiveOS == "iOS" {
                    info.osHint = effectiveOS
                }
            }
            let changed = byIP[ip] != info
            byIP[ip] = info
            if byIP.count > 256 {
                byIP.removeValue(forKey: byIP.keys.first!)
            }
            let callback = onUpdate
            lock.unlock()
            if changed {
                callback?(ip, info)
            }
        }

        private static func resolveIPv4Addresses(forHost host: String) -> [String] {
            var hints = addrinfo()
            hints.ai_family = AF_INET
            hints.ai_socktype = SOCK_STREAM
            var res: UnsafeMutablePointer<addrinfo>? = nil
            let rc = host.withCString { getaddrinfo($0, nil, &hints, &res) }
            guard rc == 0, let first = res else { return [] }
            defer { freeaddrinfo(first) }
            var out: [String] = []
            var cur: UnsafeMutablePointer<addrinfo>? = first
            while let ptr = cur {
                defer { cur = ptr.pointee.ai_next }
                guard ptr.pointee.ai_family == AF_INET, let sa = ptr.pointee.ai_addr else { continue }
                var sin = sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                guard inet_ntop(AF_INET, &sin.sin_addr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil else { continue }
                let str = String(cString: buf)
                if !str.isEmpty, !str.hasPrefix("127."), !str.hasPrefix("169.254."), !out.contains(str) {
                    out.append(str)
                }
            }
            return out
        }

        // MARK: - 网络与解码工具

        private static func parseIPv4(_ ip: String) -> in_addr? {
            var addr = in_addr()
            guard ip.withCString({ inet_pton(AF_INET, $0, &addr) }) == 1 else { return nil }
            return addr
        }

        private static func extractIPv4Addresses(from service: NetService) -> [String] {
            guard let addrs = service.addresses else { return [] }
            var out: [String] = []
            for data in addrs {
                let ip: String? = data.withUnsafeBytes { raw in
                    guard raw.count >= MemoryLayout<sockaddr_in>.size,
                          let sa = raw.baseAddress?.assumingMemoryBound(to: sockaddr.self),
                          Int32(sa.pointee.sa_family) == AF_INET else {
                        return nil
                    }
                    var sin = raw.baseAddress!.assumingMemoryBound(to: sockaddr_in.self).pointee
                    var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                    guard inet_ntop(AF_INET, &sin.sin_addr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil else {
                        return nil
                    }
                    let str = String(cString: buf)
                    if str.isEmpty || str.hasPrefix("127.") || str.hasPrefix("169.254.") {
                        return nil
                    }
                    return str
                }
                if let ip, !out.contains(ip) {
                    out.append(ip)
                }
            }
            return out
        }

        private static func querySystemReverseDNS(ip: String) -> String? {
            guard let addr = parseIPv4(ip) else { return nil }
            var sin = sockaddr_in()
            sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            sin.sin_family = sa_family_t(AF_INET)
            sin.sin_addr = addr
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            let rc = withUnsafePointer(to: &sin) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    getnameinfo(sa, socklen_t(MemoryLayout<sockaddr_in>.size),
                                &host, socklen_t(host.count),
                                nil, 0, NI_NAMEREQD)
                }
            }
            guard rc == 0 else { return nil }
            let raw = stripLocalSuffix(String(cString: host))
            guard !raw.isEmpty, raw != ip else { return nil }
            return raw
        }

        private static func queryNetBIOSName(ip: String) -> String? {
            guard let addr = parseIPv4(ip) else { return nil }
            let sock = socket(AF_INET, SOCK_DGRAM, 0)
            guard sock >= 0 else { return nil }
            defer { close(sock) }

            var tv = timeval(tv_sec: 0, tv_usec: 180_000)
            setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

            let tid = UInt16.random(in: 1...UInt16.max)
            var b = [UInt8](repeating: 0, count: 50)
            b[0] = UInt8((tid >> 8) & 0xFF)
            b[1] = UInt8(tid & 0xFF)
            b[5] = 0x01
            b[12] = 0x20
            b[13] = 0x43
            b[14] = 0x4B
            for i in 15..<45 { b[i] = 0x41 }
            b[46] = 0x00; b[47] = 0x21
            b[48] = 0x00; b[49] = 0x01
            let query = Data(b)

            var sin = sockaddr_in()
            sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            sin.sin_family = sa_family_t(AF_INET)
            sin.sin_port = UInt16(137).bigEndian
            sin.sin_addr = addr

            let sent = query.withUnsafeBytes { raw -> ssize_t in
                guard let base = raw.baseAddress else { return -1 }
                return withUnsafePointer(to: &sin) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                        sendto(sock, base, raw.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
            }
            guard sent == query.count else { return nil }

            var buf = [UInt8](repeating: 0, count: 1024)
            let r = recv(sock, &buf, buf.count, 0)
            guard r >= 42 else { return nil }
            let resp = Array(buf[0..<r])
            let respTid = (UInt16(resp[0]) << 8) | UInt16(resp[1])
            guard respTid == tid, (resp[2] & 0x80) != 0 else { return nil }

            var idx = 12
            while idx < resp.count {
                let len = Int(resp[idx])
                if len == 0 { idx += 1; break }
                if (len & 0xC0) == 0xC0 { idx += 2; break }
                idx += 1 + len
            }
            guard idx + 11 <= resp.count else { return nil }
            let rdLength = (Int(resp[idx + 8]) << 8) | Int(resp[idx + 9])
            let numNames = Int(resp[idx + 10])
            idx += 11
            guard numNames > 0, rdLength >= 1 + numNames * 18, idx + numNames * 18 <= resp.count else {
                return nil
            }
            for i in 0..<numNames {
                let start = idx + i * 18
                let suffix = resp[start + 15]
                let flags = (UInt16(resp[start + 16]) << 8) | UInt16(resp[start + 17])
                if suffix == 0x00 && (flags & 0x8000) == 0 {
                    let rawName = decodeLANHostname(Array(resp[start..<(start + 15)]))
                    if !rawName.isEmpty && !rawName.hasPrefix("__MSBROWSE__") {
                        return rawName
                    }
                }
            }
            return nil
        }

        private static func probeTCPPort(ip: String, port: UInt16, timeoutMs: Int32) -> Bool {
            guard let addr = parseIPv4(ip) else { return false }
            let sock = socket(AF_INET, SOCK_STREAM, 0)
            guard sock >= 0 else { return false }
            defer { close(sock) }

            let flags = fcntl(sock, F_GETFL, 0)
            if flags >= 0 { _ = fcntl(sock, F_SETFL, flags | O_NONBLOCK) }

            var sin = sockaddr_in()
            sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            sin.sin_family = sa_family_t(AF_INET)
            sin.sin_port = port.bigEndian
            sin.sin_addr = addr

            let rc = withUnsafePointer(to: &sin) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    connect(sock, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            if rc == 0 { return true }
            guard errno == EINPROGRESS else { return false }

            var pfd = pollfd(fd: sock, events: Int16(POLLOUT), revents: 0)
            let pr = poll(&pfd, 1, timeoutMs)
            guard pr > 0, (pfd.revents & Int16(POLLOUT)) != 0 else { return false }

            var soErr: Int32 = 0
            var len = socklen_t(MemoryLayout<Int32>.size)
            guard getsockopt(sock, SOL_SOCKET, SO_ERROR, &soErr, &len) == 0 else { return false }
            return soErr == 0
        }

        private static func stripLocalSuffix(_ name: String) -> String {
            var s = name.trimmingCharacters(in: .whitespacesAndNewlines)
            if s.hasSuffix(".") { s.removeLast() }
            if s.lowercased().hasSuffix(".local") {
                s = String(s.dropLast(6))
            }
            if s.lowercased().hasSuffix(".lan") {
                s = String(s.dropLast(4))
            }
            return s.trimmingCharacters(in: .whitespacesAndNewlines)
        }

        private static func decodeLANHostname(_ bytes: [UInt8]) -> String {
            var trimmed = bytes
            while let last = trimmed.last, last == 0x00 || last == 0x20 {
                trimmed.removeLast()
            }
            guard !trimmed.isEmpty else { return "" }
            let data = Data(trimmed)
            let trimSet = CharacterSet.controlCharacters.union(.whitespacesAndNewlines)

            func clean(_ str: String?) -> String? {
                guard let str else { return nil }
                let s = str.trimmingCharacters(in: trimSet)
                guard !s.isEmpty, !s.contains("\u{FFFD}") else { return nil }
                return s
            }
            if let utf8 = clean(String(bytes: data, encoding: .utf8)) { return utf8 }
            let gb18030 = String.Encoding(rawValue: CFStringConvertEncodingToNSStringEncoding(
                CFStringEncoding(CFStringEncodings.GB_18030_2000.rawValue)
            ))
            if let gb = clean(String(bytes: data, encoding: gb18030)) { return gb }
            let big5 = String.Encoding(rawValue: CFStringConvertEncodingToNSStringEncoding(
                CFStringEncoding(CFStringEncodings.big5_HKSCS_1999.rawValue)
            ))
            if let b5 = clean(String(bytes: data, encoding: big5)) { return b5 }
            return clean(String(bytes: data, encoding: .isoLatin1)) ?? ""
        }

        private static func modelHintFromHostname(_ hostname: String) -> String? {
            let lower = hostname.lowercased()
            guard !lower.isEmpty else { return nil }
            if lower.contains("ipad") || lower.hasSuffix(".pad") || lower == "apad" { return "iPad" }
            if lower.contains("iphone") || lower.hasSuffix(".phone") || lower == "aphone" { return "iPhone" }
            if lower.contains("macbook pro") || lower.contains("macbookpro") { return "MacBook Pro" }
            if lower.contains("macbook air") || lower.contains("macbookair") { return "MacBook Air" }
            if lower.contains("macbook") { return "MacBook" }
            if lower.contains("imac") { return "iMac" }
            if lower.contains("mac mini") || lower.contains("macmini") { return "Mac mini" }
            if lower.contains("mac studio") || lower.contains("macstudio") { return "Mac Studio" }
            if lower.contains("homepod") { return "HomePod" }
            if lower.contains("apple tv") || lower.contains("appletv") { return "Apple TV" }
            return nil
        }

        private static func osHintFromHostname(_ hostname: String) -> String? {
            let lower = hostname.lowercased()
            if lower.contains("iphone") || lower.contains("ipad") { return "iOS" }
            if lower.contains("mac") || lower.contains("imac") { return "macOS" }
            if lower.hasPrefix("desktop-") || lower.hasPrefix("laptop-") || lower.hasPrefix("win-") {
                return "Windows"
            }
            let androidMarkers = [
                "huawei", "honor", "vivo", "iqoo", "oppo", "oneplus",
                "redmi", "xiaomi", "poco", "galaxy", "pixel",
            ]
            if androidMarkers.contains(where: { lower.contains($0) }) { return "Android" }
            return nil
        }

        private static func friendlyAppleModel(_ rawModel: String) -> String {
            let trimmed = rawModel.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else { return "" }
            let lower = trimmed.lowercased()
            if lower.hasPrefix("macbookpro") { return "MacBook Pro" }
            if lower.hasPrefix("macbookair") { return "MacBook Air" }
            if lower.hasPrefix("macbook") { return "MacBook" }
            if lower.hasPrefix("imac") { return "iMac" }
            if lower.hasPrefix("macmini") { return "Mac mini" }
            if lower.hasPrefix("macstudio") { return "Mac Studio" }
            if lower.hasPrefix("macpro") { return "Mac Pro" }
            if lower.hasPrefix("mac"), lower.dropFirst(3).first?.isNumber == true, lower.contains(",") {
                return "Mac"
            }
            if lower.hasPrefix("iphone") { return "iPhone" }
            if lower.hasPrefix("ipad") { return "iPad" }
            if lower.hasPrefix("appletv") { return "Apple TV" }
            if lower.hasPrefix("audioaccessory") { return "HomePod" }
            if lower.hasPrefix("watch") { return "Apple Watch" }
            return trimmed
        }
    }
}
