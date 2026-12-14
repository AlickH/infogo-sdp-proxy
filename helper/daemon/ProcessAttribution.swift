import Foundation
import Darwin
import FlameShared

/// 端口 → 进程归属表（8192 槽位、900 秒 TTL、最旧 `lastSeen` 淘汰），
/// 与原 `helper/main.c` 的 `/mapping` JSON 格式 100% 兼容。
public final class PortAttributionTable: @unchecked Sendable {
    public static let maxEntries = 8192
    public static let historySeconds: Int64 = 900

    public struct Entry: Equatable, Sendable {
        public var port: Int
        public var pid: Int
        public var lastSeen: Int64
        public var name: String
        public var path: String

        public init(port: Int, pid: Int, lastSeen: Int64, name: String, path: String) {
            self.port = port
            self.pid = pid
            self.lastSeen = lastSeen
            self.name = name
            self.path = path
        }
    }

    private let lock = NSLock()
    private var entries: [Entry] = []
    private var portIndex: [Int] = Array(repeating: -1, count: 65536)

    public init() {
        entries.reserveCapacity(Self.maxEntries)
    }

    public var count: Int {
        lock.lock()
        defer { lock.unlock() }
        return entries.count
    }

    public func upsert(port: Int, pid: Int, name: String, path: String, now: Int64) {
        guard port > 0 && port < 65536 else { return }
        lock.lock()
        defer { lock.unlock() }

        var slot = portIndex[port]
        if slot < 0 {
            if entries.count < Self.maxEntries {
                slot = entries.count
                entries.append(Entry(port: port, pid: pid, lastSeen: now, name: name, path: path))
            } else {
                var oldestIdx = 0
                var oldestTs = entries[0].lastSeen
                slot = -1
                for i in 0..<entries.count {
                    if now - entries[i].lastSeen > Self.historySeconds {
                        slot = i
                        break
                    }
                    if entries[i].lastSeen < oldestTs {
                        oldestTs = entries[i].lastSeen
                        oldestIdx = i
                    }
                }
                if slot < 0 { slot = oldestIdx }
                let oldPort = entries[slot].port
                if oldPort > 0 && oldPort < 65536 && portIndex[oldPort] == slot {
                    portIndex[oldPort] = -1
                }
                entries[slot] = Entry(port: port, pid: pid, lastSeen: now, name: name, path: path)
            }
            portIndex[port] = slot
        } else {
            let samePID = (entries[slot].pid == pid)
            entries[slot].pid = pid
            entries[slot].lastSeen = now
            // 进程刚退出时 proc_pidpath 可能拿不到路径，同 PID 保留此前已解析的 path 与名称
            if samePID && path.isEmpty && !entries[slot].path.isEmpty {
                if entries[slot].name.isEmpty {
                    entries[slot].name = name
                }
            } else {
                entries[slot].name = name
                entries[slot].path = path
            }
        }
    }

    public func needsScan(forPort port: Int, now: Int64) -> Bool {
        guard port > 0 && port < 65536 else { return false }
        lock.lock()
        defer { lock.unlock() }
        let slot = portIndex[port]
        if slot < 0 { return true }
        return now - entries[slot].lastSeen > 2
    }

    /// 单端口查询：NE 冷端口只取一条记录，避免每次拉全表。格式与
    /// `helper/main.c` 的 `build_port_json` 一致；端口不存在或过期返回 `{}`。
    public func portJSON(port: Int, now: Int64) -> Data {
        guard port > 0 && port < 65536 else { return Data("{}".utf8) }
        lock.lock()
        let slot = portIndex[port]
        let entry = slot >= 0 ? entries[slot] : nil
        lock.unlock()
        guard let entry, now - entry.lastSeen <= Self.historySeconds else {
            return Data("{}".utf8)
        }
        var out = Data()
        out.append(contentsOf: "{\"updatedAt\":\(now),\"port\":\(entry.port),\"pid\":\(entry.pid),\"lastSeen\":\(entry.lastSeen),\"name\":\"".utf8)
        Self.appendJSONEscaped(entry.name, to: &out)
        out.append(contentsOf: "\",\"path\":\"".utf8)
        Self.appendJSONEscaped(entry.path, to: &out)
        out.append(contentsOf: "\"}".utf8)
        return out
    }

    public func buildJSON(now: Int64) -> Data {
        lock.lock()
        let snapshot = entries
        lock.unlock()

        var out = Data()
        out.reserveCapacity(min(4 * 1024 * 1024, max(256, snapshot.count * 128)))
        out.append(contentsOf: "{\"updatedAt\":\(now),\"ports\":{".utf8)
        var first = true
        for entry in snapshot {
            if now - entry.lastSeen > Self.historySeconds { continue }
            if !first { out.append(0x2C) } // ','
            first = false
            out.append(contentsOf: "\"\(entry.port)\":{\"pid\":\(entry.pid),\"lastSeen\":\(entry.lastSeen),\"name\":\"".utf8)
            Self.appendJSONEscaped(entry.name, to: &out)
            out.append(contentsOf: "\",\"path\":\"".utf8)
            Self.appendJSONEscaped(entry.path, to: &out)
            out.append(contentsOf: "\"}".utf8)
        }
        out.append(contentsOf: "}}".utf8)
        return out
    }

    private static func appendJSONEscaped(_ string: String, to out: inout Data) {
        for byte in string.utf8 {
            switch byte {
            case 0x22: out.append(contentsOf: [0x5C, 0x22]) // \"
            case 0x5C: out.append(contentsOf: [0x5C, 0x5C]) // \\
            case 0x08: out.append(contentsOf: [0x5C, 0x62]) // \b
            case 0x0C: out.append(contentsOf: [0x5C, 0x66]) // \f
            case 0x0A: out.append(contentsOf: [0x5C, 0x6E]) // \n
            case 0x0D: out.append(contentsOf: [0x5C, 0x72]) // \r
            case 0x09: out.append(contentsOf: [0x5C, 0x74]) // \t
            default:
                if byte < 0x20 {
                    let hex = String(format: "\\u%04x", byte)
                    out.append(contentsOf: hex.utf8)
                } else {
                    out.append(byte)
                }
            }
        }
    }
}

public enum NetstatParser {
    public struct ParsedLine: Equatable, Sendable {
        public let port: Int
        public let pid: Int
        public let name: String
    }

    @inline(__always)
    private static func isSpace(_ b: UInt8) -> Bool {
        b == 0x20 || b == 0x09 || b == 0x0D || b == 0x0A
    }

    /// 解析 `netstat -anv -p tcp|udp` 单行，覆盖 Skywalk 与 BSD socket。
    public static func parseLine(_ line: String) -> ParsedLine? {
        let bytes = Array(line.utf8)
        let n = bytes.count
        var p = 0
        while p < n && isSpace(bytes[p]) { p += 1 }
        guard p + 4 <= n else { return nil }

        let isTCP: Bool
        if bytes[p] == 0x74 && bytes[p + 1] == 0x63 && bytes[p + 2] == 0x70 &&
            (bytes[p + 3] == 0x34 || bytes[p + 3] == 0x36) {
            isTCP = true
        } else if bytes[p] == 0x75 && bytes[p + 1] == 0x64 && bytes[p + 2] == 0x70 &&
            (bytes[p + 3] == 0x34 || bytes[p + 3] == 0x36) {
            isTCP = false
        } else {
            return nil
        }

        var localStart = -1
        var localEnd = -1
        var colIdx = 0
        let targetAfterShiwat = isTCP ? 10 : 9
        var shiwatEnd = -1

        while p < n {
            while p < n && isSpace(bytes[p]) { p += 1 }
            if p >= n { break }
            let tokStart = p
            while p < n && !isSpace(bytes[p]) { p += 1 }
            let tokEnd = p
            if colIdx == 3 {
                localStart = tokStart
                localEnd = tokEnd
            }
            colIdx += 1
            if colIdx == targetAfterShiwat {
                shiwatEnd = tokEnd
                break
            }
        }
        guard localStart >= 0, shiwatEnd >= 0 else { return nil }

        // Local Address 末段 '.' 后即端口
        var lastDot = -1
        var q = localEnd
        while q > localStart {
            if bytes[q - 1] == 0x2E { // '.'
                lastDot = q - 1
                break
            }
            q -= 1
        }
        guard lastDot >= 0, lastDot + 1 < localEnd else { return nil }
        if bytes[lastDot + 1] == 0x2A { return nil } // '*'

        var port = 0
        for idx in (lastDot + 1)..<localEnd {
            let c = bytes[idx]
            guard c >= 0x30 && c <= 0x39 else { return nil }
            port = port * 10 + Int(c - 0x30)
            if port >= 65536 { return nil }
        }
        guard port > 0 else { return nil }

        // 从行尾跳过 8 个固定统计列，定位 `<process_name>:<pid>`
        var end = n
        while end > shiwatEnd && isSpace(bytes[end - 1]) { end -= 1 }
        for _ in 0..<8 {
            while end > shiwatEnd && !isSpace(bytes[end - 1]) { end -= 1 }
            while end > shiwatEnd && isSpace(bytes[end - 1]) { end -= 1 }
        }
        guard end > shiwatEnd else { return nil }

        var colon = -1
        q = end
        while q > shiwatEnd {
            let b = bytes[q - 1]
            if b == 0x3A { // ':'
                colon = q - 1
                break
            }
            if isSpace(b) { return nil }
            q -= 1
        }
        guard colon >= 0, colon + 1 < end else { return nil }

        var pid = 0
        let maxPID = Int(pid_t.max)
        for idx in (colon + 1)..<end {
            let c = bytes[idx]
            guard c >= 0x30 && c <= 0x39 else { return nil }
            pid = pid * 10 + Int(c - 0x30)
            if pid > maxPID { return nil }
        }
        guard pid > 0 else { return nil }

        var nameStart = shiwatEnd
        while nameStart < colon && isSpace(bytes[nameStart]) { nameStart += 1 }
        let name: String
        if nameStart < colon {
            name = String(decoding: bytes[nameStart..<colon], as: UTF8.self)
        } else {
            name = ""
        }

        return ParsedLine(port: port, pid: pid, name: name)
    }

    public static func isRelayName(_ name: String) -> Bool {
        name == "FlameNE" || name == "FlameHelper"
    }
}

#if !HELPER_ATTRIBUTION_STANDALONE_TEST
final class ProcessAttributionService: @unchecked Sendable {
    let table = PortAttributionTable()

    private let queue = DispatchQueue(label: "com.alick.flame.helper.attribution", qos: .utility)
    private let scanQueue = DispatchQueue(label: "com.alick.flame.helper.attribution.scan", qos: .userInitiated, attributes: .concurrent)
    private var scanTimer: DispatchSourceTimer?
    private var rescanTimer: DispatchSourceTimer?
    private var pushFD: Int32 = -1
    private var pushSource: DispatchSourceRead?
    private var lastPushScanNs: UInt64 = 0
    private var pendingRescan = false

    func start() {
        queue.async { [weak self] in
            self?.scan(now: Int64(time(nil)))
            self?.startPeriodicTimer()
            self?.startPushListener()
        }
    }

    func stop() {
        queue.sync {
            scanTimer?.cancel()
            scanTimer = nil
            rescanTimer?.cancel()
            rescanTimer = nil
            let src = pushSource
            pushSource = nil
            pushFD = -1
            src?.cancel()
        }
    }

    func mappingJSON() -> Data {
        table.buildJSON(now: Int64(time(nil)))
    }

    func portJSON(port: Int) -> Data {
        table.portJSON(port: port, now: Int64(time(nil)))
    }

    private func startPeriodicTimer() {
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 2.0, repeating: 2.0, leeway: .milliseconds(200))
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            self.pendingRescan = false
            self.lastPushScanNs = DispatchTime.now().uptimeNanoseconds
            self.scan(now: Int64(time(nil)))
        }
        timer.resume()
        scanTimer = timer
    }

    private func startPushListener() {
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { return }
        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = FlameHelperConstants.pushPort.bigEndian
        addr.sin_addr.s_addr = INADDR_LOOPBACK.bigEndian

        let bindOK = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                bind(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if bindOK < 0 {
            HelperLog.log(.error, "proc", "udp bind \(FlameHelperConstants.pushPort) failed errno=\(errno)")
            close(fd)
            return
        }
        let flags = fcntl(fd, F_GETFL, 0)
        if flags >= 0 {
            _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        }
        pushFD = fd

        let src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: queue)
        src.setEventHandler { [weak self] in
            self?.drainPushDatagrams()
        }
        src.setCancelHandler {
            Darwin.close(fd)
        }
        src.resume()
        pushSource = src
    }

    private func drainPushDatagrams() {
        guard pushFD >= 0 else { return }
        let now = Int64(time(nil))
        var missingPorts: [Int] = []
        var buf = [UInt8](repeating: 0, count: 64)

        for _ in 0..<256 {
            let r = recv(pushFD, &buf, buf.count - 1, 0)
            if r <= 0 { break }
            buf[r] = 0
            if let str = String(bytes: buf[0..<r], encoding: .utf8),
               let port = Int(str.trimmingCharacters(in: .whitespacesAndNewlines)),
               port > 0 && port < 65536 {
                if table.needsScan(forPort: port, now: now) {
                    missingPorts.append(port)
                }
            }
        }

        guard !missingPorts.isEmpty else { return }

        // 快路径：零 fork/exec 进程内 libproc 扫描（覆盖全部 BSD socket，~5-9ms）。
        // macOS 27 起 sysctl net.inet.*.pcblist_n 对非 Apple 签名进程仅返回 48B 空表头，
        // libproc（proc_listallpids + PROC_PIDFDSOCKETINFO）是进程内公开 API 的最优快路径。
        scanLibproc(now: now)

        // 若推入的端口全部已被 libproc 命中，无需派生 netstat 子进程；
        // 仅在仍有端口未命中时（Apple Skywalk / Network.framework socket）回退 netstat。
        let stillMissing = missingPorts.contains { table.needsScan(forPort: $0, now: now) }
        guard stillMissing else { return }

        let nowNs = DispatchTime.now().uptimeNanoseconds
        let elapsedMs = (nowNs &- lastPushScanNs) / 1_000_000
        if elapsedMs >= 5 {
            lastPushScanNs = nowNs
            pendingRescan = false
            scanNetstat(now: now)
        } else if !pendingRescan {
            pendingRescan = true
            scheduleDeferredRescan()
        }
    }

    private func scheduleDeferredRescan() {
        rescanTimer?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + .milliseconds(10))
        timer.setEventHandler { [weak self] in
            guard let self, self.pendingRescan else { return }
            self.pendingRescan = false
            self.lastPushScanNs = DispatchTime.now().uptimeNanoseconds
            self.scanNetstat(now: Int64(time(nil)))
        }
        timer.resume()
        rescanTimer = timer
    }

    private func scan(now: Int64) {
        scanLibproc(now: now)
        scanNetstat(now: now)
    }

    private func scanNetstat(now: Int64) {
        let group = DispatchGroup()
        group.enter()
        scanQueue.async { [weak self] in
            self?.scanNetstatProto("tcp", now: now)
            group.leave()
        }
        group.enter()
        scanQueue.async { [weak self] in
            self?.scanNetstatProto("udp", now: now)
            group.leave()
        }
        group.wait()
    }

    private struct ResolvedProcInfo {
        let pid: Int
        let name: String
        let path: String
    }

    private func resolveProcessInfo(pid rawPID: pid_t, fallbackName: String = "") -> ResolvedProcInfo? {
        var pid = rawPID
        var exe = procPath(for: pid)
        let effPID = resolveResponsibleAppPID(pid: pid, exe: exe)
        if effPID != pid {
            pid = effPID
            exe = procPath(for: pid)
        }

        var resolvedName: String
        if !exe.isEmpty {
            resolvedName = (exe as NSString).lastPathComponent
        } else if !fallbackName.isEmpty {
            resolvedName = fallbackName
        } else {
            resolvedName = procName(for: pid)
        }
        if Self.isScriptRuntime(resolvedName) {
            let script = procScriptName(for: pid)
            if !script.isEmpty {
                resolvedName = script
            }
        }

        if NetstatParser.isRelayName(resolvedName) { return nil }
        if resolvedName.isEmpty && exe.isEmpty { return nil }
        return ResolvedProcInfo(pid: Int(pid), name: resolvedName, path: exe)
    }

    private func scanLibproc(now: Int64) {
        let selfPID = getpid()
        let maxItems = 8192
        var items = [flame_port_pid_t](repeating: flame_port_pid_t(port: 0, pid: 0), count: maxItems)
        let count = Int(flame_scan_libproc_sockets(&items, Int32(maxItems), selfPID))
        guard count > 0 else { return }

        var cache: [pid_t: ResolvedProcInfo?] = [:]
        cache.reserveCapacity(128)
        for i in 0..<count {
            let item = items[i]
            let port = Int(item.port)
            guard port > 0, port < 65536 else { continue }
            let rawPID = item.pid
            guard rawPID > 1, rawPID != selfPID else { continue }

            let info: ResolvedProcInfo?
            if let cached = cache[rawPID] {
                info = cached
            } else {
                let resolved = resolveProcessInfo(pid: rawPID)
                cache[rawPID] = resolved
                info = resolved
            }
            guard let info else { continue }
            table.upsert(port: port, pid: info.pid, name: info.name, path: info.path, now: now)
        }
    }

    private func resolveResponsibleAppPID(pid: pid_t, exe: String) -> pid_t {
        guard pid > 1, !exe.isEmpty else { return pid }
        if exe.contains(".app/") { return pid }
        guard exe.contains(".xpc/")
            || exe.contains("/System/Library/Frameworks/")
            || exe.contains("/System/Library/PrivateFrameworks/") else {
            return pid
        }
        let rpid = flame_responsible_pid(pid)
        guard rpid > 1, rpid != pid else { return pid }

        let rpath = procPath(for: rpid)
        guard !rpath.isEmpty, rpath.contains(".app/") else { return pid }
        let rname = (rpath as NSString).lastPathComponent
        if NetstatParser.isRelayName(rname) { return pid }
        return rpid
    }

    private func procPath(for pid: pid_t) -> String {
        var buf = [CChar](repeating: 0, count: 4096)
        let n = flame_proc_pidpath(pid, &buf, buf.count)
        guard n > 0 else { return "" }
        return String(cString: buf)
    }

    private func procName(for pid: pid_t) -> String {
        var buf = [CChar](repeating: 0, count: 256)
        let n = flame_proc_name(pid, &buf, buf.count)
        guard n > 0 else { return "" }
        return String(cString: buf)
    }

    private static let scriptRuntimes: Set<String> = [
        "node", "python", "python3", "bun", "deno", "ruby", "perl", "tsx", "ts-node"
    ]

    private static func isScriptRuntime(_ name: String) -> Bool {
        let lower = name.lowercased()
        return scriptRuntimes.contains(lower) || lower.hasPrefix("python3.")
    }

    private func procScriptName(for pid: pid_t) -> String {
        var buf = [CChar](repeating: 0, count: 256)
        let n = flame_proc_script_name(pid, &buf, buf.count)
        guard n > 0 else { return "" }
        return String(cString: buf)
    }

    private func scanNetstatProto(_ proto: String, now: Int64) {
        let selfPID = getpid()
        var pipefd: [Int32] = [0, 0]
        guard pipe(&pipefd) == 0 else { return }
        _ = fcntl(pipefd[0], F_SETFD, FD_CLOEXEC)
        _ = fcntl(pipefd[1], F_SETFD, FD_CLOEXEC)

        var actions: posix_spawn_file_actions_t?
        posix_spawn_file_actions_init(&actions)
        posix_spawn_file_actions_adddup2(&actions, pipefd[1], STDOUT_FILENO)
        posix_spawn_file_actions_addclose(&actions, pipefd[0])
        posix_spawn_file_actions_addclose(&actions, pipefd[1])

        let cArgs = ["/usr/sbin/netstat", "-anv", "-p", proto].map { strdup($0) }
        var argv: [UnsafeMutablePointer<CChar>?] = cArgs + [nil]
        defer {
            posix_spawn_file_actions_destroy(&actions)
            for ptr in cArgs { free(ptr) }
        }

        var child: pid_t = -1
        let rc = posix_spawn(&child, "/usr/sbin/netstat", &actions, nil, &argv, environ)
        close(pipefd[1])
        guard rc == 0, child > 0 else {
            close(pipefd[0])
            return
        }

        guard let fp = fdopen(pipefd[0], "r") else {
            close(pipefd[0])
            while waitpid(child, nil, 0) < 0 && errno == EINTR {}
            return
        }
        var lineBuf = [CChar](repeating: 0, count: 1024)
        var pidCache: [pid_t: ResolvedProcInfo?] = [:]
        pidCache.reserveCapacity(128)
        while fgets(&lineBuf, Int32(lineBuf.count), fp) != nil {
            let line = String(cString: lineBuf)
            guard let parsed = NetstatParser.parseLine(line) else { continue }
            guard parsed.pid > 0, parsed.pid != Int(selfPID), !NetstatParser.isRelayName(parsed.name) else {
                continue
            }

            let rawPID = pid_t(parsed.pid)
            let info: ResolvedProcInfo?
            if let cached = pidCache[rawPID] {
                info = cached
            } else {
                let resolved = resolveProcessInfo(pid: rawPID, fallbackName: parsed.name)
                pidCache[rawPID] = resolved
                info = resolved
            }
            guard let info else { continue }
            table.upsert(port: parsed.port, pid: info.pid, name: info.name, path: info.path, now: now)
        }
        fclose(fp)
        while waitpid(child, nil, 0) < 0 && errno == EINTR {}
    }
}
#endif
