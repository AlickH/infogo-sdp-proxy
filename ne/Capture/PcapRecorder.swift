import Foundation
import Synchronization

/// 标准 `.pcap`（libpcap 2.4 / `LINKTYPE_RAW`）抓包：隧道核心旁路录制虚拟网卡上的原始 IP 包，双向。
///
/// 与 HTTP 抓包（`CaptureRecorder`）分工：这里不解析 HTTP、不做 TLS 解密，
/// 只录制裸 IPv4/IPv6 包，适合用 Wireshark / tcpdump 排查 QUIC/UDP、TLS 握手及非 HTTP 流量。
/// 包里的地址可能是 fake-IP（198.18.x.x），域名可结合请求记录/DNS 记录还原。
///
/// 性能：数据面只把 16 字节包头 + 原始载荷追加到内存缓冲（短锁），由串行队列按 256KB 批量
/// 落盘；缓冲与写队列合计超过 8MiB 时丢包并计数；达到体积或时长上限时自动刷盘停止——
/// pcap 是旁路录制，绝不阻塞转发。
final class PcapRecorder: @unchecked Sendable {
    /// LINKTYPE_RAW：链路层载荷直接是 IPv4/IPv6 包。
    static let linkTypeRaw: UInt32 = 101
    static let pcapMagicLittleEndian: UInt32 = 0xA1B2_C3D4
    static let pcapVersionMajor: UInt16 = 2
    static let pcapVersionMinor: UInt16 = 4
    static let snaplen: UInt32 = 262_144

    static let maxQueuedBytes = 8 * 1024 * 1024
    static let flushThreshold = 256 * 1024
    static let defaultMaxFileBytes: UInt64 = 256 * 1024 * 1024
    static let minMaxFileBytes: UInt64 = 1 * 1024 * 1024
    static let maxAllowedFileBytes: UInt64 = 1024 * 1024 * 1024
    static let defaultMaxDurationSeconds: TimeInterval = 300
    static let maxDirectoryBytes: UInt64 = 1 * 1024 * 1024 * 1024

    struct Snapshot: Sendable {
        let active: Bool
        let file: String?
        let packets: UInt64
        let bytes: UInt64
        let dropped: Int
        let startedAt: TimeInterval
        let elapsed: TimeInterval
        let maxBytes: UInt64
        let maxDuration: TimeInterval
        let stopReason: String?
    }

    struct FinishResult: Sendable {
        let file: URL?
        let bytes: UInt64
        let packets: UInt64
        let dropped: Int
        let duration: TimeInterval
        let stopReason: String
    }

    private let lock = NSLock()
    private let writeQueue = DispatchQueue(label: "com.alick.flame.pcap.write",
                                           qos: .utility)
    private var handle: FileHandle?
    private var pending = Data()
    /// 已入队但还没写完的字节（锁内增减）；与 pending 一起计入 8MiB 上限。
    private var queuedBytes = 0
    private var active = true
    private var finished = false
    private var dropped = 0
    private var packetCount: UInt64 = 0
    /// 逻辑总字节数（含已落盘、已入队、待刷盘），便于上限判断与实时进度展示。
    private var totalBytes: UInt64 = 0
    /// 实际已成功写入磁盘的字节数（只在 writeQueue 上修改，finish 后读回）。
    private var bytesWritten: UInt64 = 0
    private var stopReason: String?
    private var durationTimer: DispatchWorkItem?
    private let onAutoStop: (@Sendable (String) -> Void)?

    let startedAt: Date
    let maxFileBytes: UInt64
    let maxDurationSeconds: TimeInterval
    private(set) var fileURL: URL?

    /// 创建一个新的标准 `.pcap` 文件并写入 24 字节全局头。
    init(directory: URL,
         maxFileBytes: UInt64 = PcapRecorder.defaultMaxFileBytes,
         maxDurationSeconds: TimeInterval = PcapRecorder.defaultMaxDurationSeconds,
         onAutoStop: (@Sendable (String) -> Void)? = nil) throws {
        let clampedBytes: UInt64
        if maxFileBytes == 0 {
            clampedBytes = Self.defaultMaxFileBytes
        } else {
            clampedBytes = min(max(maxFileBytes, Self.minMaxFileBytes), Self.maxAllowedFileBytes)
        }
        self.maxFileBytes = clampedBytes
        self.maxDurationSeconds = max(0, maxDurationSeconds)
        self.startedAt = Date()
        self.onAutoStop = onAutoStop

        try FileManager.default.createDirectory(
            at: directory, withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700])
        Self.sweepDirectory(directory)
        let url = Self.uniqueURL(in: directory)
        FileManager.default.createFile(atPath: url.path, contents: nil)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600],
                                               ofItemAtPath: url.path)
        let handle = try FileHandle(forWritingTo: url)
        self.handle = handle
        self.fileURL = url

        let header = Self.globalHeader()
        self.pending = header
        self.totalBytes = UInt64(header.count)
        // 立刻把 24 字节全局头入队落盘，确保即使尚无数据包时文件也是合法 .pcap。
        let initialFlush = self.pending
        self.pending.removeAll(keepingCapacity: true)
        self.queuedBytes = initialFlush.count
        writeQueue.async { self.write(initialFlush, counted: true) }

        if self.maxDurationSeconds > 0 {
            let item = DispatchWorkItem { [weak self] in
                self?.triggerAutoStop(reason: "max_duration")
            }
            self.durationTimer = item
            writeQueue.asyncAfter(deadline: .now() + self.maxDurationSeconds, execute: item)
        }
    }

    /// init 清扫：7 天外的 .pcap / .pcapng 删除，总量超 1GiB 时最旧优先删除。
    /// 在新文件创建之前跑，新文件不会被误扫。
    private static func sweepDirectory(_ directory: URL) {
        let names = (try? FileManager.default.contentsOfDirectory(atPath: directory.path)) ?? []
        let cutoff = Date().addingTimeInterval(-7 * 86_400)
        var remaining: [(url: URL, mtime: Date, size: UInt64)] = []
        for name in names where name.hasSuffix(".pcap") || name.hasSuffix(".pcapng") {
            let url = directory.appendingPathComponent(name)
            guard let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
                  let mtime = attrs[.modificationDate] as? Date
            else { continue }
            if mtime < cutoff {
                try? FileManager.default.removeItem(at: url)
                continue
            }
            let size = (attrs[.size] as? NSNumber)?.uint64Value ?? 0
            remaining.append((url, mtime, size))
        }
        var total = remaining.reduce(UInt64(0)) { $0 + $1.size }
        guard total > maxDirectoryBytes else { return }
        for entry in remaining.sorted(by: { $0.mtime < $1.mtime }) {
            guard total > maxDirectoryBytes else { break }
            if (try? FileManager.default.removeItem(at: entry.url)) != nil {
                total -= entry.size
            }
        }
    }

    /// 追加一个原始 IP 包。`outbound` 表示 NE → utun（否则 utun → NE）。
    /// 就地写入 `pending` 缓冲，避免额外堆分配。
    func append(_ packet: Data, outbound: Bool) {
        _ = outbound
        guard packet.count >= 20 else { return }
        let version = packet[packet.startIndex] >> 4
        guard version == 4 || version == 6 else { return }

        let now = Date()
        let recordBytes = UInt64(16 + packet.count)

        lock.lock()
        guard active else { lock.unlock(); return }

        // 时长上限兜底检查（即使定时器略有延迟也不再写入超限包）
        if maxDurationSeconds > 0, now.timeIntervalSince(startedAt) >= maxDurationSeconds {
            lock.unlock()
            triggerAutoStop(reason: "max_duration")
            return
        }

        // 体积上限检查：达到上限后不再写入，触发异步收尾刷盘
        if totalBytes + recordBytes > maxFileBytes {
            lock.unlock()
            triggerAutoStop(reason: "max_size")
            return
        }

        guard queuedBytes + pending.count + Int(recordBytes) <= Self.maxQueuedBytes else {
            dropped += 1
            lock.unlock()
            return
        }

        let ts = now.timeIntervalSince1970
        let sec = UInt32(max(0, floor(ts)))
        let usec = UInt32(max(0, min(999_999, Int((ts - floor(ts)) * 1_000_000))))
        Self.appendPacketRecord(to: &pending, packet: packet, sec: sec, usec: usec)
        packetCount &+= 1
        totalBytes &+= recordBytes

        if pending.count >= Self.flushThreshold {
            // 交换与入队在同一临界区完成，否则并发 flush 的落盘顺序会颠倒。
            let flush = pending
            pending.removeAll(keepingCapacity: true)
            queuedBytes += flush.count
            writeQueue.async { self.write(flush, counted: true) }
        }
        lock.unlock()
    }

    /// 异步触发自动停止（体积/时长上限到达），立即停止接收新包并在 writeQueue 上完成刷盘关句柄。
    private func triggerAutoStop(reason: String) {
        lock.lock()
        guard active else { lock.unlock(); return }
        active = false
        if stopReason == nil { stopReason = reason }
        durationTimer?.cancel()
        durationTimer = nil
        let rest = pending
        pending.removeAll()
        let callback = onAutoStop
        lock.unlock()

        Diag.log("pcap", "数据包录制触发自动停止（原因：\(reason)）")
        callback?(reason)
        writeQueue.async { [self] in
            self.finalizeOnWriteQueue(rest: rest)
        }
    }

    /// 同步收尾：刷出剩余缓冲、关闭文件。返回文件名/字节数/包数/丢包数/时长。
    @discardableResult
    func finish(reason: String = "manual") -> FinishResult {
        lock.lock()
        active = false
        if stopReason == nil { stopReason = reason }
        durationTimer?.cancel()
        durationTimer = nil
        let rest = pending
        pending.removeAll()
        lock.unlock()

        writeQueue.sync { [self] in
            self.finalizeOnWriteQueue(rest: rest)
        }

        lock.lock()
        let result = FinishResult(
            file: fileURL,
            bytes: bytesWritten,
            packets: packetCount,
            dropped: dropped,
            duration: max(0, Date().timeIntervalSince(startedAt)),
            stopReason: stopReason ?? reason
        )
        lock.unlock()
        return result
    }

    /// 只在 writeQueue 上执行：把剩余缓冲刷盘并关闭句柄（幂等）。
    private func finalizeOnWriteQueue(rest: Data) {
        if !rest.isEmpty {
            write(rest, counted: false)
        }
        lock.lock()
        let alreadyFinished = finished
        finished = true
        lock.unlock()
        guard !alreadyFinished else { return }
        try? handle?.synchronize()
        handle?.closeFile()
        handle = nil
    }

    func snapshot() -> Snapshot {
        lock.lock(); defer { lock.unlock() }
        return Snapshot(
            active: active,
            file: fileURL?.lastPathComponent,
            packets: packetCount,
            bytes: totalBytes,
            dropped: dropped,
            startedAt: startedAt.timeIntervalSince1970,
            elapsed: max(0, Date().timeIntervalSince(startedAt)),
            maxBytes: maxFileBytes,
            maxDuration: maxDurationSeconds,
            stopReason: stopReason
        )
    }

    var droppedCount: Int {
        lock.lock(); defer { lock.unlock() }
        return dropped
    }

    var isActive: Bool {
        lock.lock(); defer { lock.unlock() }
        return active
    }

    // MARK: - 写盘

    /// 只在 writeQueue 上调用。`counted` 表示这块入队时计过 queuedBytes，
    /// 写完（或丢弃）后要在同一计量口径下扣回。
    private func write(_ data: Data, counted: Bool) {
        defer {
            if counted {
                lock.lock()
                queuedBytes = max(0, queuedBytes - data.count)
                lock.unlock()
            }
        }
        guard !data.isEmpty, let handle else { return }
        if bytesWritten + UInt64(data.count) > maxFileBytes {
            lock.lock()
            active = false
            if stopReason == nil { stopReason = "max_size" }
            lock.unlock()
            Diag.log("pcap", "pcap 文件超过 \(maxFileBytes) 字节，自动停止")
            return
        }
        do {
            try handle.write(contentsOf: data)
            bytesWritten += UInt64(data.count)
        } catch {
            Diag.log("pcap", "写盘失败：\(error.localizedDescription)")
        }
    }

    // MARK: - 标准 libpcap 编码

    private static func uniqueURL(in directory: URL) -> URL {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyy-MM-dd-HHmmss"
        let base = "pcap-\(formatter.string(from: Date()))"
        var name = base
        var suffix = 2
        var url = directory.appendingPathComponent("\(name).pcap")
        while FileManager.default.fileExists(atPath: url.path) {
            name = "\(base)-\(suffix)"
            url = directory.appendingPathComponent("\(name).pcap")
            suffix += 1
        }
        return url
    }

    /// 24 字节标准 libpcap Global Header（小端，微秒精度，LINKTYPE_RAW = 101）。
    private static func globalHeader() -> Data {
        var out = Data(capacity: 24)
        out.appendLE32(pcapMagicLittleEndian)
        out.appendLE16(pcapVersionMajor)
        out.appendLE16(pcapVersionMinor)
        out.appendLE32(0)           // thiszone
        out.appendLE32(0)           // sigfigs
        out.appendLE32(snaplen)     // snaplen
        out.appendLE32(linkTypeRaw) // network (DLT_RAW)
        return out
    }

    /// 16 字节标准 libpcap Packet Header + 原始 IP 载荷。
    private static func appendPacketRecord(to out: inout Data,
                                           packet: Data,
                                           sec: UInt32,
                                           usec: UInt32) {
        let len = UInt32(packet.count)
        out.appendLE32(sec)
        out.appendLE32(usec)
        out.appendLE32(len)
        out.appendLE32(len)
        out.append(packet)
    }
}

/// 数据面写入点：避免 PacketDispatcher 直接持有 recorder。
/// append 只短暂取一次引用，真正的写盘在 PcapRecorder 内部串行化。
final class PcapSink: @unchecked Sendable {
    private let lock = NSLock()
    private var recorder: PcapRecorder?
    private var lastStopReason: String = ""
    /// 未抓包时 append 只做一次原子读，不抢锁。
    private let active = Atomic<Bool>(false)

    func start(directory: URL,
               maxFileBytes: UInt64 = PcapRecorder.defaultMaxFileBytes,
               maxDurationSeconds: TimeInterval = PcapRecorder.defaultMaxDurationSeconds) -> PcapRecorder.Snapshot? {
        lock.lock(); defer { lock.unlock() }
        if let recorder, recorder.isActive {
            return recorder.snapshot()
        }
        _ = recorder?.finish(reason: "replaced")
        lastStopReason = ""
        guard let created = try? PcapRecorder(
            directory: directory,
            maxFileBytes: maxFileBytes,
            maxDurationSeconds: maxDurationSeconds,
            onAutoStop: { [weak self] reason in
                guard let self else { return }
                self.active.store(false, ordering: .relaxed)
                self.lock.lock()
                self.lastStopReason = reason
                self.lock.unlock()
            }
        ) else {
            return nil
        }
        recorder = created
        active.store(true, ordering: .relaxed)
        return created.snapshot()
    }

    func stop() -> PcapRecorder.FinishResult? {
        lock.lock()
        let current = recorder
        recorder = nil
        active.store(false, ordering: .relaxed)
        lastStopReason = "manual"
        lock.unlock()
        return current?.finish(reason: "manual")
    }

    var currentFile: String? {
        lock.lock(); defer { lock.unlock() }
        return recorder?.isActive == true ? recorder?.fileURL?.lastPathComponent : nil
    }

    func statusSnapshot() -> (active: Bool,
                              file: String,
                              packets: UInt64,
                              bytes: UInt64,
                              dropped: Int,
                              startedAt: TimeInterval,
                              elapsed: TimeInterval,
                              maxBytes: UInt64,
                              maxDuration: TimeInterval,
                              lastStopReason: String) {
        lock.lock()
        let current = recorder
        let reason = lastStopReason
        lock.unlock()

        if let snap = current?.snapshot() {
            if !snap.active {
                active.store(false, ordering: .relaxed)
            }
            return (
                active: snap.active,
                file: snap.active ? (snap.file ?? "") : "",
                packets: snap.packets,
                bytes: snap.bytes,
                dropped: snap.dropped,
                startedAt: snap.startedAt,
                elapsed: snap.elapsed,
                maxBytes: snap.maxBytes,
                maxDuration: snap.maxDuration,
                lastStopReason: snap.stopReason ?? reason
            )
        }
        return (false, "", 0, 0, 0, 0, 0, PcapRecorder.defaultMaxFileBytes, PcapRecorder.defaultMaxDurationSeconds, reason)
    }

    func append(_ packet: Data, outbound: Bool) {
        guard active.load(ordering: .relaxed) else { return }
        lock.lock()
        let current = recorder
        lock.unlock()
        current?.append(packet, outbound: outbound)
    }
}

private extension Data {
    mutating func appendLE16(_ value: UInt16) {
        append(UInt8(value & 0xFF))
        append(UInt8((value >> 8) & 0xFF))
    }

    mutating func appendLE32(_ value: UInt32) {
        append(UInt8(value & 0xFF))
        append(UInt8((value >> 8) & 0xFF))
        append(UInt8((value >> 16) & 0xFF))
        append(UInt8((value >> 24) & 0xFF))
    }
}
