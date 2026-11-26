import Foundation

/// pcapng 抓包：TUN 上的原始 IP 包，双向。
///
/// 与 HTTP 抓包（`CaptureRecorder`）分工：这里不解析 HTTP、不做 TLS 解密，
/// 只看裸 IP 包，适合排查 QUIC/UDP/TLS 握手和非 HTTP 流量。包里的地址可能
/// 是 fake-IP（198.18.x.x），域名要结合连接记录/DNS 记录还原。
///
/// 性能：数据面只把 EPB 追加到内存缓冲（短锁），由串行队列按 256KB 批量
/// 落盘；缓冲区超过 4MB 或文件超过 256MB 时丢包并计数——pcap 是旁路，
/// 不能反过来阻塞转发。
final class PcapRecorder: @unchecked Sendable {
    /// LINKTYPE_RAW：链路层载荷直接是 IPv4/IPv6 包。
    static let linkTypeRaw: UInt16 = 101
    static let maxPendingBytes = 4 * 1024 * 1024
    static let flushThreshold = 256 * 1024
    static let maxFileBytes: UInt64 = 256 * 1024 * 1024

    private let lock = NSLock()
    private let writeQueue = DispatchQueue(label: "com.alick.sdp.pcap.write",
                                           qos: .utility)
    private var handle: FileHandle?
    private var pending = Data()
    private var active = true
    private var dropped = 0
    private(set) var fileURL: URL?

    /// 创建一个新的 pcapng 文件并写入 SHB + 两个 IDB（in/out）。
    init(directory: URL) throws {
        try FileManager.default.createDirectory(at: directory,
                                                withIntermediateDirectories: true)
        let url = Self.uniqueURL(in: directory)
        FileManager.default.createFile(atPath: url.path, contents: nil)
        let handle = try FileHandle(forWritingTo: url)
        self.handle = handle
        self.fileURL = url
        var header = Data()
        header.append(Self.sectionHeaderBlock())
        header.append(Self.interfaceDescriptionBlock(name: "utun-in"))
        header.append(Self.interfaceDescriptionBlock(name: "utun-out"))
        pending = header
    }

    /// 追加一个包。`outbound` 表示 NE → utun（否则 utun → NE）。
    /// 就地写入 `pending` 缓冲，消除每包 2–3 次中间 `Data` / `[UInt8]` 堆分配。
    func append(_ packet: Data, outbound: Bool) {
        guard packet.count >= 20 else { return }
        let version = packet[packet.startIndex] >> 4
        guard version == 4 || version == 6 else { return }
        let micros = UInt64(Date().timeIntervalSince1970 * 1_000_000)
        lock.lock()
        guard active else { lock.unlock(); return }
        guard pending.count < Self.maxPendingBytes else {
            dropped += 1
            lock.unlock()
            return
        }
        Self.appendEnhancedPacketBlock(to: &pending, packet: packet,
                                       interface: outbound ? 1 : 0,
                                       micros: micros)
        var flush = Data()
        if pending.count >= Self.flushThreshold {
            flush = pending
            pending.removeAll(keepingCapacity: true)
        }
        lock.unlock()
        if !flush.isEmpty { writeQueue.async { self.write(flush) } }
    }

    /// 收尾：刷出剩余缓冲、关闭文件。返回文件名/字节数/丢包数。
    @discardableResult
    func finish() -> (file: URL?, bytes: UInt64, dropped: Int) {
        lock.lock()
        active = false
        let rest = pending
        pending.removeAll()
        lock.unlock()
        writeQueue.sync { [self] in
            write(rest)
            handle?.closeFile()
            handle = nil
        }
        lock.lock()
        let result = (fileURL, bytesWritten, dropped)
        lock.unlock()
        return result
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

    private var bytesWritten: UInt64 = 0

    /// 只在 writeQueue 上调用。
    private func write(_ data: Data) {
        guard !data.isEmpty, let handle else { return }
        do {
            try handle.write(contentsOf: data)
            bytesWritten += UInt64(data.count)
            if bytesWritten > Self.maxFileBytes {
                lock.lock(); active = false; lock.unlock()
                Diag.log("pcap", "pcap 文件超过 \(Self.maxFileBytes) 字节，自动停止")
            }
        } catch {
            Diag.log("pcap", "写盘失败：\(error.localizedDescription)")
        }
    }

    // MARK: - pcapng 编码

    private static func uniqueURL(in directory: URL) -> URL {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyy-MM-dd-HHmmss"
        let base = "pcap-\(formatter.string(from: Date()))"
        var name = base
        var suffix = 2
        var url = directory.appendingPathComponent("\(name).pcapng")
        while FileManager.default.fileExists(atPath: url.path) {
            name = "\(base)-\(suffix)"
            url = directory.appendingPathComponent("\(name).pcapng")
            suffix += 1
        }
        return url
    }

    private static func block(type: UInt32, body: Data) -> Data {
        var out = Data(capacity: body.count + 12)
        out.appendLE32(type)
        let total = UInt32(body.count + 12)
        out.appendLE32(total)
        out.append(body)
        out.appendLE32(total)
        return out
    }

    private static func sectionHeaderBlock() -> Data {
        var body = Data()
        body.appendLE32(0x1A2B_3C4D)          // byte-order magic
        body.appendLE16(1); body.appendLE16(0) // version 1.0
        body.appendLE64(UInt64.max)            // section length unknown
        body.appendLE16(0); body.appendLE16(0) // opt_endofopt
        return block(type: 0x0A0D_0D0A, body: body)
    }

    private static func interfaceDescriptionBlock(name: String) -> Data {
        var body = Data()
        body.appendLE16(linkTypeRaw)
        body.appendLE16(0)                     // reserved
        body.appendLE32(262_144)               // snaplen（0=unlimited 有些读取器会误判）
        let nameBytes = Array(name.utf8)
        body.appendLE16(2)                     // if_name
        body.appendLE16(UInt16(nameBytes.count))
        body.append(contentsOf: nameBytes)
        if nameBytes.count % 4 != 0 {
            body.append(contentsOf: [UInt8](repeating: 0,
                                            count: 4 - nameBytes.count % 4))
        }
        body.appendLE16(0); body.appendLE16(0) // opt_endofopt
        return block(type: 1, body: body)
    }

    private static let zeroPad3: [UInt8] = [0, 0, 0]

    private static func appendEnhancedPacketBlock(to out: inout Data,
                                                  packet: Data,
                                                  interface: UInt32,
                                                  micros: UInt64) {
        let pktLen = packet.count
        let padLen = (4 - (pktLen & 3)) & 3
        let total = UInt32(32 + pktLen + padLen)
        out.appendLE32(6)                                       // EPB block type
        out.appendLE32(total)                                   // block total length
        out.appendLE32(interface)                               // interface ID
        out.appendLE32(UInt32(truncatingIfNeeded: micros >> 32))
        out.appendLE32(UInt32(truncatingIfNeeded: micros))
        out.appendLE32(UInt32(pktLen))                          // captured len
        out.appendLE32(UInt32(pktLen))                          // original len
        out.append(packet)
        if padLen > 0 {
            out.append(contentsOf: zeroPad3.prefix(padLen))
        }
        out.appendLE32(total)                                   // trailing block length
    }
}

/// 数据面写入点：避免 PacketDispatcher 直接持有 recorder。
/// append 只短暂取一次引用，真正的写盘在 PcapRecorder 内部串行化。
final class PcapSink: @unchecked Sendable {
    private let lock = NSLock()
    private var recorder: PcapRecorder?

    func start(directory: URL) -> String? {
        lock.lock(); defer { lock.unlock() }
        if let recorder, recorder.isActive {
            return recorder.fileURL?.lastPathComponent
        }
        // 达到文件上限后 recorder 会自己置 inactive；此时要收尾关闭句柄，
        // 不能直接丢掉再新建一个（会泄漏旧文件句柄）。
        _ = recorder?.finish()
        guard let created = try? PcapRecorder(directory: directory) else { return nil }
        recorder = created
        return created.fileURL?.lastPathComponent
    }

    func stop() -> (file: String?, bytes: UInt64, dropped: Int) {
        lock.lock()
        let current = recorder
        recorder = nil
        lock.unlock()
        guard let result = current?.finish() else { return (nil, 0, 0) }
        return (result.file?.lastPathComponent, result.bytes, result.dropped)
    }

    var currentFile: String? {
        lock.lock(); defer { lock.unlock() }
        return recorder?.isActive == true ? recorder?.fileURL?.lastPathComponent : nil
    }

    func append(_ packet: Data, outbound: Bool) {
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

    mutating func appendLE64(_ value: UInt64) {
        for shift in stride(from: 0, through: 56, by: 8) {
            append(UInt8((value >> UInt64(shift)) & 0xFF))
        }
    }
}
