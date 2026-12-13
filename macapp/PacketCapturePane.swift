import SwiftUI
import FlameShared
import AppKit
import Combine

/// L3 原始数据包抓取页（参考 Surge「数据包获取」）：
///
/// 隧道核心（`FlameNE` / `PacketDispatcher`）旁路录制经过虚拟网卡的原始 IP 数据包，
/// 以标准 `.pcap`（libpcap 2.4 / `LINKTYPE_RAW`）落盘至 App Group 共享容器 `pcap/` 目录。
/// 本页通过现有 provider message IPC（`pcap-start` / `pcap-stop` / `pcap-status`）控制启停
/// 与自动停止上限，并直接读取共享容器中的会话文件进行展示、删除、访达定位或 Wireshark 打开。
struct PacketCapturePane: View {
    var toolbarFilter: CaptureToolbarFilterModel? = nil

    private enum DurationLimitOption: Int, CaseIterable, Identifiable {
        case oneMinute = 60
        case fiveMinutes = 300
        case fifteenMinutes = 900
        case thirtyMinutes = 1800
        case unlimited = 0

        var id: Int { rawValue }

        var title: String {
            switch self {
            case .oneMinute: return "1 分钟"
            case .fiveMinutes: return "5 分钟"
            case .fifteenMinutes: return "15 分钟"
            case .thirtyMinutes: return "30 分钟"
            case .unlimited: return "不限"
            }
        }
    }

    private enum SizeLimitOption: Int, CaseIterable, Identifiable {
        case mb32 = 32
        case mb64 = 64
        case mb128 = 128
        case mb256 = 256
        case mb512 = 512

        var id: Int { rawValue }

        var title: String { "\(rawValue) MB" }

        var bytes: UInt64 { UInt64(rawValue) * 1024 * 1024 }
    }

    struct SessionItem: Identifiable, Equatable {
        let name: String
        let url: URL
        let createdAt: Date
        let modifiedAt: Date
        let fileSize: UInt64
        let packetCount: Int?
        let durationSeconds: TimeInterval?

        var id: String { name }
    }

    private struct LiveStatus {
        var active = false
        var file = ""
        var packets: UInt64 = 0
        var bytes: UInt64 = 0
        var dropped: Int = 0
        var startedAt: TimeInterval = 0
        var elapsed: TimeInterval = 0
        var maxBytes: UInt64 = 256 * 1024 * 1024
        var maxDuration: TimeInterval = 300
        var lastStopReason: String = ""
    }

    private static let durationLimitKey = "flame.pcap.durationLimitSec"
    private static let sizeLimitKey = "flame.pcap.sizeLimitMB"

    @State private var durationLimit: DurationLimitOption = {
        let saved = UserDefaults.standard.object(forKey: durationLimitKey) as? Int
        return saved.flatMap(DurationLimitOption.init(rawValue:)) ?? .fiveMinutes
    }()
    @State private var sizeLimit: SizeLimitOption = {
        let saved = UserDefaults.standard.object(forKey: sizeLimitKey) as? Int
        return saved.flatMap(SizeLimitOption.init(rawValue:)) ?? .mb256
    }()

    @State private var status = LiveStatus()
    @State private var busy = false
    @State private var sessions: [SessionItem] = []
    @State private var searchText: String = ""
    @State private var selectedID: String?
    @State private var pendingDelete: SessionItem?
    @State private var notice: String?
    @State private var pollTask: Task<Void, Never>?
    @State private var reloadGeneration = 0
    @State private var wiresharkInstalled = Self.findWiresharkURL() != nil

    private static let timeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "yyyy-MM-dd HH:mm:ss"
        return f
    }()

    private static let byteFormatter: ByteCountFormatter = {
        let f = ByteCountFormatter()
        f.countStyle = .binary
        return f
    }()

    private var pcapDirectory: URL? {
        SharedStore.dataDirectory?.appendingPathComponent("pcap", isDirectory: true)
    }

    private var filteredSessions: [SessionItem] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !q.isEmpty else { return sessions }
        return sessions.filter { $0.name.range(of: q, options: .caseInsensitive) != nil }
    }

    var body: some View {
        VStack(spacing: 0) {
            controlHeader
            Divider()
            if status.active {
                liveBanner
                Divider()
            }
            if sessions.isEmpty {
                emptyState
            } else {
                sessionTable
            }
        }
        .clipped()
        .onAppear {
            searchText = toolbarFilter?.searchText ?? ""
            wiresharkInstalled = Self.findWiresharkURL() != nil
            refreshStatus(reloadOnStop: false)
            reloadSessions()
            startPolling()
        }
        .onReceive(toolbarFilter?.$searchText.eraseToAnyPublisher() ?? Empty().eraseToAnyPublisher()) { text in
            if searchText != text { searchText = text }
        }
        .onReceive(toolbarFilter?.refreshRequested.eraseToAnyPublisher() ?? Empty().eraseToAnyPublisher()) { target in
            guard target == .packet else { return }
            refreshStatus(reloadOnStop: false)
            reloadSessions()
        }
        .onDisappear {
            pollTask?.cancel()
            pollTask = nil
        }
        .alert("删除数据包文件？", isPresented: Binding(
            get: { pendingDelete != nil },
            set: { if !$0 { pendingDelete = nil } }
        )) {
            Button("取消", role: .cancel) { pendingDelete = nil }
            Button("删除", role: .destructive) {
                if let item = pendingDelete {
                    deleteSession(item)
                }
                pendingDelete = nil
            }
        } message: {
            if let item = pendingDelete {
                Text("将永久删除「\(item.name)」（\(Self.byteFormatter.string(fromByteCount: Int64(item.fileSize)))），无法恢复。")
            }
        }
    }

    // MARK: - 顶部控制栏

    private var controlHeader: some View {
        HStack(spacing: 10) {
            Button {
                toggleCapture()
            } label: {
                HStack(spacing: 5) {
                    Circle()
                        .fill(status.active ? Color.red : Color.secondary.opacity(0.45))
                        .frame(width: 7, height: 7)
                    Text(status.active ? "停止录制" : "开始录制")
                }
            }
            .buttonStyle(.borderedProminent)
            .tint(status.active ? .red : .accentColor)
            .controlSize(.small)
            .disabled(busy)

            Divider()
                .frame(height: 14)

            HStack(spacing: 5) {
                Text("时长")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                Picker("时长上限", selection: $durationLimit) {
                    ForEach(DurationLimitOption.allCases) { opt in
                        Text(opt.title).tag(opt)
                    }
                }
                .labelsHidden()
                .controlSize(.small)
                .frame(width: 78)
                .disabled(status.active || busy)
                .onChange(of: durationLimit) { _, newValue in
                    UserDefaults.standard.set(newValue.rawValue, forKey: Self.durationLimitKey)
                }
            }

            HStack(spacing: 5) {
                Text("体积")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                Picker("体积上限", selection: $sizeLimit) {
                    ForEach(SizeLimitOption.allCases) { opt in
                        Text(opt.title).tag(opt)
                    }
                }
                .labelsHidden()
                .controlSize(.small)
                .frame(width: 78)
                .disabled(status.active || busy)
                .onChange(of: sizeLimit) { _, newValue in
                    UserDefaults.standard.set(newValue.rawValue, forKey: Self.sizeLimitKey)
                }
            }

            Spacer(minLength: 4)

            if let notice {
                Text(notice)
                    .font(.system(size: 10.5))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.tail)
            }

            if toolbarFilter == nil {
                Button {
                    refreshStatus(reloadOnStop: false)
                    reloadSessions()
                } label: {
                    Image(systemName: "arrow.clockwise")
                }
                .controlSize(.small)
                .help("刷新数据包列表")
            }

            Button {
                openPcapDirectory()
            } label: {
                Image(systemName: "folder")
            }
            .controlSize(.small)
            .help("在访达中打开数据包目录")
            .disabled(pcapDirectory == nil)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
    }

    // MARK: - 录制中实时状态条

    private var liveBanner: some View {
        HStack(spacing: 14) {
            HStack(spacing: 6) {
                Image(systemName: "record.circle.fill")
                    .foregroundStyle(.red)
                Text(status.file.isEmpty ? "正在录制数据包…" : status.file)
                    .font(.system(size: 12, weight: .medium, design: .monospaced))
            }

            Label(formatDuration(status.elapsed) + (status.maxDuration > 0 ? " / \(formatDuration(status.maxDuration))" : ""),
                  systemImage: "clock")
                .font(.system(size: 11, design: .monospaced))
                .foregroundStyle(.secondary)

            Label("\(status.packets) 包", systemImage: "shippingbox")
                .font(.system(size: 11, design: .monospaced))
                .foregroundStyle(.secondary)

            Label("\(Self.byteFormatter.string(fromByteCount: Int64(status.bytes))) / \(Self.byteFormatter.string(fromByteCount: Int64(status.maxBytes)))",
                  systemImage: "internaldrive")
                .font(.system(size: 11, design: .monospaced))
                .foregroundStyle(.secondary)

            if status.dropped > 0 {
                Label("丢弃 \(status.dropped)", systemImage: "exclamationmark.triangle.fill")
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(.orange)
            }

            Spacer()
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 7)
        .background(Color.red.opacity(0.06))
    }

    // MARK: - 会话列表

    private var sessionTable: some View {
        Table(filteredSessions, selection: $selectedID) {
            TableColumn("文件") { item in
                HStack(spacing: 6) {
                    Image(systemName: "doc.zipper")
                        .foregroundStyle(isItemActive(item) ? .red : .secondary)
                    Text(item.name)
                        .font(.system(size: 12, design: .monospaced))
                        .lineLimit(1)
                    if isItemActive(item) {
                        Text("录制中")
                            .font(.system(size: 9, weight: .semibold))
                            .foregroundStyle(.white)
                            .padding(.horizontal, 5)
                            .padding(.vertical, 1)
                            .background(Color.red, in: Capsule())
                    }
                }
            }
            .width(min: 220, ideal: 260)

            TableColumn("包数") { item in
                if isItemActive(item) {
                    Text("\(status.packets)")
                        .font(.system(size: 12, design: .monospaced))
                } else if let count = item.packetCount {
                    Text("\(count)")
                        .font(.system(size: 12, design: .monospaced))
                } else {
                    Text("—")
                        .font(.system(size: 12))
                        .foregroundStyle(.tertiary)
                }
            }
            .width(min: 70, ideal: 90)

            TableColumn("大小") { item in
                let displayBytes = isItemActive(item) ? max(item.fileSize, status.bytes) : item.fileSize
                Text(Self.byteFormatter.string(fromByteCount: Int64(displayBytes)))
                    .font(.system(size: 12, design: .monospaced))
            }
            .width(min: 80, ideal: 100)

            TableColumn("时长") { item in
                if isItemActive(item) {
                    Text(formatDuration(status.elapsed))
                        .font(.system(size: 12, design: .monospaced))
                } else if let dur = item.durationSeconds {
                    Text(formatDuration(dur))
                        .font(.system(size: 12, design: .monospaced))
                } else {
                    Text("—")
                        .font(.system(size: 12))
                        .foregroundStyle(.tertiary)
                }
            }
            .width(min: 70, ideal: 86)

            TableColumn("时间") { item in
                Text(Self.timeFormatter.string(from: item.createdAt))
                    .font(.system(size: 12, design: .monospaced))
                    .foregroundStyle(.secondary)
            }
            .width(min: 145, ideal: 165)

            TableColumn("操作") { item in
                HStack(spacing: 6) {
                    Button {
                        openWithWireshark(item)
                    } label: {
                        Label(wiresharkInstalled ? "Wireshark" : "打开", systemImage: "waveform.path.ecg")
                            .labelStyle(.titleAndIcon)
                            .font(.system(size: 11))
                    }
                    .buttonStyle(.borderless)
                    .help(wiresharkInstalled ? "使用 Wireshark 打开此数据包文件" : "使用系统默认应用打开此数据包文件")

                    Button {
                        revealInFinder(item)
                    } label: {
                        Image(systemName: "folder")
                            .font(.system(size: 11))
                    }
                    .buttonStyle(.borderless)
                    .help("在访达中显示")

                    Button(role: .destructive) {
                        pendingDelete = item
                    } label: {
                        Image(systemName: "trash")
                            .font(.system(size: 11))
                    }
                    .buttonStyle(.borderless)
                    .disabled(isItemActive(item))
                    .help(isItemActive(item) ? "正在录制，请先停止后再删除" : "删除此数据包文件")
                }
            }
            .width(min: 145, ideal: 165)
        }
        .contextMenu(forSelectionType: String.self) { ids in
            if let id = ids.first, let item = sessions.first(where: { $0.id == id }) {
                Button(wiresharkInstalled ? "用 Wireshark 打开" : "用默认应用打开") {
                    openWithWireshark(item)
                }
                Button("在访达中显示") {
                    revealInFinder(item)
                }
                Divider()
                Button("删除", role: .destructive) {
                    pendingDelete = item
                }
                .disabled(isItemActive(item))
            }
        } primaryAction: { ids in
            if let id = ids.first, let item = sessions.first(where: { $0.id == id }) {
                openWithWireshark(item)
            }
        }
    }

    // MARK: - 空状态

    private var emptyState: some View {
        VStack(spacing: 12) {
            Image(systemName: "waveform.and.magnifyingglass")
                .font(.system(size: 36))
                .foregroundStyle(.tertiary)
            Text("还没有数据包录制记录")
                .font(.system(size: 14, weight: .medium))
            Text("隧道核心会旁路录制经过虚拟网卡的原始 IP 数据包（标准 .pcap 格式），无需开启 MITM，适用于排查 QUIC、UDP、TLS 握手及非 HTTP 流量。")
                .font(.system(size: 12))
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 440)
            Button("开始录制数据包") {
                toggleCapture()
            }
            .buttonStyle(.borderedProminent)
            .disabled(busy || status.active)
            .padding(.top, 4)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding(32)
    }

    // MARK: - IPC 控制与轮询

    private func startPolling() {
        pollTask?.cancel()
        pollTask = Task { @MainActor in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(1))
                guard !Task.isCancelled else { break }
                if status.active {
                    refreshStatus(reloadOnStop: true)
                }
            }
        }
    }

    private func refreshStatus(reloadOnStop: Bool) {
        let wasActive = status.active
        MergedTunnel.captureCommand("pcap-status") { text in
            guard let text,
                  let data = text.data(using: .utf8),
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
            else {
                if wasActive {
                    status.active = false
                    status.file = ""
                    if reloadOnStop { reloadSessions() }
                }
                return
            }
            let file = obj["file"] as? String ?? ""
            let active = (obj["active"] as? Bool) ?? !file.isEmpty
            let packets = (obj["packets"] as? NSNumber)?.uint64Value ?? 0
            let bytes = (obj["bytes"] as? NSNumber)?.uint64Value ?? 0
            let dropped = (obj["dropped"] as? NSNumber)?.intValue ?? 0
            let startedAt = (obj["startedAt"] as? NSNumber)?.doubleValue ?? 0
            let elapsed = (obj["elapsed"] as? NSNumber)?.doubleValue ?? 0
            let maxBytes = (obj["maxBytes"] as? NSNumber)?.uint64Value ?? sizeLimit.bytes
            let maxDuration = (obj["maxDuration"] as? NSNumber)?.doubleValue ?? TimeInterval(durationLimit.rawValue)
            let lastReason = obj["lastStopReason"] as? String ?? ""

            status = LiveStatus(
                active: active,
                file: file,
                packets: packets,
                bytes: bytes,
                dropped: dropped,
                startedAt: startedAt,
                elapsed: elapsed,
                maxBytes: maxBytes,
                maxDuration: maxDuration,
                lastStopReason: lastReason
            )

            if wasActive && !active {
                if lastReason == "max_duration" {
                    notice = "已达到时长上限，录制自动停止"
                } else if lastReason == "max_size" {
                    notice = "已达到体积上限，录制自动停止"
                }
                if reloadOnStop {
                    reloadSessions()
                }
            }
        }
    }

    private func toggleCapture() {
        guard !busy else { return }
        busy = true
        let shouldStart = !status.active
        let command: String
        if shouldStart {
            let payload: [String: Any] = [
                "maxBytes": sizeLimit.bytes,
                "maxDuration": durationLimit.rawValue,
            ]
            if let data = try? JSONSerialization.data(withJSONObject: payload),
               let json = String(data: data, encoding: .utf8) {
                command = "pcap-start:\(json)"
            } else {
                command = "pcap-start"
            }
        } else {
            command = "pcap-stop"
        }

        MergedTunnel.captureCommand(command) { text in
            busy = false
            guard let text,
                  let data = text.data(using: .utf8),
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
            else {
                status.active = false
                notice = shouldStart ? "无法开始录制：隧道未连接或共享目录不可用" : "无法联系隧道核心"
                return
            }

            if shouldStart {
                let file = obj["file"] as? String ?? ""
                if !file.isEmpty {
                    status.active = true
                    status.file = file
                    status.packets = 0
                    status.bytes = 24
                    status.dropped = 0
                    status.elapsed = 0
                    status.maxBytes = (obj["maxBytes"] as? NSNumber)?.uint64Value ?? sizeLimit.bytes
                    status.maxDuration = (obj["maxDuration"] as? NSNumber)?.doubleValue ?? TimeInterval(durationLimit.rawValue)
                    notice = "正在录制：\(file)"
                    reloadSessions()
                } else {
                    status.active = false
                    notice = "录制未开始：隧道未连接或目录不可用"
                }
            } else {
                status.active = false
                status.file = ""
                let bytes = (obj["bytes"] as? NSNumber)?.uint64Value ?? 0
                let packets = (obj["packets"] as? NSNumber)?.uint64Value ?? 0
                let dropped = (obj["dropped"] as? NSNumber)?.intValue ?? 0
                let dropText = dropped > 0 ? "，丢弃 \(dropped) 包" : ""
                notice = "录制已停止（\(packets) 包，\(Self.byteFormatter.string(fromByteCount: Int64(bytes)))\(dropText)）"
                reloadSessions()
            }
        }
    }

    // MARK: - 会话扫描与文件操作

    private func isItemActive(_ item: SessionItem) -> Bool {
        status.active && !status.file.isEmpty && status.file == item.name
    }

    private func reloadSessions() {
        reloadGeneration += 1
        let gen = reloadGeneration
        guard let dir = pcapDirectory else {
            sessions = []
            return
        }
        DispatchQueue.global(qos: .userInitiated).async {
            let loaded = Self.scanSessions(in: dir)
            DispatchQueue.main.async {
                guard gen == reloadGeneration else { return }
                sessions = loaded
            }
        }
    }

    private func deleteSession(_ item: SessionItem) {
        guard !isItemActive(item) else {
            notice = "正在录制的文件无法删除，请先停止录制"
            return
        }
        do {
            try FileManager.default.removeItem(at: item.url)
            if selectedID == item.id { selectedID = nil }
            notice = "已删除：\(item.name)"
            reloadSessions()
        } catch {
            notice = "删除失败：\(error.localizedDescription)"
        }
    }

    private func revealInFinder(_ item: SessionItem) {
        NSWorkspace.shared.activateFileViewerSelecting([item.url])
    }

    private func openPcapDirectory() {
        guard let dir = pcapDirectory else { return }
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        NSWorkspace.shared.open(dir)
    }

    private func openWithWireshark(_ item: SessionItem) {
        if let appURL = Self.findWiresharkURL() {
            let config = NSWorkspace.OpenConfiguration()
            NSWorkspace.shared.open([item.url], withApplicationAt: appURL, configuration: config) { _, error in
                if let error {
                    DispatchQueue.main.async {
                        notice = "打开 Wireshark 失败：\(error.localizedDescription)"
                    }
                }
            }
        } else {
            // 未安装 Wireshark 时尝试系统默认应用打开，并在提示栏给出指引
            if !NSWorkspace.shared.open(item.url) {
                revealInFinder(item)
            }
            notice = "未检测到 Wireshark，已交由系统处理（可在访达中查看文件）"
        }
    }

    private static func findWiresharkURL() -> URL? {
        if let url = NSWorkspace.shared.urlForApplication(withBundleIdentifier: "org.wireshark.Wireshark") {
            return url
        }
        let fallback = URL(fileURLWithPath: "/Applications/Wireshark.app")
        return FileManager.default.fileExists(atPath: fallback.path) ? fallback : nil
    }

    private func formatDuration(_ seconds: TimeInterval) -> String {
        let total = max(0, Int(seconds.rounded(.down)))
        let h = total / 3600
        let m = (total % 3600) / 60
        let s = total % 60
        if h > 0 {
            return String(format: "%d:%02d:%02d", h, m, s)
        }
        return String(format: "%02d:%02d", m, s)
    }

    // MARK: - 轻量级 .pcap / .pcapng 元数据解析

    private nonisolated static func scanSessions(in directory: URL) -> [SessionItem] {
        let fm = FileManager.default
        guard let urls = try? fm.contentsOfDirectory(
            at: directory,
            includingPropertiesForKeys: [.creationDateKey, .contentModificationDateKey, .fileSizeKey],
            options: [.skipsHiddenFiles]
        ) else {
            return []
        }

        var items: [SessionItem] = []
        for url in urls {
            let ext = url.pathExtension.lowercased()
            guard ext == "pcap" || ext == "pcapng" else { continue }
            let values = try? url.resourceValues(forKeys: [.creationDateKey, .contentModificationDateKey, .fileSizeKey])
            let modified = values?.contentModificationDate ?? Date.distantPast
            let created = values?.creationDate ?? modified
            let size = UInt64(max(0, values?.fileSize ?? 0))
            let stats = inspectPcapStats(url: url, ext: ext)
            items.append(SessionItem(
                name: url.lastPathComponent,
                url: url,
                createdAt: created,
                modifiedAt: modified,
                fileSize: size,
                packetCount: stats?.packets,
                durationSeconds: stats?.duration
            ))
        }
        return items.sorted { $0.modifiedAt > $1.modifiedAt }
    }

    /// 逐包跳过载荷，仅扫描头部以获取准确包数和首尾包时间跨度（不将整个大文件读入内存）。
    private nonisolated static func inspectPcapStats(url: URL, ext: String) -> (packets: Int, duration: TimeInterval?)? {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return nil }
        defer { try? handle.close() }

        if ext == "pcap" {
            return inspectClassicPcap(handle: handle)
        } else {
            return inspectPcapng(handle: handle)
        }
    }

    private nonisolated static func inspectClassicPcap(handle: FileHandle) -> (packets: Int, duration: TimeInterval?)? {
        guard let header = try? handle.read(upToCount: 24), header.count == 24 else { return nil }
        let magicLE = le32(header, 0)
        let isLittleEndian: Bool
        let isNano: Bool
        switch magicLE {
        case 0xA1B2_C3D4:
            isLittleEndian = true; isNano = false
        case 0xA1B2_3C4D:
            isLittleEndian = true; isNano = true
        case 0xD4C3_B2A1:
            isLittleEndian = false; isNano = false
        case 0x4D3C_B2A1:
            isLittleEndian = false; isNano = true
        default:
            return nil
        }

        var count = 0
        var firstTs: Double?
        var lastTs: Double?
        var offset: UInt64 = 24
        let fileSize = (try? handle.seekToEnd()) ?? 0
        try? handle.seek(toOffset: offset)

        while offset + 16 <= fileSize {
            guard let rec = try? handle.read(upToCount: 16), rec.count == 16 else { break }
            let sec = isLittleEndian ? le32(rec, 0) : be32(rec, 0)
            let sub = isLittleEndian ? le32(rec, 4) : be32(rec, 4)
            let inclLen = UInt64(isLittleEndian ? le32(rec, 8) : be32(rec, 8))
            let nextOffset = offset + 16 + inclLen
            if nextOffset > fileSize { break }
            let ts = Double(sec) + Double(sub) / (isNano ? 1_000_000_000.0 : 1_000_000.0)
            if firstTs == nil { firstTs = ts }
            lastTs = ts
            count += 1
            offset = nextOffset
            if (try? handle.seek(toOffset: offset)) == nil { break }
        }
        let duration: TimeInterval? = if let firstTs, let lastTs, lastTs >= firstTs { lastTs - firstTs } else { nil }
        return (count, duration)
    }

    private nonisolated static func inspectPcapng(handle: FileHandle) -> (packets: Int, duration: TimeInterval?)? {
        let fileSize = (try? handle.seekToEnd()) ?? 0
        try? handle.seek(toOffset: 0)
        var offset: UInt64 = 0
        var count = 0
        var firstTs: Double?
        var lastTs: Double?

        while offset + 12 <= fileSize {
            guard let hdr = try? handle.read(upToCount: 8), hdr.count == 8 else { break }
            let blockType = le32(hdr, 0)
            let blockLen = UInt64(le32(hdr, 4))
            guard blockLen >= 12, offset + blockLen <= fileSize else { break }
            if blockType == 6, blockLen >= 32 {
                // EPB: interface(4) + tsHigh(4) + tsLow(4)
                if let epb = try? handle.read(upToCount: 12), epb.count == 12 {
                    let hi = UInt64(le32(epb, 4))
                    let lo = UInt64(le32(epb, 8))
                    let micros = (hi << 32) | lo
                    let ts = Double(micros) / 1_000_000.0
                    if firstTs == nil { firstTs = ts }
                    lastTs = ts
                }
                count += 1
            }
            offset += blockLen
            if (try? handle.seek(toOffset: offset)) == nil { break }
        }
        let duration: TimeInterval? = if let firstTs, let lastTs, lastTs >= firstTs { lastTs - firstTs } else { nil }
        return (count, duration)
    }

    private nonisolated static func le32(_ d: Data, _ o: Int) -> UInt32 {
        UInt32(d[o]) | (UInt32(d[o + 1]) << 8) | (UInt32(d[o + 2]) << 16) | (UInt32(d[o + 3]) << 24)
    }

    private nonisolated static func be32(_ d: Data, _ o: Int) -> UInt32 {
        (UInt32(d[o]) << 24) | (UInt32(d[o + 1]) << 16) | (UInt32(d[o + 2]) << 8) | UInt32(d[o + 3])
    }
}
