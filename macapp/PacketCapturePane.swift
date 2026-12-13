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

    // MARK: - 底部数据包解析面板状态
    @State private var inspectorHeight: CGFloat = 320
    @State private var dragStartHeight: CGFloat? = nil
    @State private var isHoveringDivider = false
    @State private var packets: [PcapPacketSummary] = []
    @State private var packetsTruncated = false
    @State private var loadingPackets = false
    @State private var packetLoadGeneration = 0
    @State private var selectedPacketID: Int? = nil
    @State private var packetFilterText: String = ""
    @State private var packetProtoFilter: String = "全部"
    @State private var selectedPacketDetail: PcapPacketDetail? = nil
    @State private var detailTab: PacketDetailTab = .decoded
    @State private var detailLoadGeneration = 0

    private enum PacketDetailTab: String, CaseIterable, Identifiable {
        case decoded = "解析"
        case hex = "Hex"
        case payload = "文本"
        var id: String { rawValue }
    }

    private static let packetProtoOptions = ["全部", "TCP", "UDP", "DNS", "TLS", "HTTP", "ICMP"]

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

    private var selectedSession: SessionItem? {
        guard let selectedID else { return nil }
        return sessions.first(where: { $0.id == selectedID })
    }

    private var filteredPackets: [PcapPacketSummary] {
        let q = packetFilterText.trimmingCharacters(in: .whitespacesAndNewlines)
        let proto = packetProtoFilter
        if q.isEmpty && proto == "全部" { return packets }
        return packets.filter { pkt in
            if proto != "全部" {
                let p = pkt.protocolName.uppercased()
                if proto == "ICMP" {
                    if !p.hasPrefix("ICMP") { return false }
                } else if p != proto {
                    return false
                }
            }
            if !q.isEmpty {
                let hit = pkt.srcEndpoint.range(of: q, options: .caseInsensitive) != nil
                    || pkt.dstEndpoint.range(of: q, options: .caseInsensitive) != nil
                    || pkt.protocolName.range(of: q, options: .caseInsensitive) != nil
                    || pkt.info.range(of: q, options: .caseInsensitive) != nil
                    || "\(pkt.index)".contains(q)
                if !hit { return false }
            }
            return true
        }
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
                    .frame(maxWidth: .infinity, maxHeight: .infinity)

                if let session = selectedSession {
                    inspectorResizeHandle
                    packetInspectorPanel(for: session)
                        .frame(maxWidth: .infinity)
                        .frame(height: inspectorHeight)
                        .clipped()
                }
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
            if selectedSession != nil {
                loadPacketsForSelectedSession()
            }
        }
        .onChange(of: selectedID) { _, _ in
            packetFilterText = ""
            packetProtoFilter = "全部"
            loadPacketsForSelectedSession()
        }
        .onChange(of: selectedPacketID) { _, _ in
            loadDetailForSelectedPacket()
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

    // MARK: - 底部数据包解析面板（左：包列表，右：包详情）

    private var inspectorResizeHandle: some View {
        ZStack {
            Capsule()
                .fill(Color.primary.opacity((isHoveringDivider || dragStartHeight != nil) ? 0.55 : 0.30))
                .frame(width: 32, height: 3.5)
        }
        .frame(height: 10)
        .frame(maxWidth: .infinity)
        .background(.quaternary.opacity(0.2))
        .overlay(alignment: .top) {
            Rectangle().fill(Color.primary.opacity(0.08)).frame(height: 0.5)
        }
        .overlay(alignment: .bottom) {
            Rectangle().fill(Color.primary.opacity(0.08)).frame(height: 0.5)
        }
        .contentShape(Rectangle())
        .onHover { inside in
            if inside && !isHoveringDivider {
                isHoveringDivider = true
                NSCursor.resizeUpDown.push()
            } else if !inside && isHoveringDivider {
                isHoveringDivider = false
                NSCursor.pop()
            }
        }
        .onDisappear {
            if isHoveringDivider {
                isHoveringDivider = false
                NSCursor.pop()
            }
        }
        .gesture(
            DragGesture(coordinateSpace: .global)
                .onChanged { value in
                    if dragStartHeight == nil {
                        dragStartHeight = inspectorHeight
                    }
                    let base = dragStartHeight ?? inspectorHeight
                    inspectorHeight = min(560, max(180, base - value.translation.height))
                }
                .onEnded { _ in
                    dragStartHeight = nil
                }
        )
    }

    private func packetInspectorPanel(for session: SessionItem) -> some View {
        VStack(spacing: 0) {
            // 顶部信息与筛选条
            HStack(spacing: 8) {
                Image(systemName: "doc.zipper")
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                Text(session.name)
                    .font(.system(size: 11.5, weight: .medium, design: .monospaced))
                    .lineLimit(1)
                if loadingPackets {
                    ProgressView()
                        .controlSize(.mini)
                } else {
                    Text(
                        packetsTruncated
                            ? "显示 \(filteredPackets.count) / 前 \(packets.count) 包"
                            : "显示 \(filteredPackets.count) / \(packets.count) 包"
                    )
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundStyle(.secondary)
                }

                Spacer(minLength: 6)

                Picker("协议", selection: $packetProtoFilter) {
                    ForEach(Self.packetProtoOptions, id: \.self) { opt in
                        Text(opt).tag(opt)
                    }
                }
                .labelsHidden()
                .controlSize(.small)
                .frame(width: 76)

                HStack(spacing: 4) {
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                    TextField("过滤 IP / 端口 / 摘要", text: $packetFilterText)
                        .textFieldStyle(.plain)
                        .font(.system(size: 11))
                        .frame(width: 150)
                    if !packetFilterText.isEmpty {
                        Button {
                            packetFilterText = ""
                        } label: {
                            Image(systemName: "xmark.circle.fill")
                                .font(.system(size: 10))
                                .foregroundStyle(.secondary)
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(.horizontal, 6)
                .padding(.vertical, 3)
                .background(.quaternary.opacity(0.45), in: RoundedRectangle(cornerRadius: 5))

                Button {
                    selectedID = nil
                } label: {
                    Image(systemName: "xmark")
                        .font(.system(size: 10.5, weight: .medium))
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.plain)
                .help("关闭数据包详情面板")
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 6)
            .background(.bar)

            Divider()

            HSplitView {
                packetListPane
                    .frame(minWidth: 300, idealWidth: 480, maxWidth: .infinity, maxHeight: .infinity)

                packetDetailPane
                    .frame(minWidth: 280, idealWidth: 420, maxWidth: .infinity, maxHeight: .infinity)
            }
        }
    }

    private var packetListPane: some View {
        Group {
            if loadingPackets && packets.isEmpty {
                VStack(spacing: 8) {
                    ProgressView()
                        .controlSize(.small)
                    Text("正在解析数据包…")
                        .font(.system(size: 11.5))
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if filteredPackets.isEmpty {
                VStack(spacing: 6) {
                    Image(systemName: "tray")
                        .font(.system(size: 22))
                        .foregroundStyle(.tertiary)
                    Text(packets.isEmpty ? "该文件中没有可解析的数据包" : "没有匹配当前筛选条件的数据包")
                        .font(.system(size: 11.5))
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                Table(filteredPackets, selection: $selectedPacketID) {
                    TableColumn("#") { pkt in
                        Text("\(pkt.index)")
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(.secondary)
                    }
                    .width(min: 38, ideal: 46, max: 60)

                    TableColumn("时间") { pkt in
                        Text(String(format: "+%.3fs", pkt.relativeTime))
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(.secondary)
                    }
                    .width(min: 62, ideal: 72, max: 90)

                    TableColumn("协议") { pkt in
                        Text(pkt.protocolName)
                            .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                            .foregroundStyle(protocolColor(pkt.protocolName))
                    }
                    .width(min: 48, ideal: 56, max: 72)

                    TableColumn("源地址") { pkt in
                        Text(pkt.srcEndpoint)
                            .font(.system(size: 11, design: .monospaced))
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                    .width(min: 110, ideal: 145)

                    TableColumn("目标地址") { pkt in
                        Text(pkt.dstEndpoint)
                            .font(.system(size: 11, design: .monospaced))
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                    .width(min: 110, ideal: 145)

                    TableColumn("长度") { pkt in
                        Text("\(pkt.origLen)")
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(.secondary)
                    }
                    .width(min: 44, ideal: 54, max: 68)

                    TableColumn("摘要") { pkt in
                        Text(pkt.info)
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.tail)
                    }
                    .width(min: 120, ideal: 180)
                }
            }
        }
    }

    private var packetDetailPane: some View {
        VStack(spacing: 0) {
            if let detail = selectedPacketDetail {
                HStack(spacing: 8) {
                    Text("#\(detail.summary.index)")
                        .font(.system(size: 11, weight: .semibold, design: .monospaced))
                        .foregroundStyle(.secondary)
                    Text(detail.summary.protocolName)
                        .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                        .foregroundStyle(protocolColor(detail.summary.protocolName))
                    Text("\(detail.summary.srcEndpoint) → \(detail.summary.dstEndpoint)")
                        .font(.system(size: 11, design: .monospaced))
                        .lineLimit(1)
                        .truncationMode(.middle)
                    Spacer(minLength: 4)
                    Picker("", selection: $detailTab) {
                        ForEach(PacketDetailTab.allCases) { tab in
                            Text(tab.rawValue).tag(tab)
                        }
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                    .controlSize(.small)
                    .frame(width: 144)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .background(.quaternary.opacity(0.18))

                Divider()

                switch detailTab {
                case .decoded:
                    ScrollView {
                        VStack(alignment: .leading, spacing: 10) {
                            ForEach(detail.sections) { section in
                                VStack(alignment: .leading, spacing: 4) {
                                    Text(section.title)
                                        .font(.system(size: 11, weight: .semibold))
                                        .foregroundStyle(.primary)
                                    VStack(alignment: .leading, spacing: 3) {
                                        ForEach(section.fields) { field in
                                            HStack(alignment: .firstTextBaseline, spacing: 8) {
                                                Text(field.name)
                                                    .font(.system(size: 11))
                                                    .foregroundStyle(.secondary)
                                                    .frame(width: 96, alignment: .trailing)
                                                Text(field.value)
                                                    .font(.system(size: 11, design: .monospaced))
                                                    .textSelection(.enabled)
                                                    .frame(maxWidth: .infinity, alignment: .leading)
                                            }
                                        }
                                    }
                                    .padding(8)
                                    .background(.quaternary.opacity(0.25), in: RoundedRectangle(cornerRadius: 6))
                                }
                            }
                        }
                        .padding(10)
                    }

                case .hex:
                    VStack(spacing: 0) {
                        HStack {
                            Text("共 \(detail.rawBytesCount) 字节" + (detail.hexTruncated ? "（仅展示前 \(detail.shownHexBytes) 字节）" : ""))
                                .font(.system(size: 10.5))
                                .foregroundStyle(.secondary)
                            Spacer()
                            Button {
                                NSPasteboard.general.clearContents()
                                NSPasteboard.general.setString(detail.hexDump, forType: .string)
                                notice = "已复制 #\(detail.summary.index) 的 Hex 数据"
                            } label: {
                                Label("复制 Hex", systemImage: "doc.on.doc")
                                    .font(.system(size: 10.5))
                            }
                            .buttonStyle(.borderless)
                        }
                        .padding(.horizontal, 10)
                        .padding(.vertical, 5)

                        Divider()

                        ScrollView([.vertical, .horizontal]) {
                            Text(detail.hexDump)
                                .font(.system(size: 11, design: .monospaced))
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(10)
                        }
                    }

                case .payload:
                    VStack(spacing: 0) {
                        if let text = detail.payloadPreview, !text.isEmpty {
                            HStack {
                                Text("载荷预览（\(detail.payloadLength) 字节）")
                                    .font(.system(size: 10.5))
                                    .foregroundStyle(.secondary)
                                Spacer()
                                Button {
                                    NSPasteboard.general.clearContents()
                                    NSPasteboard.general.setString(text, forType: .string)
                                    notice = "已复制 #\(detail.summary.index) 的载荷文本"
                                } label: {
                                    Label("复制文本", systemImage: "doc.on.doc")
                                        .font(.system(size: 10.5))
                                }
                                .buttonStyle(.borderless)
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 5)

                            Divider()

                            ScrollView {
                                Text(text)
                                    .font(.system(size: 11, design: .monospaced))
                                    .textSelection(.enabled)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .padding(10)
                            }
                        } else {
                            VStack(spacing: 6) {
                                Image(systemName: "doc.plaintext")
                                    .font(.system(size: 20))
                                    .foregroundStyle(.tertiary)
                                Text(detail.payloadLength == 0 ? "该数据包无应用层载荷" : "载荷为二进制或加密数据，请切换至 Hex 查看")
                                    .font(.system(size: 11.5))
                                    .foregroundStyle(.secondary)
                            }
                            .frame(maxWidth: .infinity, maxHeight: .infinity)
                        }
                    }
                }
            } else {
                VStack(spacing: 6) {
                    Image(systemName: "sidebar.right")
                        .font(.system(size: 22))
                        .foregroundStyle(.tertiary)
                    Text("选择左侧数据包查看详细信息")
                        .font(.system(size: 11.5))
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
    }

    private func protocolColor(_ proto: String) -> Color {
        switch proto.uppercased() {
        case "TCP": return .blue
        case "UDP": return .teal
        case "DNS": return .purple
        case "TLS": return .green
        case "HTTP": return .indigo
        case "ICMP", "ICMPV6": return .orange
        default: return .secondary
        }
    }

    private func loadPacketsForSelectedSession() {
        packetLoadGeneration += 1
        let gen = packetLoadGeneration
        guard let session = selectedSession else {
            loadingPackets = false
            packets = []
            packetsTruncated = false
            selectedPacketID = nil
            selectedPacketDetail = nil
            return
        }
        loadingPackets = true
        let url = session.url
        let previousSelected = selectedPacketID
        DispatchQueue.global(qos: .userInitiated).async {
            let result = PcapPacketParser.parsePackets(url: url, maxCount: 5_000)
            DispatchQueue.main.async {
                guard gen == packetLoadGeneration else { return }
                loadingPackets = false
                packets = result.packets
                packetsTruncated = result.truncated
                if let prev = previousSelected, result.packets.contains(where: { $0.id == prev }) {
                    selectedPacketID = prev
                    loadDetailForSelectedPacket()
                } else {
                    selectedPacketID = result.packets.first?.id
                    if selectedPacketID == nil {
                        selectedPacketDetail = nil
                    }
                }
            }
        }
    }

    private func loadDetailForSelectedPacket() {
        detailLoadGeneration += 1
        let gen = detailLoadGeneration
        guard let session = selectedSession,
              let pktID = selectedPacketID,
              let summary = packets.first(where: { $0.id == pktID }) else {
            selectedPacketDetail = nil
            return
        }
        let url = session.url
        DispatchQueue.global(qos: .userInitiated).async {
            let detail = PcapPacketParser.decodeFullPacket(url: url, summary: summary)
            DispatchQueue.main.async {
                guard gen == detailLoadGeneration else { return }
                selectedPacketDetail = detail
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

// MARK: - PCAP / PCAPNG 数据包解析模型与解码器

private struct PcapPacketSummary: Identifiable, Hashable, Sendable {
    let index: Int
    let fileOffset: UInt64
    let inclLen: Int
    let origLen: Int
    let timestamp: Double
    let relativeTime: Double
    let linkType: UInt32
    let protocolName: String
    let srcEndpoint: String
    let dstEndpoint: String
    let info: String

    var id: Int { index }
}

private struct PcapDetailField: Identifiable, Sendable {
    let id: String
    let name: String
    let value: String

    init(_ name: String, _ value: String) {
        self.id = "\(name)|\(value)"
        self.name = name
        self.value = value
    }
}

private struct PcapDetailSection: Identifiable, Sendable {
    let id: String
    let title: String
    let fields: [PcapDetailField]

    init(title: String, fields: [PcapDetailField]) {
        self.id = title
        self.title = title
        self.fields = fields
    }
}

private struct PcapPacketDetail: Sendable {
    let summary: PcapPacketSummary
    let sections: [PcapDetailSection]
    let hexDump: String
    let rawBytesCount: Int
    let shownHexBytes: Int
    let hexTruncated: Bool
    let payloadLength: Int
    let payloadPreview: String?
}

private enum PcapPacketParser {
    private static let previewHeaderCap = 256
    private static let hexDisplayCap = 4096

    nonisolated static func parsePackets(url: URL, maxCount: Int) -> (packets: [PcapPacketSummary], truncated: Bool) {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return ([], false) }
        defer { try? handle.close() }

        let ext = url.pathExtension.lowercased()
        if ext == "pcapng" {
            return parsePcapng(handle: handle, maxCount: maxCount)
        }
        return parseClassicPcap(handle: handle, maxCount: maxCount)
    }

    private nonisolated static func parseClassicPcap(handle: FileHandle, maxCount: Int) -> (packets: [PcapPacketSummary], truncated: Bool) {
        guard let header = try? handle.read(upToCount: 24), header.count == 24 else { return ([], false) }
        let magicLE = le32(header, 0)
        let isLittleEndian: Bool
        let isNano: Bool
        switch magicLE {
        case 0xA1B2_C3D4: isLittleEndian = true; isNano = false
        case 0xA1B2_3C4D: isLittleEndian = true; isNano = true
        case 0xD4C3_B2A1: isLittleEndian = false; isNano = false
        case 0x4D3C_B2A1: isLittleEndian = false; isNano = true
        default: return ([], false)
        }
        let linkType = isLittleEndian ? le32(header, 20) : be32(header, 20)

        let fileSize = (try? handle.seekToEnd()) ?? 0
        var offset: UInt64 = 24
        try? handle.seek(toOffset: offset)

        var packets: [PcapPacketSummary] = []
        packets.reserveCapacity(min(maxCount, 512))
        var firstTs: Double?
        var truncated = false

        while offset + 16 <= fileSize {
            if packets.count >= maxCount {
                truncated = true
                break
            }
            guard let rec = try? handle.read(upToCount: 16), rec.count == 16 else { break }
            let sec = isLittleEndian ? le32(rec, 0) : be32(rec, 0)
            let sub = isLittleEndian ? le32(rec, 4) : be32(rec, 4)
            let inclLen = Int(isLittleEndian ? le32(rec, 8) : be32(rec, 8))
            let origLen = Int(isLittleEndian ? le32(rec, 12) : be32(rec, 12))
            let dataOffset = offset + 16
            let nextOffset = dataOffset + UInt64(max(0, inclLen))
            if nextOffset > fileSize { break }

            let ts = Double(sec) + Double(sub) / (isNano ? 1_000_000_000.0 : 1_000_000.0)
            if firstTs == nil { firstTs = ts }
            let relTs = max(0, ts - (firstTs ?? ts))

            let readLen = min(max(0, inclLen), previewHeaderCap)
            let sample = (readLen > 0 ? (try? handle.read(upToCount: readLen)) : Data()) ?? Data()
            let parsed = summarizePacket(data: sample, linkType: linkType, origLen: origLen)

            packets.append(PcapPacketSummary(
                index: packets.count + 1,
                fileOffset: dataOffset,
                inclLen: inclLen,
                origLen: origLen,
                timestamp: ts,
                relativeTime: relTs,
                linkType: linkType,
                protocolName: parsed.proto,
                srcEndpoint: parsed.src,
                dstEndpoint: parsed.dst,
                info: parsed.info
            ))

            offset = nextOffset
            if (try? handle.seek(toOffset: offset)) == nil { break }
        }
        return (packets, truncated)
    }

    private nonisolated static func parsePcapng(handle: FileHandle, maxCount: Int) -> (packets: [PcapPacketSummary], truncated: Bool) {
        let fileSize = (try? handle.seekToEnd()) ?? 0
        try? handle.seek(toOffset: 0)
        var offset: UInt64 = 0
        var linkTypes: [UInt32] = []
        var packets: [PcapPacketSummary] = []
        var firstTs: Double?
        var truncated = false

        while offset + 12 <= fileSize {
            if packets.count >= maxCount {
                truncated = true
                break
            }
            guard let hdr = try? handle.read(upToCount: 8), hdr.count == 8 else { break }
            let blockType = le32(hdr, 0)
            let blockLen = UInt64(le32(hdr, 4))
            guard blockLen >= 12, offset + blockLen <= fileSize else { break }

            if blockType == 1, blockLen >= 20 {
                // IDB: linkType (2 bytes) + reserved (2 bytes) + snapLen (4 bytes)
                if let idb = try? handle.read(upToCount: 8), idb.count == 8 {
                    let lt = UInt32(UInt16(idb[0]) | (UInt16(idb[1]) << 8))
                    linkTypes.append(lt)
                }
            } else if blockType == 6, blockLen >= 32 {
                // EPB: interfaceID(4) + tsHigh(4) + tsLow(4) + capLen(4) + origLen(4)
                if let epb = try? handle.read(upToCount: 20), epb.count == 20 {
                    let ifaceID = Int(le32(epb, 0))
                    let hi = UInt64(le32(epb, 4))
                    let lo = UInt64(le32(epb, 8))
                    let capLen = Int(le32(epb, 12))
                    let origLen = Int(le32(epb, 16))
                    let dataOffset = offset + 28
                    let lt = (ifaceID >= 0 && ifaceID < linkTypes.count) ? linkTypes[ifaceID] : 101

                    let micros = (hi << 32) | lo
                    let ts = Double(micros) / 1_000_000.0
                    if firstTs == nil { firstTs = ts }
                    let relTs = max(0, ts - (firstTs ?? ts))

                    let readLen = min(max(0, capLen), previewHeaderCap)
                    let sample = (readLen > 0 ? (try? handle.read(upToCount: readLen)) : Data()) ?? Data()
                    let parsed = summarizePacket(data: sample, linkType: lt, origLen: origLen)

                    packets.append(PcapPacketSummary(
                        index: packets.count + 1,
                        fileOffset: dataOffset,
                        inclLen: capLen,
                        origLen: origLen,
                        timestamp: ts,
                        relativeTime: relTs,
                        linkType: lt,
                        protocolName: parsed.proto,
                        srcEndpoint: parsed.src,
                        dstEndpoint: parsed.dst,
                        info: parsed.info
                    ))
                }
            }
            offset += blockLen
            if (try? handle.seek(toOffset: offset)) == nil { break }
        }
        return (packets, truncated)
    }

    nonisolated static func decodeFullPacket(url: URL, summary: PcapPacketSummary) -> PcapPacketDetail? {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return nil }
        defer { try? handle.close() }

        let readLen = min(max(0, summary.inclLen), 65_536)
        guard (try? handle.seek(toOffset: summary.fileOffset)) != nil else { return nil }
        let raw = (readLen > 0 ? (try? handle.read(upToCount: readLen)) : Data()) ?? Data()

        let bytes = [UInt8](raw)
        var sections: [PcapDetailSection] = []

        // 1. Frame section
        let tsDate = Date(timeIntervalSince1970: summary.timestamp)
        let formatter = DateFormatter()
        formatter.dateFormat = "yyyy-MM-dd HH:mm:ss.SSS"
        sections.append(PcapDetailSection(title: "帧信息 (Frame)", fields: [
            PcapDetailField("序号", "#\(summary.index)"),
            PcapDetailField("捕获时间", formatter.string(from: tsDate)),
            PcapDetailField("相对时间", String(format: "+%.6f s", summary.relativeTime)),
            PcapDetailField("长度", "\(summary.inclLen) 字节捕获 / \(summary.origLen) 字节原始"),
            PcapDetailField("链路层类型", linkTypeName(summary.linkType)),
        ]))

        // 2. Strip link layer
        let ipStart = stripLinkLayer(bytes: bytes, linkType: summary.linkType)
        var l4PayloadOffset = bytes.count
        var l4PayloadLen = 0

        if let ipStart, ipStart < bytes.count {
            let version = bytes[ipStart] >> 4
            if version == 4, ipStart + 20 <= bytes.count {
                let ihl = Int(bytes[ipStart] & 0x0F) * 4
                let tos = bytes[ipStart + 1]
                let totalLen = Int(be16(bytes, ipStart + 2))
                let ident = be16(bytes, ipStart + 4)
                let flagsFrag = be16(bytes, ipStart + 6)
                let df = (flagsFrag & 0x4000) != 0
                let mf = (flagsFrag & 0x2000) != 0
                let fragOffset = flagsFrag & 0x1FFF
                let ttl = bytes[ipStart + 8]
                let protoNum = bytes[ipStart + 9]
                let srcIP = formatIPv4(bytes, ipStart + 12)
                let dstIP = formatIPv4(bytes, ipStart + 16)

                var flagParts: [String] = []
                if df { flagParts.append("DF") }
                if mf { flagParts.append("MF") }
                if fragOffset > 0 { flagParts.append("offset=\(fragOffset * 8)") }

                sections.append(PcapDetailSection(title: "网络层 (IPv4)", fields: [
                    PcapDetailField("源 IP", srcIP),
                    PcapDetailField("目标 IP", dstIP),
                    PcapDetailField("上层协议", ipProtocolName(protoNum)),
                    PcapDetailField("TTL", "\(ttl)"),
                    PcapDetailField("总长度 / 头长", "\(totalLen) / \(ihl) 字节"),
                    PcapDetailField("标识 / 分片", String(format: "0x%04X%@", ident, flagParts.isEmpty ? "" : " (\(flagParts.joined(separator: ", ")))")),
                    PcapDetailField("DSCP / ECN", String(format: "0x%02X", tos)),
                ]))

                let l4Start = ipStart + max(20, ihl)
                let ipEnd = min(bytes.count, ipStart + max(ihl, totalLen))
                let decodedL4 = decodeTransportAndApp(bytes: bytes, l4Start: l4Start, ipEnd: ipEnd, protoNum: protoNum)
                sections.append(contentsOf: decodedL4.sections)
                l4PayloadOffset = decodedL4.payloadOffset
                l4PayloadLen = decodedL4.payloadLength
            } else if version == 6, ipStart + 40 <= bytes.count {
                let payloadLen = Int(be16(bytes, ipStart + 4))
                let nextHdr = bytes[ipStart + 6]
                let hopLimit = bytes[ipStart + 7]
                let srcIP = formatIPv6(bytes, ipStart + 8)
                let dstIP = formatIPv6(bytes, ipStart + 24)

                sections.append(PcapDetailSection(title: "网络层 (IPv6)", fields: [
                    PcapDetailField("源 IP", srcIP),
                    PcapDetailField("目标 IP", dstIP),
                    PcapDetailField("Next Header", ipProtocolName(nextHdr)),
                    PcapDetailField("Hop Limit", "\(hopLimit)"),
                    PcapDetailField("载荷长度", "\(payloadLen) 字节"),
                ]))

                let l4Start = ipStart + 40
                let ipEnd = min(bytes.count, l4Start + payloadLen)
                let decodedL4 = decodeTransportAndApp(bytes: bytes, l4Start: l4Start, ipEnd: ipEnd, protoNum: nextHdr)
                sections.append(contentsOf: decodedL4.sections)
                l4PayloadOffset = decodedL4.payloadOffset
                l4PayloadLen = decodedL4.payloadLength
            }
        }

        let shownCount = min(bytes.count, hexDisplayCap)
        let hexDump = formatHexDump(bytes: bytes, count: shownCount)
        let payloadPreview: String?
        if l4PayloadLen > 0, l4PayloadOffset < bytes.count {
            let end = min(bytes.count, l4PayloadOffset + min(l4PayloadLen, 8192))
            let slice = Data(bytes[l4PayloadOffset..<end])
            payloadPreview = extractReadableText(slice)
        } else {
            payloadPreview = nil
        }

        return PcapPacketDetail(
            summary: summary,
            sections: sections,
            hexDump: hexDump,
            rawBytesCount: bytes.count,
            shownHexBytes: shownCount,
            hexTruncated: bytes.count > shownCount,
            payloadLength: l4PayloadLen,
            payloadPreview: payloadPreview
        )
    }

    private nonisolated static func decodeTransportAndApp(
        bytes: [UInt8],
        l4Start: Int,
        ipEnd: Int,
        protoNum: UInt8
    ) -> (sections: [PcapDetailSection], payloadOffset: Int, payloadLength: Int) {
        var sections: [PcapDetailSection] = []
        guard l4Start < ipEnd else { return (sections, ipEnd, 0) }

        if protoNum == 6, l4Start + 20 <= ipEnd {
            let srcPort = be16(bytes, l4Start)
            let dstPort = be16(bytes, l4Start + 2)
            let seq = be32Bytes(bytes, l4Start + 4)
            let ack = be32Bytes(bytes, l4Start + 8)
            let dataOffset = Int(bytes[l4Start + 12] >> 4) * 4
            let flags = bytes[l4Start + 13]
            let window = be16(bytes, l4Start + 14)
            let checksum = be16(bytes, l4Start + 16)

            let payloadOffset = min(ipEnd, l4Start + max(20, dataOffset))
            let payloadLen = max(0, ipEnd - payloadOffset)

            sections.append(PcapDetailSection(title: "传输层 (TCP)", fields: [
                PcapDetailField("源端口 → 目标端口", "\(srcPort) → \(dstPort)"),
                PcapDetailField("标志位", tcpFlagsString(flags)),
                PcapDetailField("序列号 (Seq)", "\(seq)"),
                PcapDetailField("确认号 (Ack)", "\(ack)"),
                PcapDetailField("窗口大小", "\(window)"),
                PcapDetailField("头部 / 载荷长度", "\(max(20, dataOffset)) / \(payloadLen) 字节"),
                PcapDetailField("校验和", String(format: "0x%04X", checksum)),
            ]))

            if payloadLen > 0 {
                if let appSec = decodeAppLayer(bytes: bytes, offset: payloadOffset, length: payloadLen, srcPort: srcPort, dstPort: dstPort) {
                    sections.append(appSec)
                }
            }
            return (sections, payloadOffset, payloadLen)
        } else if protoNum == 17, l4Start + 8 <= ipEnd {
            let srcPort = be16(bytes, l4Start)
            let dstPort = be16(bytes, l4Start + 2)
            let udpLen = Int(be16(bytes, l4Start + 4))
            let checksum = be16(bytes, l4Start + 6)

            let payloadOffset = l4Start + 8
            let payloadLen = max(0, min(ipEnd, l4Start + max(8, udpLen)) - payloadOffset)

            sections.append(PcapDetailSection(title: "传输层 (UDP)", fields: [
                PcapDetailField("源端口 → 目标端口", "\(srcPort) → \(dstPort)"),
                PcapDetailField("UDP 长度", "\(udpLen) 字节（载荷 \(payloadLen) 字节）"),
                PcapDetailField("校验和", String(format: "0x%04X", checksum)),
            ]))

            if payloadLen > 0 {
                if let appSec = decodeAppLayer(bytes: bytes, offset: payloadOffset, length: payloadLen, srcPort: srcPort, dstPort: dstPort) {
                    sections.append(appSec)
                }
            }
            return (sections, payloadOffset, payloadLen)
        } else if (protoNum == 1 || protoNum == 58), l4Start + 4 <= ipEnd {
            let type = bytes[l4Start]
            let code = bytes[l4Start + 1]
            let checksum = be16(bytes, l4Start + 2)
            let title = protoNum == 1 ? "控制报文 (ICMP)" : "控制报文 (ICMPv6)"
            sections.append(PcapDetailSection(title: title, fields: [
                PcapDetailField("Type / Code", "\(type) / \(code) (\(icmpDescription(protoNum: protoNum, type: type, code: code)))"),
                PcapDetailField("校验和", String(format: "0x%04X", checksum)),
            ]))
            return (sections, l4Start + 4, max(0, ipEnd - (l4Start + 4)))
        }

        return (sections, l4Start, max(0, ipEnd - l4Start))
    }

    private nonisolated static func decodeAppLayer(
        bytes: [UInt8],
        offset: Int,
        length: Int,
        srcPort: UInt16,
        dstPort: UInt16
    ) -> PcapDetailSection? {
        guard length > 0, offset + length <= bytes.count else { return nil }

        // DNS (UDP/TCP 53)
        if (srcPort == 53 || dstPort == 53), length >= 12 {
            let txID = be16(bytes, offset)
            let flags = be16(bytes, offset + 2)
            let isResp = (flags & 0x8000) != 0
            let rcode = flags & 0x000F
            let qdCount = be16(bytes, offset + 4)
            let anCount = be16(bytes, offset + 6)
            let qname = parseDNSFirstQuestion(bytes: bytes, dnsStart: offset, dnsLen: length)
            var fields = [
                PcapDetailField("类型", isResp ? "响应 (Response)" : "查询 (Query)"),
                PcapDetailField("事务 ID", String(format: "0x%04X", txID)),
                PcapDetailField("记录数", "问题 \(qdCount) / 回答 \(anCount)"),
            ]
            if isResp {
                fields.append(PcapDetailField("返回码", dnsRcodeName(rcode)))
            }
            if let qname {
                fields.append(PcapDetailField("查询域名", qname))
            }
            return PcapDetailSection(title: "应用层 (DNS)", fields: fields)
        }

        // TLS record
        if let tls = parseTLSRecord(bytes: bytes, offset: offset, length: length) {
            var fields = [
                PcapDetailField("记录类型", tls.contentType),
                PcapDetailField("版本", tls.version),
            ]
            if let hs = tls.handshakeType {
                fields.append(PcapDetailField("握手类型", hs))
            }
            if let sni = tls.sni {
                fields.append(PcapDetailField("SNI", sni))
            }
            return PcapDetailSection(title: "应用层 (TLS)", fields: fields)
        }

        // Plaintext HTTP
        if let httpLine = parseHTTPFirstLine(bytes: bytes, offset: offset, length: length) {
            return PcapDetailSection(title: "应用层 (HTTP)", fields: [
                PcapDetailField("首行", httpLine),
            ])
        }

        return nil
    }

    private nonisolated static func summarizePacket(
        data: Data,
        linkType: UInt32,
        origLen: Int
    ) -> (proto: String, src: String, dst: String, info: String) {
        let bytes = [UInt8](data)
        guard let ipStart = stripLinkLayer(bytes: bytes, linkType: linkType), ipStart < bytes.count else {
            return ("RAW", "—", "—", "\(origLen) 字节")
        }

        let version = bytes[ipStart] >> 4
        let srcIP: String
        let dstIP: String
        let protoNum: UInt8
        let l4Start: Int
        let ipEnd: Int

        if version == 4, ipStart + 20 <= bytes.count {
            let ihl = Int(bytes[ipStart] & 0x0F) * 4
            let totalLen = Int(be16(bytes, ipStart + 2))
            protoNum = bytes[ipStart + 9]
            srcIP = formatIPv4(bytes, ipStart + 12)
            dstIP = formatIPv4(bytes, ipStart + 16)
            l4Start = ipStart + max(20, ihl)
            ipEnd = min(bytes.count, ipStart + max(ihl, totalLen))
        } else if version == 6, ipStart + 40 <= bytes.count {
            let payloadLen = Int(be16(bytes, ipStart + 4))
            protoNum = bytes[ipStart + 6]
            srcIP = formatIPv6(bytes, ipStart + 8)
            dstIP = formatIPv6(bytes, ipStart + 24)
            l4Start = ipStart + 40
            ipEnd = min(bytes.count, l4Start + payloadLen)
        } else {
            return ("IP", "—", "—", "\(origLen) 字节")
        }

        if protoNum == 6, l4Start + 20 <= bytes.count {
            let srcPort = be16(bytes, l4Start)
            let dstPort = be16(bytes, l4Start + 2)
            let dataOffset = Int(bytes[l4Start + 12] >> 4) * 4
            let flags = bytes[l4Start + 13]
            let payloadOffset = min(ipEnd, l4Start + max(20, dataOffset))
            let payloadLen = max(0, ipEnd - payloadOffset)

            let src = formatEndpoint(srcIP, port: srcPort, isIPv6: version == 6)
            let dst = formatEndpoint(dstIP, port: dstPort, isIPv6: version == 6)

            if payloadLen > 0, payloadOffset < bytes.count {
                if let tls = parseTLSRecord(bytes: bytes, offset: payloadOffset, length: payloadLen) {
                    let sniPart = tls.sni.map { " SNI=\($0)" } ?? ""
                    let detail = tls.handshakeType ?? tls.contentType
                    return ("TLS", src, dst, "\(tls.version) \(detail)\(sniPart)")
                }
                if let http = parseHTTPFirstLine(bytes: bytes, offset: payloadOffset, length: payloadLen) {
                    return ("HTTP", src, dst, http)
                }
            }

            let flagStr = tcpFlagsString(flags)
            let info = "[\(flagStr)] Len=\(payloadLen)"
            return ("TCP", src, dst, info)
        } else if protoNum == 17, l4Start + 8 <= bytes.count {
            let srcPort = be16(bytes, l4Start)
            let dstPort = be16(bytes, l4Start + 2)
            let udpLen = Int(be16(bytes, l4Start + 4))
            let payloadOffset = l4Start + 8
            let payloadLen = max(0, min(ipEnd, l4Start + max(8, udpLen)) - payloadOffset)

            let src = formatEndpoint(srcIP, port: srcPort, isIPv6: version == 6)
            let dst = formatEndpoint(dstIP, port: dstPort, isIPv6: version == 6)

            if (srcPort == 53 || dstPort == 53), payloadLen >= 12, payloadOffset + 12 <= bytes.count {
                let flags = be16(bytes, payloadOffset + 2)
                let isResp = (flags & 0x8000) != 0
                let qname = parseDNSFirstQuestion(bytes: bytes, dnsStart: payloadOffset, dnsLen: payloadLen) ?? ""
                let kind = isResp ? "Response" : "Query"
                return ("DNS", src, dst, qname.isEmpty ? kind : "\(kind) \(qname)")
            }

            return ("UDP", src, dst, "Len=\(payloadLen)")
        } else if protoNum == 1 || protoNum == 58 {
            let name = protoNum == 1 ? "ICMP" : "ICMPv6"
            let info: String
            if l4Start + 2 <= bytes.count {
                info = icmpDescription(protoNum: protoNum, type: bytes[l4Start], code: bytes[l4Start + 1])
            } else {
                info = "\(origLen) 字节"
            }
            return (name, srcIP, dstIP, info)
        }

        return (ipProtocolShortName(protoNum, ipVersion: Int(version)), srcIP, dstIP, "\(origLen) 字节")
    }

    // MARK: - 链路层与协议辅助解析

    private nonisolated static func stripLinkLayer(bytes: [UInt8], linkType: UInt32) -> Int? {
        switch linkType {
        case 101, 12: // LINKTYPE_RAW / OpenBSD raw
            return 0
        case 0: // LINKTYPE_NULL (BSD loopback, 4 bytes)
            return bytes.count > 4 ? 4 : nil
        case 1: // LINKTYPE_ETHERNET (14 bytes + optional 802.1Q)
            guard bytes.count > 14 else { return nil }
            let etherType = be16(bytes, 12)
            if etherType == 0x8100, bytes.count > 18 {
                return 18
            }
            return 14
        default:
            return 0
        }
    }

    private nonisolated static func linkTypeName(_ lt: UInt32) -> String {
        switch lt {
        case 101: return "LINKTYPE_RAW (101)"
        case 1: return "LINKTYPE_ETHERNET (1)"
        case 0: return "LINKTYPE_NULL (0)"
        default: return "DLT_\(lt)"
        }
    }

    private nonisolated static func formatIPv4(_ b: [UInt8], _ o: Int) -> String {
        "\(b[o]).\(b[o + 1]).\(b[o + 2]).\(b[o + 3])"
    }

    private nonisolated static func formatIPv6(_ b: [UInt8], _ o: Int) -> String {
        var addr = in6_addr()
        withUnsafeMutableBytes(of: &addr) { dst in
            for i in 0..<16 { dst[i] = b[o + i] }
        }
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        return withUnsafePointer(to: &addr) { ptr in
            inet_ntop(AF_INET6, ptr, &buf, socklen_t(INET6_ADDRSTRLEN))
                .map { String(cString: $0) } ?? "::"
        }
    }

    private nonisolated static func formatEndpoint(_ ip: String, port: UInt16, isIPv6: Bool) -> String {
        isIPv6 ? "[\(ip)]:\(port)" : "\(ip):\(port)"
    }

    private nonisolated static func ipProtocolName(_ num: UInt8) -> String {
        switch num {
        case 1: return "ICMP (1)"
        case 6: return "TCP (6)"
        case 17: return "UDP (17)"
        case 58: return "ICMPv6 (58)"
        default: return "Protocol \(num)"
        }
    }

    private nonisolated static func ipProtocolShortName(_ num: UInt8, ipVersion: Int) -> String {
        switch num {
        case 1: return "ICMP"
        case 6: return "TCP"
        case 17: return "UDP"
        case 58: return "ICMPv6"
        default: return ipVersion == 6 ? "IPv6" : "IPv4"
        }
    }

    private nonisolated static func tcpFlagsString(_ flags: UInt8) -> String {
        var parts: [String] = []
        if (flags & 0x02) != 0 { parts.append("SYN") }
        if (flags & 0x10) != 0 { parts.append("ACK") }
        if (flags & 0x08) != 0 { parts.append("PSH") }
        if (flags & 0x01) != 0 { parts.append("FIN") }
        if (flags & 0x04) != 0 { parts.append("RST") }
        if (flags & 0x20) != 0 { parts.append("URG") }
        return parts.isEmpty ? "NONE" : parts.joined(separator: ",")
    }

    private nonisolated static func icmpDescription(protoNum: UInt8, type: UInt8, code: UInt8) -> String {
        if protoNum == 1 {
            switch type {
            case 0: return "Echo Reply"
            case 3: return "Destination Unreachable (code \(code))"
            case 8: return "Echo Request"
            case 11: return "Time Exceeded"
            default: return "Type \(type) Code \(code)"
            }
        } else {
            switch type {
            case 128: return "Echo Request"
            case 129: return "Echo Reply"
            case 135: return "Neighbor Solicitation"
            case 136: return "Neighbor Advertisement"
            default: return "Type \(type) Code \(code)"
            }
        }
    }

    private nonisolated static func dnsRcodeName(_ code: UInt16) -> String {
        switch code {
        case 0: return "NOERROR (0)"
        case 1: return "FORMERR (1)"
        case 2: return "SERVFAIL (2)"
        case 3: return "NXDOMAIN (3)"
        case 5: return "REFUSED (5)"
        default: return "\(code)"
        }
    }

    private nonisolated static func parseDNSFirstQuestion(bytes: [UInt8], dnsStart: Int, dnsLen: Int) -> String? {
        let end = min(bytes.count, dnsStart + dnsLen)
        var pos = dnsStart + 12
        guard pos < end else { return nil }
        var labels: [String] = []
        var steps = 0
        while pos < end && steps < 64 {
            steps += 1
            let len = Int(bytes[pos])
            if len == 0 { break }
            if (len & 0xC0) == 0xC0 { break }
            pos += 1
            guard pos + len <= end else { break }
            if let s = String(bytes: bytes[pos..<(pos + len)], encoding: .utf8) {
                labels.append(s)
            }
            pos += len
        }
        return labels.isEmpty ? nil : labels.joined(separator: ".")
    }

    private struct TLSRecordInfo {
        let contentType: String
        let version: String
        let handshakeType: String?
        let sni: String?
    }

    private nonisolated static func parseTLSRecord(bytes: [UInt8], offset: Int, length: Int) -> TLSRecordInfo? {
        guard length >= 5, offset + 5 <= bytes.count else { return nil }
        let ct = bytes[offset]
        guard ct >= 20 && ct <= 23 else { return nil }
        let verMajor = bytes[offset + 1]
        let verMinor = bytes[offset + 2]
        guard verMajor == 3, verMinor <= 4 else { return nil }

        let version: String
        switch verMinor {
        case 0: version = "SSL 3.0"
        case 1: version = "TLS 1.0"
        case 2: version = "TLS 1.1"
        case 3: version = "TLS 1.2/1.3"
        case 4: version = "TLS 1.3"
        default: version = "TLS"
        }

        let contentType: String
        switch ct {
        case 20: contentType = "ChangeCipherSpec"
        case 21: contentType = "Alert"
        case 22: contentType = "Handshake"
        case 23: contentType = "Application Data"
        default: return nil
        }

        var hsType: String? = nil
        var sni: String? = nil
        if ct == 22, length >= 9, offset + 9 <= bytes.count {
            let hs = bytes[offset + 5]
            switch hs {
            case 1:
                hsType = "ClientHello"
                sni = extractClientHelloSNI(bytes: bytes, hsStart: offset + 5, end: min(bytes.count, offset + length))
            case 2: hsType = "ServerHello"
            case 11: hsType = "Certificate"
            case 16: hsType = "ClientKeyExchange"
            default: hsType = "Handshake(\(hs))"
            }
        }
        return TLSRecordInfo(contentType: contentType, version: version, handshakeType: hsType, sni: sni)
    }

    private nonisolated static func extractClientHelloSNI(bytes: [UInt8], hsStart: Int, end: Int) -> String? {
        // Handshake header (4) + client_version (2) + random (32) = 38
        var p = hsStart + 38
        guard p < end else { return nil }
        // session_id
        let sidLen = Int(bytes[p]); p += 1 + sidLen
        guard p + 2 <= end else { return nil }
        // cipher_suites
        let csLen = Int(be16(bytes, p)); p += 2 + csLen
        guard p + 1 <= end else { return nil }
        // compression_methods
        let compLen = Int(bytes[p]); p += 1 + compLen
        guard p + 2 <= end else { return nil }
        // extensions
        let extTotal = Int(be16(bytes, p)); p += 2
        let extEnd = min(end, p + extTotal)
        while p + 4 <= extEnd {
            let extType = be16(bytes, p)
            let extLen = Int(be16(bytes, p + 2))
            p += 4
            guard p + extLen <= extEnd else { break }
            if extType == 0x0000, extLen >= 5 {
                let nameType = bytes[p + 2]
                let nameLen = Int(be16(bytes, p + 3))
                if nameType == 0, p + 5 + nameLen <= extEnd {
                    return String(bytes: bytes[(p + 5)..<(p + 5 + nameLen)], encoding: .utf8)
                }
            }
            p += extLen
        }
        return nil
    }

    private nonisolated static func parseHTTPFirstLine(bytes: [UInt8], offset: Int, length: Int) -> String? {
        let scanLen = min(length, 160)
        guard scanLen >= 8, offset + scanLen <= bytes.count else { return nil }
        let prefixes = ["GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "HTTP/1.", "HTTP/2"]
        guard let head = String(bytes: bytes[offset..<(offset + scanLen)], encoding: .ascii) else { return nil }
        guard prefixes.contains(where: { head.hasPrefix($0) }) else { return nil }
        let line = head.split(separator: "\r\n", maxSplits: 1).first
            ?? head.split(separator: "\n", maxSplits: 1).first
            ?? Substring(head)
        return String(line.prefix(120))
    }

    private nonisolated static func formatHexDump(bytes: [UInt8], count: Int) -> String {
        guard count > 0 else { return "" }
        var lines: [String] = []
        lines.reserveCapacity((count + 15) / 16)
        for rowStart in stride(from: 0, to: count, by: 16) {
            let rowEnd = min(rowStart + 16, count)
            var hexPart = ""
            var asciiPart = ""
            for i in 0..<16 {
                if i == 8 { hexPart += " " }
                if rowStart + i < rowEnd {
                    let b = bytes[rowStart + i]
                    hexPart += String(format: "%02X ", b)
                    asciiPart.append((b >= 0x20 && b <= 0x7E) ? Character(UnicodeScalar(b)) : ".")
                } else {
                    hexPart += "   "
                    asciiPart.append(" ")
                }
            }
            lines.append(String(format: "%04X  %@ |%@|", rowStart, hexPart, asciiPart))
        }
        return lines.joined(separator: "\n")
    }

    private nonisolated static func extractReadableText(_ data: Data) -> String? {
        guard !data.isEmpty else { return nil }
        let bytes = [UInt8](data)
        var printable = 0
        for b in bytes {
            if (b >= 0x20 && b <= 0x7E) || b == 0x09 || b == 0x0A || b == 0x0D {
                printable += 1
            }
        }
        // 超过 65% 可打印字符才按文本展示，避免把 TLS 密文/压缩二进制当乱码显示
        guard Double(printable) / Double(bytes.count) >= 0.65 else { return nil }
        if let utf8 = String(data: data, encoding: .utf8) {
            return utf8
        }
        return String(decoding: data, as: UTF8.self)
    }

    private nonisolated static func le32(_ d: Data, _ o: Int) -> UInt32 {
        UInt32(d[o]) | (UInt32(d[o + 1]) << 8) | (UInt32(d[o + 2]) << 16) | (UInt32(d[o + 3]) << 24)
    }

    private nonisolated static func be32(_ d: Data, _ o: Int) -> UInt32 {
        (UInt32(d[o]) << 24) | (UInt32(d[o + 1]) << 16) | (UInt32(d[o + 2]) << 8) | UInt32(d[o + 3])
    }

    private nonisolated static func be32Bytes(_ b: [UInt8], _ o: Int) -> UInt32 {
        (UInt32(b[o]) << 24) | (UInt32(b[o + 1]) << 16) | (UInt32(b[o + 2]) << 8) | UInt32(b[o + 3])
    }

    private nonisolated static func be16(_ b: [UInt8], _ o: Int) -> UInt16 {
        (UInt16(b[o]) << 8) | UInt16(b[o + 1])
    }
}
