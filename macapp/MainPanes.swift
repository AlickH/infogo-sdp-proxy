import SwiftUI
import AppKit
import Combine
import Observation
import UniformTypeIdentifiers

// MARK: - SDP 代理

/// SDP 页：复用 menubar 面板里的登录流程（二维码 / 认证中 / 掉线 / 已登录）
struct SDPPane: View {
    @ObservedObject var model: AppModel
    @State private var resourcesExpanded = true
    @State private var logsExpanded = true

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            statusCard

            loginFlow

            if !model.resources.isEmpty {
                SectionBlock(title: "可用资源 \(model.resources.count)",
                             expanded: $resourcesExpanded) {
                    ScrollView {
                        LazyVStack(spacing: 0) {
                            ForEach(model.resources) { r in
                                HStack(spacing: 10) {
                                    Text(r.domain)
                                        .font(.system(size: 11, design: .monospaced))
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                    Spacer(minLength: 8)
                                    Text(r.ports.isEmpty ? "全部端口" : r.ports)
                                        .font(.system(size: 10)).foregroundColor(.secondary)
                                        .lineLimit(1)
                                    Text("resid \(r.resid)")
                                        .font(.system(size: 10)).foregroundColor(.secondary)
                                        .lineLimit(1)
                                        .frame(width: 72, alignment: .trailing)
                                }
                                .padding(.vertical, 5)
                                if r.id != model.resources.last?.id { Divider() }
                            }
                        }
                    }
                    .frame(maxHeight: 240)
                }
            }

        }
    }

    private var statusCard: some View {
        Card {
            VStack(alignment: .leading, spacing: 10) {
                row("状态", badgeText, badgeColor)
                if model.state == "connected" {
                    Divider()
                    row("账号", model.username.isEmpty ? "-" : model.username, .primary)
                    row("会话", model.sessionOK ? "正常" : "异常", model.sessionOK ? .green : .red)
                }
            }
        }
    }

    private func row(_ k: String, _ v: String, _ color: Color) -> some View {
        HStack {
            Text(k).font(.system(size: 12)).foregroundColor(.secondary)
            Spacer()
            Text(v).font(.system(size: 12, weight: .medium)).foregroundColor(color)
        }
    }

    /// 与 menubar 里 content 完全一致的登录流程
    @ViewBuilder
    private var loginFlow: some View {
        switch model.state {
        case "connected":
            EmptyView()
        case "scanning":
            VStack(spacing: 10) {
                QRContainer(url: model.qrURL, onScanned: model.onScanned)
                    .frame(width: 300, height: 352)
                    .clipShape(RoundedRectangle(cornerRadius: 10))
                    .overlay(RoundedRectangle(cornerRadius: 10)
                        .stroke(Color.secondary.opacity(0.18), lineWidth: 1))
                errorBanner
            }
            .frame(maxWidth: .infinity)
        case "checking":
            VStack(spacing: 10) {
                HStack(spacing: 10) {
                    ProgressView()
                    Text("正在认证…").font(.system(size: 12))
                }
                errorBanner
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 24)
        case "offline":
            Card {
                VStack(spacing: 10) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.system(size: 26)).foregroundColor(.orange)
                    Text("连接已断开").font(.system(size: 14, weight: .medium))
                    Text("会话已过期，需要重新扫码登录").font(.system(size: 11)).foregroundColor(.secondary)
                    Button("重新登录") { model.relogin() }
                        .buttonStyle(.borderedProminent)
                    errorBanner
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 12)
            }
        default:
            Card {
                VStack(spacing: 10) {
                    Text("需要登录").font(.system(size: 14, weight: .medium))
                    Text("用「中建通」扫描二维码即可登录").font(.system(size: 11)).foregroundColor(.secondary)
                    HStack(spacing: 10) {
                        Button("生成二维码") { model.refreshQR() }
                            .buttonStyle(.borderedProminent)
                        Button("重新登录") { model.relogin() }
                    }
                    errorBanner
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 12)
            }
        }
    }

    @ViewBuilder
    private var errorBanner: some View {
        if !model.loginError.isEmpty {
            HStack(alignment: .top, spacing: 5) {
                Image(systemName: "exclamationmark.circle.fill")
                    .font(.system(size: 10)).foregroundColor(.red)
                Text(model.loginError)
                    .font(.system(size: 10)).foregroundColor(.red)
                    .lineLimit(3).textSelection(.enabled)
            }
        }
    }

    private var badgeText: String {
        switch model.state {
        case "connected": return "已连接"
        case "scanning": return "等待扫码"
        case "checking": return "验证中"
        case "offline": return "已掉线"
        default: return "未登录"
        }
    }

    private var badgeColor: Color {
        switch model.state {
        case "connected": return .green
        case "scanning", "checking": return .blue
        case "offline": return .red
        default: return .secondary
        }
    }
}

// MARK: - WireGuard

struct WireGuardPane: View {
    @ObservedObject var model: AppModel
    @Binding var showSheet: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            Card {
                HStack {
                    Text("状态").font(.system(size: 12)).foregroundColor(.secondary)
                    Spacer()
                    Text(wgStatusText)
                        .font(.system(size: 12, weight: .medium, design: .monospaced))
                        .foregroundColor(wgStatusColor)
                        .lineLimit(1)
                }
            }

            SectionBlock(title: "配置") {
                if model.wgConfigs.isEmpty {
                    Text("暂无配置")
                        .font(.system(size: 11)).foregroundColor(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                } else {
                    VStack(spacing: 0) {
                        ForEach(model.wgConfigs) { c in
                            wgRow(c)
                            if c.id != model.wgConfigs.last?.id { Divider() }
                        }
                    }
                }
            }

            if !model.wgError.isEmpty {
                Text(model.wgError)
                    .font(.system(size: 11)).foregroundColor(.red).lineLimit(3)
            }

        }
        .sheet(isPresented: $showSheet) {
            WGEditSheet(
                draft: $model.wgDraft,
                onSave: { model.saveWGDraft(); showSheet = false },
                onCancel: { showSheet = false }
            )
        }
    }

    /// WG 是否真在跑：statusText 由 WGManager 根据握手/轮询更新，
    /// 之前这里显示的是配置名（如「Mac」），看不出连接状态。
    private var wgRunning: Bool {
        model.wgStatus == "已连接"
    }

    private var wgStatusColor: Color {
        if !model.wgError.isEmpty { return .red }
        return wgRunning ? .green : .secondary
    }

    private var wgStatusText: String {
        if !model.wgError.isEmpty { return model.wgError }
        return model.wgStatus
    }

    private func wgRow(_ c: WGConfig) -> some View {
        let selected = c.id == model.wgActiveID
        return VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Image(systemName: selected ? "checkmark.circle.fill" : "circle")
                    .font(.system(size: 12))
                    .foregroundColor(selected ? .accentColor : .secondary)
                Text(c.displayName).font(.system(size: 12, weight: .medium))
                Spacer()
                // 编辑：把该条读进草稿再弹表单
                Button {
                    model.editWGDraft(c.id)
                    showSheet = true
                } label: {
                    Image(systemName: "pencil").font(.system(size: 11))
                }
                .buttonStyle(.borderless)
                .help("编辑配置")

                // 删除：删的若是在用中的那条，会同步把隧道里那份配置摘掉
                Button {
                    model.deleteWG(c.id)
                } label: {
                    Image(systemName: "trash").font(.system(size: 11))
                }
                .buttonStyle(.borderless)
                .help("删除配置")
            }
            VStack(alignment: .leading, spacing: 3) {
                if !c.endpoint.isEmpty { infoLine("对端", c.endpoint) }
                if !c.address.isEmpty { infoLine("内网地址", c.address) }
                if !c.allowedIPs.isEmpty { infoLine("允许网段", c.allowedIPs) }
                if !c.dns.isEmpty { infoLine("DNS", c.dns) }
                if !c.mtu.isEmpty { infoLine("MTU", c.mtu) }
            }
        }
        .padding(.vertical, 6)
        .contentShape(Rectangle())
        .onTapGesture { model.selectWG(c.id) }
    }

    private func infoLine(_ k: String, _ v: String) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Text(k)
                .font(.system(size: 10))
                .foregroundColor(.secondary)
                .frame(width: 64, alignment: .leading)
            Text(v)
                .font(.system(size: 10, design: .monospaced))
                .textSelection(.enabled)
                .lineLimit(2)
            Spacer(minLength: 0)
        }
    }

    /// 导入 .conf：页面右上角和页内都调用它
    static func importPanel(_ model: AppModel) {
        let panel = NSOpenPanel()
        // allowedFileTypes 在 macOS 12 起废弃，用 allowedContentTypes
        panel.allowedContentTypes = [UTType(filenameExtension: "conf"),
                                     UTType(filenameExtension: "txt")].compactMap { $0 }
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        guard panel.runModal() == .OK, let url = panel.url else { return }

        // 沙箱下缺少 files.user-selected entitlement 时，面板能选中但读不出内容；
        // 静默 return 会表现为「按钮没反应」，必须明说。
        guard let text = try? String(contentsOf: url, encoding: .utf8) else {
            model.wgError = "无法读取文件：\(url.lastPathComponent)"
            return
        }
        if !model.importWG(text: text, name: url.deletingPathExtension().lastPathComponent) {
            model.wgError = "配置文件解析失败（缺少 PrivateKey / PublicKey / Endpoint）"
        }
    }
}

// MARK: - Tailscale

struct TailscalePane: View {
    @ObservedObject var model: AppModel
    @Binding var showSheet: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            Card {
                VStack(alignment: .leading, spacing: 10) {
                    HStack {
                        Text("状态").font(.system(size: 12)).foregroundColor(.secondary)
                        Spacer()
                        Text(stateText)
                            .font(.system(size: 12, weight: .medium, design: .monospaced))
                            .foregroundColor(tsStatusColor)
                            .lineLimit(1)
                    }
                    row("本机", model.tsSelfIP)
                    if !model.tsTailnet.isEmpty { row("网络", model.tsTailnet) }
                    if !model.tsTrafficText.isEmpty { row("流量", model.tsTrafficText) }
                    if !model.tsPeers.isEmpty { row("节点", "\(model.tsPeers.count) 个") }

                    // 已登录才给登出入口
                    if model.tsBackendState == "Running" {
                        Divider()
                        HStack {
                            Spacer()
                            Button("登出 Tailscale") { model.logoutTS() }
                                .buttonStyle(.link)
                                .font(.system(size: 11))
                        }
                    }
                }
            }

            // 与 menubar 一致：需要重定位 → 提示；否则给登录按钮
            if model.tsNeedsRelocation {
                Card {
                    VStack(alignment: .leading, spacing: 8) {
                        HStack(spacing: 6) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .font(.system(size: 12)).foregroundColor(.red)
                            Text("App 不在「应用程序」文件夹，系统扩展无法激活")
                                .font(.system(size: 12, weight: .medium)).foregroundColor(.red)
                        }
                        if !model.tsError.isEmpty {
                            Text(model.tsError).font(.system(size: 11)).foregroundColor(.secondary)
                        }
                        Button("移动到「应用程序」") { model.relocateTS() }
                            .buttonStyle(.borderedProminent)
                    }
                }
            } else {
                // 登录入口常显：它和「高级设置里手动填写」是两条并行的路径，
                // 隐藏会让人以为只能手填。退出登录只在已有节点的详情里出现。
                loginButton
            }

            if !model.tsPeers.isEmpty {
                SectionBlock(title: "节点 \(model.tsPeers.count)") {
                    VStack(spacing: 0) {
                        ForEach(model.tsPeers) { p in
                            peerRow(p)
                            if p.id != model.tsPeers.last?.id { Divider() }
                        }
                    }
                }
            }

            SectionBlock(title: "配置") {
                if model.tsConfigs.isEmpty {
                    Text("暂无配置")
                        .font(.system(size: 11)).foregroundColor(.secondary)
                        .frame(maxWidth: .infinity, alignment: .leading)
                } else {
                    VStack(spacing: 0) {
                        ForEach(model.tsConfigs) { c in
                            tsRow(c)
                            if c.id != model.tsConfigs.last?.id { Divider() }
                        }
                    }
                }
            }

            if !model.tsError.isEmpty && !model.tsNeedsRelocation {
                Text(model.tsError).font(.system(size: 11)).foregroundColor(.red).lineLimit(3)
            }

        }
        .sheet(isPresented: $showSheet) {
            TSEditSheet(
                draft: $model.tsDraft,
                onSave: { model.saveTSDraft(); showSheet = false },
                onCancel: { showSheet = false }
            )
        }
    }

    private func row(_ k: String, _ v: String) -> some View {
        HStack {
            Text(k).font(.system(size: 12)).foregroundColor(.secondary)
            Spacer()
            Text(v).font(.system(size: 12, design: .monospaced)).lineLimit(1)
        }
    }

    private var loginButton: some View {
        let hasURL = !model.tsLoginURL.isEmpty
        return Button {
            if hasURL { model.openTSLogin() } else { model.loginTS() }
        } label: {
            HStack(spacing: 6) {
                Image(systemName: hasURL ? "safari.fill" : "person.badge.key.fill")
                Text(hasURL ? "在浏览器中完成授权" : "登录 Tailscale")
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 6)
        }
        .buttonStyle(.borderedProminent)
        .controlSize(.regular)
        .tint(hasURL ? .blue : .accentColor)
    }

    /// 是否真正在跑：tsnet 的 backendState 是唯一可靠依据。
    /// 之前状态文案取 `tsStatus`（可能是「已登录」这类管理器自造文案），
    /// 而颜色只看 `backendState == "Running"`，两者不同源，于是出现
    /// 「显示已连接但颜色不绿」。
    private var tsRunning: Bool {
        model.tsBackendState == "Running"
    }

    private var stateText: String {
        if model.tsNeedsRelocation { return "扩展安装失败" }
        if !model.tsLoginURL.isEmpty { return "等待浏览器完成登录" }
        if !model.tsBackendState.isEmpty {
            return TSBackendState.localized(model.tsBackendState)
        }
        return model.tsStatus
    }

    private var tsStatusColor: Color {
        if model.tsNeedsRelocation { return .orange }
        if tsRunning { return .green }
        if model.tsBackendState == "NeedsLogin" || !model.tsLoginURL.isEmpty { return .orange }
        // backendState 还没拿到（刚启用、尚未连上）→ 用次要色，不冒充「正常」
        return .secondary
    }

    private func peerRow(_ p: TSPeer) -> some View {
        HStack(spacing: 8) {
            Image(systemName: p.online ? "circle.fill" : "circle")
                .font(.system(size: 7))
                .foregroundColor(p.online ? .green : .secondary)
            Text(p.name.isEmpty ? p.ip : p.name)
                .font(.system(size: 11)).lineLimit(1)
            if !p.os.isEmpty {
                Text(p.os)
                    .font(.system(size: 9))
                    .foregroundColor(.secondary)
                    .padding(.horizontal, 4).padding(.vertical, 1)
                    .background(Color.secondary.opacity(0.12))
                    .clipShape(RoundedRectangle(cornerRadius: 3))
            }
            Text(p.ip)
                .font(.system(size: 10, design: .monospaced))
                .foregroundColor(.secondary).lineLimit(1)
                .textSelection(.enabled)
            // 一键复制节点 IP：手抄 100.x 地址很容易错
            Button {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(p.ip, forType: .string)
            } label: {
                Image(systemName: "doc.on.doc").font(.system(size: 9))
            }
            .buttonStyle(.borderless)
            .help("复制 IP：\(p.ip)")
            .disabled(p.ip.isEmpty)
            Spacer()
            Text(p.direct ? "直连" : (p.online ? "中继" : "离线"))
                .font(.system(size: 10))
                .foregroundColor(p.direct ? .green : .secondary)
        }
        .padding(.vertical, 5)
    }

    /// 配置行：只展示高级配置信息，不提供编辑/删除
    private func tsRow(_ c: TSConfig) -> some View {
        let selected = c.id == model.tsActiveID
        return VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Image(systemName: selected ? "checkmark.circle.fill" : "circle")
                    .font(.system(size: 12))
                    .foregroundColor(selected ? .accentColor : .secondary)
                Text(c.displayName).font(.system(size: 12, weight: .medium))
                Spacer()
                // 编辑：把该条读进草稿再弹表单
                Button {
                    model.editTSDraft(c.id)
                    showSheet = true
                } label: {
                    Image(systemName: "pencil").font(.system(size: 11))
                }
                .buttonStyle(.borderless)
                .help("编辑配置")

                // 删除：删的若是在用中的那条，会同步把隧道里那份配置摘掉
                Button {
                    model.deleteTS(c.id)
                } label: {
                    Image(systemName: "trash").font(.system(size: 11))
                }
                .buttonStyle(.borderless)
                .help("删除配置")
            }
            VStack(alignment: .leading, spacing: 3) {
                if !c.controlURL.isEmpty { infoLine("Control URL", c.controlURL) }
                if !c.hostname.isEmpty { infoLine("设备名", c.hostname) }
                if !c.routes.isEmpty { infoLine("捕获网段", c.routes) }
                if !c.mtu.isEmpty { infoLine("MTU", c.mtu) }
                infoLine("MagicDNS", c.acceptDNS ? "启用" : "关闭")
                infoLine("登录方式", c.loginMode)
            }
        }
        .padding(.vertical, 6)
        .contentShape(Rectangle())
        .onTapGesture { model.selectTS(c.id) }
    }

    private func infoLine(_ k: String, _ v: String) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Text(k)
                .font(.system(size: 10))
                .foregroundColor(.secondary)
                .frame(width: 84, alignment: .leading)
            Text(v)
                .font(.system(size: 10, design: .monospaced))
                .textSelection(.enabled)
                .lineLimit(2)
            Spacer(minLength: 0)
        }
    }
}

// MARK: - 通用组件

func sectionTitle(_ text: String) -> some View {
    Text(text)
        .font(.system(size: 11, weight: .semibold))
        .foregroundColor(.secondary)
}

/// 带标题的区块：标题在外，内容包在统一的圆角矩形里
/// 带标题的区块，可选折叠：标题右侧显示展开/收起按钮。
struct SectionBlock<Content: View>: View {
    let title: String
    /// 传 nil 表示这一块不可折叠（始终展开）
    var expanded: Binding<Bool>?
    @ViewBuilder var content: () -> Content

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                sectionTitle(title)
                Spacer()
                if let expanded {
                    Button {
                        withAnimation(.snappy(duration: 0.22)) {
                            expanded.wrappedValue.toggle()
                        }
                    } label: {
                        Image(systemName: expanded.wrappedValue
                              ? "chevron.up" : "chevron.down")
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundColor(.secondary)
                            .frame(width: 20, height: 20)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .help(expanded.wrappedValue ? "收起" : "展开")
                }
            }
            if expanded?.wrappedValue ?? true {
                Card { content() }
            }
        }
    }
}


/// 主窗口里成组的白色卡片容器
struct Card<Content: View>: View {
    @Environment(\.colorScheme) private var colorScheme
    @ViewBuilder var content: () -> Content

    /// 亮色模式下 controlBackgroundColor 接近纯白，和窗口底色糊在一起，
    /// 所以显式压灰一档；暗色模式保持不变（本来就与背景有区分）。
    private var fill: Color {
        colorScheme == .light
            ? Color(nsColor: .windowBackgroundColor).opacity(0.55)
            : Color(nsColor: .controlBackgroundColor)
    }

    /// 描边：亮色下需要更明显才能看出边界
    private var borderColor: Color {
        Color.primary.opacity(colorScheme == .light ? 0.10 : 0.06)
    }

    var body: some View {
        content()
            .padding(14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: 10)
                    .fill(fill)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 10)
                    .strokeBorder(borderColor, lineWidth: 1)
            )
    }
}

struct LogBox: View {
    let text: String

    var body: some View {
        ScrollView {
            Text(text.isEmpty ? "（暂无日志）" : text)
                .font(.system(size: 10.5, design: .monospaced))
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(10)
        }
        .frame(height: 180)
        .background(Color(nsColor: .textBackgroundColor))
        .clipShape(RoundedRectangle(cornerRadius: 8))
    }
}

extension Bundle {
    var shortVersion: String {
        infoDictionary?["CFBundleShortVersionString"] as? String ?? "?"
    }
    var buildVersion: String {
        infoDictionary?["CFBundleVersion"] as? String ?? "?"
    }
}

// MARK: - 概览

/// 首页高频流量/连接数采样 store：只承接每秒刷新的速率、连接数与内存指标，
/// 与低频探测 store 彻底隔离，避免每秒刷新牵连整页卡片重排与玻璃重合成。
@MainActor
@Observable
final class OverviewTrafficStore {
    static let shared = OverviewTrafficStore()

    var uploadRates: [Double] = Array(repeating: 0, count: 24)
    var downloadRates: [Double] = Array(repeating: 0, count: 24)
    var trafficSamples: [OverviewTrafficSample] = []
    var connectionCounts: [Double] = Array(repeating: 0, count: 24)
    var sparklineFrameID: Date = Date()
    var sparklineSampleInterval: TimeInterval = 1.0
    var currentUpRate: Double = 0
    var currentDownRate: Double = 0
    var totalUp: UInt64 = 0
    var totalDown: UInt64 = 0
    var activeTCP: Int = 0
    var activeUDP: Int = 0
    var memoryBytes: UInt64 = 0
    var recentRequestCount: Int = 0
    var isVPNActive: Bool = false

    @ObservationIgnored private var lastUpBytes: UInt64?
    @ObservationIgnored private var lastDownBytes: UInt64?
    @ObservationIgnored private var lastSampleAt: Date?
    @ObservationIgnored private var lastStateUpdatedAt: Double = 0
    @ObservationIgnored private var pollTask: Task<Void, Never>?
    @ObservationIgnored private let maxSamples = 24

    private init() {}

    func startObserving(vpnOn: Bool) {
        if isVPNActive != vpnOn { isVPNActive = vpnOn }
        if vpnOn {
            ensurePollingLoop()
        } else {
            resetForDisconnect()
        }
    }

    func updateVPNState(_ vpnOn: Bool) {
        if isVPNActive != vpnOn { isVPNActive = vpnOn }
        if vpnOn {
            MergedTunnel.invalidateLiveSessionCache()
            ensurePollingLoop()
        } else {
            resetForDisconnect()
        }
    }

    func stopObserving() {
        stopSampling()
    }

    private func resetForDisconnect() {
        stopSampling()
        if !trafficSamples.isEmpty { trafficSamples = [] }
        if currentUpRate != 0 { currentUpRate = 0 }
        if currentDownRate != 0 { currentDownRate = 0 }
        if activeTCP != 0 { activeTCP = 0 }
        if activeUDP != 0 { activeUDP = 0 }
        if memoryBytes != 0 { memoryBytes = 0 }
        lastUpBytes = nil
        lastDownBytes = nil
        lastSampleAt = nil
        lastStateUpdatedAt = 0
        let zeros = Array(repeating: 0.0, count: maxSamples)
        if uploadRates != zeros { uploadRates = zeros }
        if downloadRates != zeros { downloadRates = zeros }
        if connectionCounts != zeros { connectionCounts = zeros }
        sparklineFrameID = Date()
    }

    private func ensurePollingLoop() {
        guard isVPNActive, pollTask == nil else { return }
        pollTask = Task { @MainActor [weak self] in
            guard let self else { return }
            await self.pollOnce()
            while !Task.isCancelled && self.isVPNActive {
                try? await Task.sleep(for: .seconds(1))
                guard !Task.isCancelled && self.isVPNActive else { break }
                await self.pollOnce()
            }
            self.pollTask = nil
        }
    }

    private func pollOnce() async {
        guard isVPNActive else { return }
        if let m = await MergedTunnel.fetchLiveMetrics() {
            applyLiveSample(
                up: m.up,
                down: m.down,
                activeTCP: m.activeTCP,
                activeUDP: m.activeUDP,
                memoryBytes: m.memoryBytes,
                requestCount: m.requestCount,
                timestamp: m.updatedAt
            )
            return
        }
        // IPC 暂不可用时（如刚启动瞬间）回退读 NEStateStore 内存快照，不强行塞 0。
        let store = NEStateStore.shared
        let state = store.state
        let traffic = state["traffic"] as? [String: Any] ?? [:]
        let up = (traffic["up"] as? NSNumber)?.uint64Value ?? totalUp
        let down = (traffic["down"] as? NSNumber)?.uint64Value ?? totalDown
        let stream = state["stream"] as? [String: Any] ?? [:]
        let tcp = (stream["activeTcpConnections"] as? NSNumber)?.intValue ?? activeTCP
        let udp = (stream["activeUDPFlows"] as? NSNumber)?.intValue ?? activeUDP
        let mem = (state["memoryBytes"] as? NSNumber)?.uint64Value ?? memoryBytes
        let ts = (state["updatedAt"] as? NSNumber)?.doubleValue ?? Date().timeIntervalSince1970
        applyLiveSample(
            up: up,
            down: down,
            activeTCP: tcp,
            activeUDP: udp,
            memoryBytes: mem,
            requestCount: store.requests.count,
            timestamp: ts
        )
    }

    private func applyLiveSample(
        up: UInt64,
        down: UInt64,
        activeTCP tcp: Int,
        activeUDP udp: Int,
        memoryBytes mem: UInt64,
        requestCount: Int,
        timestamp: Double
    ) {
        if recentRequestCount != requestCount { recentRequestCount = requestCount }
        if totalUp != up { totalUp = up }
        if totalDown != down { totalDown = down }
        if activeTCP != tcp { activeTCP = tcp }
        if activeUDP != udp { activeUDP = udp }
        if memoryBytes != mem { memoryBytes = mem }

        let now = Date()
        if let prevUp = lastUpBytes, let prevDown = lastDownBytes, let prevAt = lastSampleAt {
            let wallDt = now.timeIntervalSince(prevAt)
            let remoteDt = (timestamp > 0 && lastStateUpdatedAt > 0 && timestamp > lastStateUpdatedAt)
                ? (timestamp - lastStateUpdatedAt)
                : wallDt
            if wallDt > 5.0 || up < prevUp || down < prevDown {
                // 切离概览页较久返回或 NE 重启导致计数归零：只重置基准，不制造虚假尖峰。
                lastUpBytes = up
                lastDownBytes = down
                lastSampleAt = now
                lastStateUpdatedAt = timestamp
            } else {
                let dt = max(0.25, remoteDt)
                let upRate = Double(up - prevUp) / dt
                let downRate = Double(down - prevDown) / dt
                recordSample(upRate: upRate, downRate: downRate, upBytes: up, downBytes: down,
                             now: now, stateUpdatedAt: timestamp)
            }
        } else {
            lastUpBytes = up
            lastDownBytes = down
            lastSampleAt = now
            lastStateUpdatedAt = timestamp
        }

        connectionCounts.append(Double(tcp + udp))
        if connectionCounts.count > maxSamples {
            connectionCounts.removeFirst(connectionCounts.count - maxSamples)
        }
        sparklineFrameID = now
    }

    func stopSampling() {
        pollTask?.cancel()
        pollTask = nil
    }

    private func recordSample(
        upRate: Double,
        downRate: Double,
        upBytes: UInt64,
        downBytes: UInt64,
        now: Date,
        stateUpdatedAt: Double
    ) {
        lastUpBytes = upBytes
        lastDownBytes = downBytes
        lastSampleAt = now
        if stateUpdatedAt > 0 { lastStateUpdatedAt = stateUpdatedAt }
        if currentUpRate != upRate { currentUpRate = upRate }
        if currentDownRate != downRate { currentDownRate = downRate }

        trafficSamples.append(OverviewTrafficSample(upRate: upRate, downRate: downRate))
        if trafficSamples.count > 30 {
            trafficSamples.removeFirst(trafficSamples.count - 30)
        }
        uploadRates.append(upRate)
        if uploadRates.count > maxSamples { uploadRates.removeFirst(uploadRates.count - maxSamples) }
        downloadRates.append(downRate)
        if downloadRates.count > maxSamples { downloadRates.removeFirst(downloadRates.count - maxSamples) }
    }
}

/// 首页低频探测 store：延迟、可用性、公网 IP 与订阅流量配额。
/// 只在进入页面、切换配置/隧道或手动刷新时更新，完全不受每秒流量采样影响。
@MainActor
@Observable
final class OverviewProbeStore {
    static let shared = OverviewProbeStore()

    struct LatencyItem: Identifiable {
        let id: String
        let name: String
        let shortCode: String
        let assetName: String
        let url: String
        var samples: [Int] = []
        var failed = false
        var testing = false

        var statistics: OverviewLatencyStatistics? {
            let valid = samples.filter { $0 > 0 }
            guard let minV = valid.min(), let maxV = valid.max() else { return nil }
            let avgV = Int((Double(valid.reduce(0, +)) / Double(valid.count)).rounded())
            return OverviewLatencyStatistics(min: minV, avg: avgV, max: maxV)
        }
    }

    struct AvailabilityItem: Identifiable {
        enum Status { case available, unavailable, coming, timeout, error }
        let id: String
        let name: String
        let assetName: String
        var status: Status = .coming
        var ms: Int?
        var regionCode: String?
        var testing = false
    }

    struct NetworkIdentity: Identifiable {
        let id: String
        let title: String
        let source: String
        let symbolName: String
        var ip: String = ""
        var location: String = ""
        var loading = false
        var failed = false
    }

    struct ProviderTrafficSummary: Identifiable, Equatable {
        let id: String
        let name: String
        let url: String
        let used: Int64
        let remaining: Int64
        let total: Int64
        let percentage: Double
        let expire: TimeInterval?
    }

    var providerTraffics: [ProviderTrafficSummary] = []
    var refreshingProviders = false
    var latencyItems: [LatencyItem] = [
        .init(id: "baidu", name: "Baidu", shortCode: "du", assetName: "Baidu",
              url: "https://apps.bdimg.com/favicon.ico"),
        .init(id: "cloudflare", name: "Cloudflare", shortCode: "CF", assetName: "Cloudflare",
              url: "https://www.cloudflare.com/favicon.ico"),
        .init(id: "apple", name: "Apple", shortCode: "AP", assetName: "Apple",
              url: "http://captive.apple.com"),
        .init(id: "github", name: "GitHub", shortCode: "GH", assetName: "GitHub",
              url: "https://github.githubassets.com/favicon.ico"),
        .init(id: "youtube", name: "YouTube", shortCode: "YT", assetName: "YouTube",
              url: "https://yt3.ggpht.com/favicon.ico"),
        .init(id: "bytedance", name: "ByteDance", shortCode: "BD", assetName: "ByteDance",
              url: "https://lf3-zlink-tos.ugurl.cn/obj/zebra-public/resource_lmmizj_1632398893.png"),
        .init(id: "bilibili", name: "Bilibili", shortCode: "BL", assetName: "Bilibili",
              url: "https://i0.hdslb.com/bfs/face/member/noface.jpg@24w_24h_1c"),
        .init(id: "wechat", name: "WeChat", shortCode: "WC", assetName: "WeChat",
              url: "https://res.wx.qq.com/a/wx_fed/assets/res/NTI4MWU5.ico"),
        .init(id: "taobao", name: "Taobao", shortCode: "TB", assetName: "Taobao",
              url: "https://img.alicdn.com/imgextra/i2/O1CN01qnQCrN1VkzAWiU4Hs_!!6000000002692-2-tps-33-33.png"),
        .init(id: "jsdelivr", name: "jsDelivr", shortCode: "JD", assetName: "jsDelivr",
              url: "https://cdn.jsdelivr.net/npm/latency-test@1.0.0/generate_200"),
    ]
    var availabilityItems: [AvailabilityItem] = [
        .init(id: "chatgpt", name: "ChatGPT", assetName: "OpenAI"),
        .init(id: "netflix", name: "Netflix", assetName: "Netflix"),
        .init(id: "disneyplus", name: "Disney+", assetName: "DisneyPlus"),
        .init(id: "youtube", name: "YouTube Premium", assetName: "YouTube"),
        .init(id: "primevideo", name: "Prime Video", assetName: "PrimeVideo"),
        .init(id: "hbomax", name: "HBO Max", assetName: "HBOMax"),
        .init(id: "hulu", name: "Hulu JP", assetName: "Hulu"),
        .init(id: "spotify", name: "Spotify", assetName: "Spotify"),
        .init(id: "tiktok", name: "TikTok", assetName: "TikTok"),
        .init(id: "claude", name: "Claude", assetName: "Claude"),
    ]
    var networkInfos: [NetworkIdentity] = [
        .init(id: "domestic", title: "国内", source: "myip.ipip.net", symbolName: "house"),
        .init(id: "global", title: "海外", source: "ipwho.is", symbolName: "globe.asia.australia"),
    ]

    /// 详情页里勾选的目标才会出现在首页卡片上，顺序同样由详情页决定。
    private(set) var selectedLatencyIDs: Set<String> = []
    private(set) var selectedAvailabilityIDs: Set<String> = []

    private static let latencyOrderKey = "sdp.overview.latencyOrder"
    private static let latencySelectionKey = "sdp.overview.latencySelection"
    private static let availabilityOrderKey = "sdp.overview.availabilityOrder"
    private static let availabilitySelectionKey = "sdp.overview.availabilitySelection"

    @ObservationIgnored private var isProbingLatency = false
    @ObservationIgnored private var isProbingAvailability = false
    @ObservationIgnored private var hasProbedAvailability = false
    @ObservationIgnored private var isProbingNetwork = false
    @ObservationIgnored private var globalCountryCode: String?

    private init() {
        let d = UserDefaults.standard
        latencyItems = Self.applyOrder(latencyItems,
                                       order: d.stringArray(forKey: Self.latencyOrderKey),
                                       id: \.id)
        availabilityItems = Self.applyOrder(availabilityItems,
                                            order: d.stringArray(forKey: Self.availabilityOrderKey),
                                            id: \.id)
        selectedLatencyIDs = Set(d.stringArray(forKey: Self.latencySelectionKey)
            ?? ["baidu", "apple", "youtube"])
        selectedAvailabilityIDs = Set(d.stringArray(forKey: Self.availabilitySelectionKey)
            ?? ["chatgpt", "netflix", "youtube"])
    }

    /// 按保存过的顺序排列；不认识的条目保持原相对顺序排在后面。
    private static func applyOrder<T>(_ items: [T], order: [String]?, id: (T) -> String) -> [T] {
        guard let order, !order.isEmpty else { return items }
        let rank = Dictionary(uniqueKeysWithValues: order.enumerated().map { ($1, $0) })
        let fallback = order.count
        return items.enumerated()
            .sorted {
                let left = rank[id($0.element)] ?? (fallback + $0.offset)
                let right = rank[id($1.element)] ?? (fallback + $1.offset)
                return left < right
            }
            .map(\.element)
    }

    var selectedLatencyItems: [LatencyItem] {
        latencyItems.filter { selectedLatencyIDs.contains($0.id) }
    }

    var selectedAvailabilityItems: [AvailabilityItem] {
        availabilityItems.filter { selectedAvailabilityIDs.contains($0.id) }
    }

    func setLatencySelected(_ id: String, selected: Bool) {
        if selected { selectedLatencyIDs.insert(id) } else { selectedLatencyIDs.remove(id) }
        UserDefaults.standard.set(Array(selectedLatencyIDs), forKey: Self.latencySelectionKey)
    }

    func setAvailabilitySelected(_ id: String, selected: Bool) {
        if selected { selectedAvailabilityIDs.insert(id) } else { selectedAvailabilityIDs.remove(id) }
        UserDefaults.standard.set(Array(selectedAvailabilityIDs), forKey: Self.availabilitySelectionKey)
    }

    /// 系统 reorderContainer 回调的重排结果。
    func reorderLatencies(sources: [String], before targetID: String?) {
        applyReorder(&latencyItems, sources: sources, before: targetID)
        UserDefaults.standard.set(latencyItems.map(\.id), forKey: Self.latencyOrderKey)
    }

    func reorderAvailabilities(sources: [String], before targetID: String?) {
        applyReorder(&availabilityItems, sources: sources, before: targetID)
        UserDefaults.standard.set(availabilityItems.map(\.id), forKey: Self.availabilityOrderKey)
    }

    private func applyReorder<T: Identifiable>(_ items: inout [T],
                                               sources: [String],
                                               before targetID: String?) where T.ID == String {
        let moving = items.filter { sources.contains($0.id) }
        guard !moving.isEmpty else { return }
        items.removeAll { sources.contains($0.id) }
        if let targetID, let target = items.firstIndex(where: { $0.id == targetID }) {
            items.insert(contentsOf: moving, at: target)
        } else {
            items.append(contentsOf: moving)
        }
    }

    /// 详情页里把一张卡拖到另一张卡上时，插到目标卡的位置。
    func moveLatency(_ id: String, before targetID: String) {
        guard id != targetID,
              let from = latencyItems.firstIndex(where: { $0.id == id }),
              let to = latencyItems.firstIndex(where: { $0.id == targetID }) else { return }
        let insertIndex = from < to ? to - 1 : to
        var items = latencyItems
        let moved = items.remove(at: from)
        items.insert(moved, at: insertIndex)
        latencyItems = items
        UserDefaults.standard.set(latencyItems.map(\.id), forKey: Self.latencyOrderKey)
    }

    func moveAvailability(_ id: String, before targetID: String) {
        guard id != targetID,
              let from = availabilityItems.firstIndex(where: { $0.id == id }),
              let to = availabilityItems.firstIndex(where: { $0.id == targetID }) else { return }
        let insertIndex = from < to ? to - 1 : to
        var items = availabilityItems
        let moved = items.remove(at: from)
        items.insert(moved, at: insertIndex)
        availabilityItems = items
        UserDefaults.standard.set(availabilityItems.map(\.id), forKey: Self.availabilityOrderKey)
    }

    func refreshInitialIfNeeded(subscriptionSources: [(name: String, url: String)]) {
        if latencyItems.allSatisfy({ $0.samples.isEmpty && !$0.testing }) {
            refreshLatencies()
        }
        if !hasProbedAvailability {
            refreshAvailabilities()
        }
        if networkInfos.allSatisfy({ $0.ip.isEmpty && !$0.loading }) {
            refreshNetworkInfo()
        }
        loadCachedProviderTraffics(sources: subscriptionSources)
        if providerTraffics.isEmpty && !subscriptionSources.isEmpty {
            refreshProviderTraffics(sources: subscriptionSources)
        }
    }

    func refreshLatencies() {
        guard !isProbingLatency else { return }
        isProbingLatency = true
        let snapshot = latencyItems
        for idx in latencyItems.indices {
            latencyItems[idx].samples = []
            latencyItems[idx].testing = true
            latencyItems[idx].failed = false
        }
        Task {
            await withTaskGroup(of: Void.self) { group in
                for item in snapshot {
                    group.addTask {
                        for _ in 0..<OverviewConnectivityProbe.latencyRounds {
                            let ms = await OverviewConnectivityProbe
                                .latencyMilliseconds(urlString: item.url)
                            await self.appendLatencySample(ms, id: item.id)
                        }
                    }
                }
            }
            for idx in self.latencyItems.indices {
                self.latencyItems[idx].testing = false
                self.latencyItems[idx].failed = self.latencyItems[idx].samples
                    .allSatisfy { $0 == 0 }
            }
            self.isProbingLatency = false
        }
    }

    /// 每轮结束立即写入，详情页的柱子是随采样逐根长出来的。
    func appendLatencySample(_ ms: Int, id: String) {
        guard let idx = latencyItems.firstIndex(where: { $0.id == id }) else { return }
        latencyItems[idx].samples.append(ms)
        if latencyItems[idx].samples.count > OverviewConnectivityProbe.latencyRounds {
            latencyItems[idx].samples.removeFirst(
                latencyItems[idx].samples.count - OverviewConnectivityProbe.latencyRounds)
        }
    }

    func refreshAvailabilities() {
        guard !isProbingAvailability else { return }
        isProbingAvailability = true
        hasProbedAvailability = true
        let snapshot = availabilityItems
        for idx in availabilityItems.indices {
            availabilityItems[idx].testing = true
        }
        Task {
            await withTaskGroup(of: (String, OverviewConnectivityProbe.AvailabilityResult).self) { group in
                for item in snapshot {
                    group.addTask {
                        let result = await OverviewConnectivityProbe.availability(id: item.id)
                        return (item.id, result)
                    }
                }
                for await (id, result) in group {
                    self.applyAvailability(result, id: id)
                }
            }
            for idx in self.availabilityItems.indices {
                self.availabilityItems[idx].testing = false
            }
            self.isProbingAvailability = false
        }
    }

    /// 每个目标一测完就更新，不等其它目标。
    func applyAvailability(_ result: OverviewConnectivityProbe.AvailabilityResult, id: String) {
        guard let idx = availabilityItems.firstIndex(where: { $0.id == id }) else { return }
        availabilityItems[idx].status = result.status
        availabilityItems[idx].ms = result.millis
        availabilityItems[idx].regionCode = result.regionCode
        availabilityItems[idx].testing = false
    }

    func refreshNetworkInfo() {
        guard !isProbingNetwork else { return }
        isProbingNetwork = true
        for idx in networkInfos.indices {
            networkInfos[idx].loading = true
            networkInfos[idx].failed = false
        }
        Task {
            async let domestic = Self.fetchDomesticIP()
            async let global = Self.fetchGlobalIP()
            let (domRes, gloRes) = await (domestic, global)
            if networkInfos.count >= 2 {
                networkInfos[0].loading = false
                if let domRes {
                    networkInfos[0].ip = domRes.ip
                    networkInfos[0].location = domRes.location
                    networkInfos[0].failed = false
                } else {
                    networkInfos[0].failed = true
                }

                networkInfos[1].loading = false
                if let gloRes {
                    networkInfos[1].ip = gloRes.ip
                    networkInfos[1].location = gloRes.location
                    networkInfos[1].failed = false
                    self.globalCountryCode = gloRes.countryCode
                } else {
                    networkInfos[1].failed = true
                }
            }
            self.isProbingNetwork = false
        }
    }

    private static func makeSession(timeout: TimeInterval) -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = timeout
        cfg.timeoutIntervalForResource = timeout
        cfg.requestCachePolicy = .reloadIgnoringLocalCacheData
        return URLSession(configuration: cfg)
    }

    private static func fetchDomesticIP() async -> (ip: String, location: String)? {
        guard let url = URL(string: "https://myip.ipip.net/json") else { return nil }
        var req = URLRequest(url: url, timeoutInterval: 6)
        req.setValue("Mozilla/5.0", forHTTPHeaderField: "User-Agent")
        let session = makeSession(timeout: 6)
        defer { session.finishTasksAndInvalidate() }
        do {
            let (data, _) = try await session.data(for: req)
            guard let obj = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let inner = obj["data"] as? [String: Any],
                  let ip = inner["ip"] as? String, !ip.isEmpty else { return nil }
            let locArr = (inner["location"] as? [String]) ?? []
            let loc = locArr.filter { !$0.isEmpty }.joined(separator: " ")
            return (ip, loc.isEmpty ? "国内" : loc)
        } catch {
            return nil
        }
    }

    private static func fetchGlobalIP() async -> (ip: String, location: String, countryCode: String?)? {
        let session = makeSession(timeout: 6)
        defer { session.finishTasksAndInvalidate() }
        if let url = URL(string: "https://ipwho.is/") {
            var req = URLRequest(url: url, timeoutInterval: 6)
            req.setValue("Mozilla/5.0", forHTTPHeaderField: "User-Agent")
            if let (data, _) = try? await session.data(for: req),
               let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
               let ip = obj["ip"] as? String, !ip.isEmpty {
                let country = obj["country"] as? String ?? ""
                let code = obj["country_code"] as? String
                let city = obj["city"] as? String ?? ""
                let isp = (obj["connection"] as? [String: Any])?["isp"] as? String ?? ""
                let loc = [country, city, isp].filter { !$0.isEmpty }.joined(separator: " · ")
                return (ip, loc.isEmpty ? "海外" : loc, code)
            }
        }
        if let url = URL(string: "https://1.1.1.1/cdn-cgi/trace") {
            var req = URLRequest(url: url, timeoutInterval: 6)
            if let (data, _) = try? await session.data(for: req),
               let text = String(data: data, encoding: .utf8) {
                var ip = ""
                var loc = ""
                for line in text.split(whereSeparator: \.isNewline) {
                    if line.hasPrefix("ip=") { ip = String(line.dropFirst(3)) }
                    if line.hasPrefix("loc=") { loc = String(line.dropFirst(4)) }
                }
                if !ip.isEmpty { return (ip, loc.isEmpty ? "Cloudflare" : loc, loc.isEmpty ? nil : loc) }
            }
        }
        return nil
    }

    func loadCachedProviderTraffics(sources: [(name: String, url: String)]) {
        providerTraffics = sources.compactMap { src in
            guard let info = ProxyProviderLoader.cachedUserinfo(url: src.url), info.total > 0 else {
                return nil
            }
            return ProviderTrafficSummary(
                id: src.url,
                name: src.name,
                url: src.url,
                used: info.used,
                remaining: info.remaining,
                total: info.total,
                percentage: info.percentage,
                expire: info.expire
            )
        }
    }

    func refreshProviderTraffics(sources: [(name: String, url: String)]) {
        guard !refreshingProviders else { return }
        refreshingProviders = true
        Task {
            let fetched = await withTaskGroup(of: (Int, SubscriptionUserinfo?).self) { group in
                for (idx, src) in sources.enumerated() {
                    group.addTask {
                        (idx, await ProxyProviderLoader.fetchUserinfo(url: src.url))
                    }
                }
                var dict: [Int: SubscriptionUserinfo] = [:]
                for await (idx, info) in group {
                    if let info { dict[idx] = info }
                }
                return dict
            }
            var next: [ProviderTrafficSummary] = []
            for (idx, src) in sources.enumerated() {
                if let info = fetched[idx], info.total > 0 {
                    next.append(ProviderTrafficSummary(
                        id: src.url,
                        name: src.name,
                        url: src.url,
                        used: info.used,
                        remaining: info.remaining,
                        total: info.total,
                        percentage: info.percentage,
                        expire: info.expire
                    ))
                }
            }
            self.providerTraffics = next
            self.refreshingProviders = false
        }
    }
}

/// 概览页：纯布局壳视图，不观察 NEStateStore 或高频流量 store，
/// 仅协调生命周期与瀑布流列数；各卡片拆为独立子视图分别订阅自身数据源。
struct OverviewPane: View {
    let model: AppModel
    var onNavigate: ((MainSection) -> Void)? = nil
    var onOpenRoute: ((ProfileRoute) -> Void)? = nil

    var body: some View {
        GeometryReader { proxy in
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    OverviewMasonryLayout(columnCount: columnCount(for: proxy.size.width), spacing: 16) {
                        OverviewNetworkActivityCard(onNavigate: onNavigate)
                        OverviewRecentRequestsCard(onNavigate: onNavigate)
                        OverviewCapabilitiesCard(onNavigate: onNavigate, onOpenRoute: onOpenRoute)
                        OverviewLatencyCard()
                        OverviewAvailabilityCard()
                        OverviewProxyTrafficCard(onNavigate: onNavigate)
                        OverviewNetworkInfoCard()
                        OverviewRouteFlowsCard()
                    }
                }
                .padding(.horizontal, AppPageLayout.horizontalPadding)
                .padding(.vertical, 16)
            }
        }
        .onAppear {
            NEStateStore.shared.addObserver()
            OverviewTrafficStore.shared.startObserving(vpnOn: model.vpnOn)
            let sources = OverviewSubscriptionHelper.sources(from: ProfileStore.shared)
            OverviewProbeStore.shared.refreshInitialIfNeeded(subscriptionSources: sources)
        }
        .onDisappear {
            OverviewTrafficStore.shared.stopObserving()
            NEStateStore.shared.removeObserver()
        }
        .onReceive(model.$vpnOn.removeDuplicates()) { on in
            OverviewTrafficStore.shared.updateVPNState(on)
            OverviewProbeStore.shared.refreshLatencies()
            OverviewProbeStore.shared.refreshAvailabilities()
            OverviewProbeStore.shared.refreshNetworkInfo()
        }
    }

    private func columnCount(for width: CGFloat) -> Int {
        if width < 660 { return 1 }
        if width <= 1080 { return 2 }
        return 3
    }
}

// MARK: - 概览共用辅助

private enum OverviewSubscriptionHelper {
    @MainActor
    static func sources(from profileStore: ProfileStore) -> [(name: String, url: String)] {
        var out: [(name: String, url: String)] = []
        var seen = Set<String>()
        if let entry = profileStore.entries.first(where: { $0.id == profileStore.activeID }),
           entry.mode == .subscription {
            let u = entry.url.trimmingCharacters(in: .whitespacesAndNewlines)
            if !u.isEmpty, seen.insert(u).inserted {
                out.append((name: entry.name, url: u))
            }
        }
        for (name, provider) in profileStore.profile.proxyProviders.sorted(by: { $0.key < $1.key }) {
            let u = provider.url.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !u.isEmpty, seen.insert(u).inserted else { continue }
            let displayName = name.hasPrefix("surge-") ? String(name.dropFirst(6)) : name
            out.append((name: displayName, url: u))
        }
        return out
    }
}

private enum OverviewCardHelpers {
    @ViewBuilder
    static func latencyBoundText(_ value: Int?) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 1) {
            if let value {
                OverviewNumericText(
                    text: "\(value)",
                    font: .caption.weight(.semibold),
                    color: .white
                )
                .equatable()
            } else {
                Text("--")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.white.opacity(0.60))
            }
            Text("ms")
                .font(.caption2)
                .foregroundStyle(.white.opacity(0.70))
        }
        .frame(width: 52, alignment: .trailing)
        .lineLimit(1)
    }

    @ViewBuilder
    static func metricPair(
        systemImage: String,
        tint: Color,
        value: String,
        unit: String
    ) -> some View {
        HStack(spacing: 5) {
            Image(systemName: systemImage)
                .font(.system(size: 14, weight: .bold))
                .foregroundStyle(tint)
            HStack(alignment: .firstTextBaseline, spacing: 2) {
                OverviewNumericText(
                    text: value,
                    font: .subheadline.weight(.semibold),
                    color: .white
                )
                .equatable()
                OverviewNumericText(
                    text: unit,
                    font: .caption.weight(.light),
                    color: .white.opacity(0.80)
                )
                .equatable()
            }
            .lineLimit(1)
        }
    }

    static func buildTopologyFlows(from requests: [[String: Any]]) -> [OverviewRouteFlow] {
        var counts: [String: (source: String, rule: String, chain: String, exit: String, count: Int)] = [:]
        for r in requests {
            let localRaw = (r["localAddress"] as? String) ?? "127.0.0.1"
            let source = localRaw.split(separator: ":").first.map(String.init) ?? localRaw
            let ruleRaw = (r["rule"] as? String).flatMap { $0.isEmpty ? nil : $0 } ?? "MATCH"
            let ruleParts = ruleRaw.split(separator: ",", maxSplits: 2)
            let ruleLabel = ruleParts.count >= 2 ? "\(ruleParts[0]): \(ruleParts[1])" : ruleRaw
            let chain = (r["group"] as? String) ?? ""
            let exit = (r["policy"] as? String).flatMap { $0.isEmpty ? nil : $0 }
                ?? (r["kind"] as? String ?? "DIRECT")
            let key = "\(source)|\(ruleLabel)|\(chain)|\(exit)"
            var cur = counts[key] ?? (source, ruleLabel, chain, exit, 0)
            cur.count += 1
            counts[key] = cur
        }
        return counts
            .map { OverviewRouteFlow(id: $0.key, source: $0.value.source, rule: $0.value.rule,
                                     chainEntry: $0.value.chain, chainExit: $0.value.exit, count: $0.value.count) }
            .sorted { $0.count > $1.count }
            .prefix(24)
            .map { $0 }
    }
}

// MARK: - 1. 网络活动 (Network Activity)

private struct OverviewNetworkActivityCard: View {
    private let traffic = OverviewTrafficStore.shared
    var onNavigate: ((MainSection) -> Void)?

    var body: some View {
        let upTint: Color = .white
        let downTint = Color(red: 1.0, green: 0.88, blue: 0.45)
        let upRate = OverviewFormat.splitRate(traffic.currentUpRate)
        let downRate = OverviewFormat.splitRate(traffic.currentDownRate)
        let upTotal = OverviewFormat.splitBytes(traffic.totalUp)
        let downTotal = OverviewFormat.splitBytes(traffic.totalDown)

        OverviewGlassCard(
            title: "网络活动",
            systemImage: "waveform.path.ecg.rectangle",
            gradient: .blue,
            contentHorizontalPadding: 0,
            contentTopPadding: 0
        ) {
            OverviewGlassCapsuleButton(title: "统计") {
                onNavigate?(.requests)
            }
        } content: {
            VStack(spacing: 12) {
                VStack(spacing: 0) {
                    OverviewTrafficDumbbellChart(
                        samples: traffic.trafficSamples,
                        isActive: traffic.isVPNActive,
                        uploadTint: upTint,
                        downloadTint: downTint,
                        minimumScale: 1024,
                        height: 84
                    )
                    .equatable()
                    Rectangle()
                        .fill(Color.white.opacity(0.20))
                        .frame(height: 0.5)
                }

                HStack(alignment: .center, spacing: 12) {
                    VStack(alignment: .leading, spacing: 8) {
                        OverviewCardHelpers.metricPair(systemImage: "arrow.up.circle", tint: upTint,
                                                       value: upRate.value, unit: upRate.unit)
                        OverviewCardHelpers.metricPair(systemImage: "arrow.down.circle", tint: downTint,
                                                       value: downRate.value, unit: downRate.unit)
                    }

                    Spacer(minLength: 8)

                    HStack(alignment: .center, spacing: 12) {
                        OverviewRatioRing(
                            segments: [
                                (Double(traffic.totalUp), upTint),
                                (Double(traffic.totalDown), downTint),
                            ]
                        )
                        .equatable()

                        VStack(alignment: .leading, spacing: 8) {
                            OverviewCardHelpers.metricPair(systemImage: "arrow.up.circle.fill", tint: upTint,
                                                           value: upTotal.value, unit: upTotal.unit)
                            OverviewCardHelpers.metricPair(systemImage: "arrow.down.circle.fill", tint: downTint,
                                                           value: downTotal.value, unit: downTotal.unit)
                        }
                    }
                }
                .padding(.horizontal, 14)
            }
        }
    }
}

// MARK: - 2. 最近请求 (Recent Requests)

private struct OverviewRecentRequestsCard: View {
    private let traffic = OverviewTrafficStore.shared
    var onNavigate: ((MainSection) -> Void)?

    var body: some View {
        let activeCount = traffic.activeTCP + traffic.activeUDP
        let memFmt = OverviewFormat.splitBytes(traffic.memoryBytes)

        OverviewGlassCard(
            title: "最近请求",
            systemImage: "text.badge.checkmark",
            gradient: .green,
            contentHorizontalPadding: 0,
            contentTopPadding: 0,
            clipsContent: false
        ) {
            HStack(spacing: 4) {
                OverviewGlassCapsuleButton(title: "请求") {
                    onNavigate?(.requests)
                }
                OverviewGlassCapsuleButton(title: "日志") {
                    onNavigate?(.logs)
                }
            }
        } content: {
            VStack(spacing: 12) {
                VStack(spacing: 0) {
                    OverviewSparklineChart(
                        primarySamples: traffic.connectionCounts,
                        primaryTint: .white,
                        pulseTint: Color(red: 1.0, green: 0.88, blue: 0.45),
                        scaleStyle: .count,
                        minimumScale: 10,
                        height: 76,
                        frameID: traffic.sparklineFrameID,
                        sampleInterval: traffic.sparklineSampleInterval,
                        isPaused: !traffic.isVPNActive
                    )
                    .equatable()
                    .zIndex(1)
                    Rectangle()
                        .fill(Color.white.opacity(0.20))
                        .frame(height: 0.5)
                        .zIndex(0)
                }

                HStack(spacing: 8) {
                    Image(systemName: "arrow.left.arrow.right.circle")
                        .font(.system(size: 16, weight: .bold))
                        .foregroundStyle(.white)
                    OverviewNumericText(
                        text: "\(activeCount)",
                        font: .title3.weight(.semibold),
                        color: .white
                    )
                    .equatable()
                    Spacer(minLength: 8)
                    Text("最近 \(traffic.recentRequestCount) 条 · 内存 \(memFmt.value) \(memFmt.unit)")
                        .font(.caption)
                        .foregroundStyle(.white.opacity(0.78))
                        .monospacedDigit()
                }
                .padding(.horizontal, 14)
            }
        }
    }
}

// MARK: - 3. 能力开关 (Capabilities)

private struct OverviewCapabilitiesCard: View {
    @ObservedObject private var vpn = MergedVPN.shared
    @State private var mitmEnabled = MITMSettings.isEnabled
    @State private var captureEnabled = MITMSettings.isCaptureEnabled
    var onNavigate: ((MainSection) -> Void)?
    var onOpenRoute: ((ProfileRoute) -> Void)?

    var body: some View {
        OverviewGlassCard(
            title: "能力开关",
            systemImage: "switch.2",
            gradient: .purple,
            contentHorizontalPadding: 0,
            contentTopPadding: 0,
            contentBottomPadding: 4
        ) {
            OverviewGlassCapsuleButton(title: "规则") {
                onNavigate?(.rules)
            }
        } content: {
            VStack(spacing: 0) {
                capabilityRow(
                    title: "MITM 解密",
                    systemImage: "lock.shield",
                    toggle: Binding(
                        get: { mitmEnabled },
                        set: { val in
                            mitmEnabled = val
                            MITMSettings.setEnabled(val)
                            MergedTunnel.shared.refreshMITMConfig()
                        }
                    ),
                    onTap: { onOpenRoute?(.mitm) }
                )
                capabilityDivider
                capabilityRow(
                    title: "流量抓包",
                    systemImage: "square.stack.3d.down.right",
                    toggle: Binding(
                        get: { captureEnabled },
                        set: { val in
                            captureEnabled = val
                            MITMSettings.setCaptureEnabled(val)
                            MergedTunnel.shared.refreshMITMConfig()
                        }
                    ),
                    onTap: { onOpenRoute?(.capture) }
                )
                capabilityDivider
                capabilityRow(
                    title: "系统代理",
                    systemImage: "network.badge.shield.half.filled",
                    toggle: Binding(
                        get: { vpn.takeoverMode.appliesSystemProxy },
                        set: { on in vpn.setTakeoverMode(on ? .proxyFirst : .full) }
                    )
                )
                capabilityDivider
                capabilityRow(
                    title: "增强模式（全接管）",
                    systemImage: "globe.badge.chevron.backward",
                    toggle: Binding(
                        get: { vpn.takeoverMode.installsDefaultRoute },
                        set: { on in vpn.setTakeoverMode(on ? .full : .standard) }
                    )
                )
                capabilityDivider
                capabilityRow(
                    title: "DNS 设置",
                    systemImage: "network",
                    detailText: dnsCapabilitySummary,
                    onTap: { onOpenRoute?(.dns) }
                )
                capabilityDivider
                capabilityRow(
                    title: "GeoIP 数据库",
                    systemImage: "globe.asia.australia",
                    detailText: GeoIPSource.activeSourceText,
                    onTap: { onOpenRoute?(.geoip) }
                )
            }
        }
        .onAppear {
            mitmEnabled = MITMSettings.isEnabled
            captureEnabled = MITMSettings.isCaptureEnabled
        }
    }

    private var capabilityDivider: some View {
        Rectangle()
            .fill(Color.white.opacity(0.18))
            .frame(height: 0.5)
            .padding(.horizontal, 14)
    }

    private func capabilityRow(
        title: String,
        systemImage: String,
        detailText: String? = nil,
        toggle: Binding<Bool>? = nil,
        onTap: (() -> Void)? = nil
    ) -> some View {
        HStack(spacing: 10) {
            Group {
                if let onTap {
                    Button(action: onTap) {
                        capabilityRowLabel(title: title, systemImage: systemImage, detailText: detailText)
                    }
                    .buttonStyle(.plain)
                } else {
                    capabilityRowLabel(title: title, systemImage: systemImage, detailText: detailText)
                }
            }

            if let toggle {
                Toggle("", isOn: toggle)
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .controlSize(.small)
            }

            // 统一保留固定宽度箭头槽位，保证所有行的 Toggle 纵向对齐
            Group {
                if let onTap {
                    Button(action: onTap) {
                        Image(systemName: "chevron.right")
                            .font(.caption.weight(.bold))
                            .foregroundStyle(.white.opacity(0.82))
                    }
                    .buttonStyle(.plain)
                } else {
                    Color.clear
                }
            }
            .frame(width: 14, height: 14)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 10)
    }

    private func capabilityRowLabel(
        title: String,
        systemImage: String,
        detailText: String?
    ) -> some View {
        HStack(spacing: 8) {
            Image(systemName: systemImage)
                .font(.system(size: 16, weight: .semibold))
                .foregroundStyle(.white)
                .frame(width: 22)
            Text(title)
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(.white)
                .lineLimit(1)
            Spacer(minLength: 4)
            if let detailText {
                Text(detailText)
                    .font(.caption)
                    .foregroundStyle(.white.opacity(0.78))
                    .lineLimit(1)
            }
        }
        .contentShape(Rectangle())
    }

    private var dnsCapabilitySummary: String {
        let count = MergedTunnel.shared.dnsServers.count + MergedTunnel.shared.dnsEncryptedServers.count
        switch MergedTunnel.shared.dnsMode {
        case "system": return "系统"
        case "mixed": return "混合 · \(count)"
        default: return count == 0 ? "自定义" : "自定义 · \(count)"
        }
    }
}

// MARK: - 4. 延迟 (Latency)

private struct OverviewLatencyCard: View {
    private let probes = OverviewProbeStore.shared
    @State private var latencyTooltip: OverviewLatencyTooltipState?
    @State private var showingLatencyDetail = false

    var body: some View {
        OverviewGlassCard(
            title: "延迟",
            systemImage: "speedometer",
            gradient: .teal,
            clipsContent: false
        ) {
            HStack(spacing: 4) {
                OverviewGlassCapsuleButton(title: "刷新", systemImage: "tachometer") {
                    latencyTooltip = nil
                    probes.refreshLatencies()
                }
                OverviewGlassCapsuleButton(title: "详情") {
                    showingLatencyDetail = true
                }
            }
        } content: {
            if probes.selectedLatencyItems.isEmpty {
                Text("未选择延迟目标")
                    .font(.caption)
                    .foregroundStyle(.white.opacity(0.70))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.vertical, 12)
            }
            ZStack(alignment: .topLeading) {
                VStack(spacing: 0) {
                    ForEach(Array(probes.selectedLatencyItems.enumerated()), id: \.element.id) { index, item in
                        HStack(alignment: .center, spacing: 10) {
                            HStack(spacing: 6) {
                                OverviewServiceAssetIcon(assetName: item.assetName)
                                Text(item.name)
                                    .font(.caption.weight(.medium))
                                    .foregroundStyle(.white)
                                    .lineLimit(1)
                            }
                            .frame(width: 82, alignment: .leading)

                            OverviewCardHelpers.latencyBoundText(item.statistics?.min)

                            OverviewLatencyRangeBar(
                                statistics: item.statistics,
                                itemID: item.id,
                                coordinateSpaceName: "overviewLatencyCard",
                                onTapAverage: { next in
                                    withAnimation(.easeInOut(duration: 0.18)) {
                                        if latencyTooltip?.id == next.id {
                                            latencyTooltip = nil
                                        } else {
                                            latencyTooltip = next
                                        }
                                    }
                                }
                            )
                            .frame(maxWidth: .infinity)

                            OverviewCardHelpers.latencyBoundText(item.statistics?.max)
                        }
                        if index < probes.selectedLatencyItems.count - 1 {
                            Rectangle()
                                .fill(Color.white.opacity(0.18))
                                .frame(height: 0.5)
                                .padding(.vertical, 8)
                        }
                    }
                }
                .contentShape(Rectangle())
                .onTapGesture {
                    if latencyTooltip != nil {
                        withAnimation(.easeInOut(duration: 0.18)) {
                            latencyTooltip = nil
                        }
                    }
                }

                if let tip = latencyTooltip {
                    OverviewLatencyTooltipView(value: tip.value)
                        .fixedSize()
                        .position(x: tip.position.x, y: tip.position.y)
                        .transition(.opacity.combined(with: .scale(scale: 0.96)))
                        .allowsHitTesting(false)
                        .zIndex(20)
                }
            }
            .coordinateSpace(name: "overviewLatencyCard")
        }
        .sheet(isPresented: $showingLatencyDetail) {
            OverviewLatencyDetailSheet(probes: probes)
        }
    }
}

// MARK: - 5. 可用性 (Availability)

private struct OverviewAvailabilityCard: View {
    private let probes = OverviewProbeStore.shared
    @State private var showingAvailabilityDetail = false

    var body: some View {
        OverviewGlassCard(
            title: "可用性",
            systemImage: "checkmark.seal",
            gradient: .rose
        ) {
            HStack(spacing: 4) {
                OverviewGlassCapsuleButton(title: "刷新", systemImage: "tachometer") {
                    probes.refreshAvailabilities()
                }
                OverviewGlassCapsuleButton(title: "详情") {
                    showingAvailabilityDetail = true
                }
            }
        } content: {
            if probes.selectedAvailabilityItems.isEmpty {
                Text("未选择可用性目标")
                    .font(.caption)
                    .foregroundStyle(.white.opacity(0.70))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.vertical, 12)
            }
            VStack(spacing: 0) {
                ForEach(Array(probes.selectedAvailabilityItems.enumerated()), id: \.element.id) { index, item in
                    HStack(alignment: .center, spacing: 12) {
                        HStack(spacing: 6) {
                            OverviewServiceAssetIcon(assetName: item.assetName)
                            Text(item.name)
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.white)
                                .lineLimit(1)
                        }
                        .frame(width: 84, alignment: .leading)

                        HStack(spacing: 6) {
                            Image(systemName: overviewAvailabilitySymbol(item.status))
                                .font(.system(size: 13, weight: .bold))
                                .foregroundStyle(overviewAvailabilityCardTint(item.status))
                            if item.testing {
                                OverviewAvailabilityTestingText(
                                    font: .subheadline.weight(.semibold),
                                    color: overviewAvailabilityCardTint(item.status)
                                )
                            } else {
                                Text(overviewAvailabilityLabel(item.status))
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(overviewAvailabilityCardTint(item.status))
                                    .lineLimit(1)
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)

                        Text(overviewRegionFlag(item.regionCode))
                            .font(.callout)
                            .frame(width: 24)

                        OverviewCardHelpers.latencyBoundText(item.ms)
                    }
                    if index < probes.selectedAvailabilityItems.count - 1 {
                        Rectangle()
                            .fill(Color.white.opacity(0.18))
                            .frame(height: 0.5)
                            .padding(.vertical, 8)
                    }
                }
            }
        }
        .sheet(isPresented: $showingAvailabilityDetail) {
            OverviewAvailabilityDetailSheet(probes: probes)
        }
    }

}

// MARK: - 6. 代理流量 (Proxy Traffic)

private struct OverviewProxyTrafficCard: View {
    private let probes = OverviewProbeStore.shared
    @ObservedObject private var profileStore = ProfileStore.shared
    @State private var providerDetailsExpanded = true
    var onNavigate: ((MainSection) -> Void)?

    private var subscriptionSources: [(name: String, url: String)] {
        OverviewSubscriptionHelper.sources(from: profileStore)
    }

    var body: some View {
        let totalUsed = probes.providerTraffics.reduce(Int64(0)) { $0 + $1.used }
        let totalRemaining = probes.providerTraffics.reduce(Int64(0)) { $0 + $1.remaining }
        let totalBytes = probes.providerTraffics.reduce(Int64(0)) { $0 + $1.total }
        let totalPercentage: Double = totalBytes > 0
            ? (Double(totalUsed) / Double(totalBytes) * 10_000).rounded() / 100
            : 0
        let totalFmt = OverviewFormat.splitBytes(UInt64(max(0, totalBytes)))
        let usedFmt = OverviewFormat.splitBytes(UInt64(max(0, totalUsed)))
        let remFmt = OverviewFormat.splitBytes(UInt64(max(0, totalRemaining)))
        let usedTint: Color = .white

        OverviewGlassCard(
            title: "代理流量",
            systemImage: "paperplane",
            gradient: .orange
        ) {
            HStack(spacing: 4) {
                OverviewGlassCapsuleButton(title: "刷新", systemImage: "tachometer") {
                    probes.refreshProviderTraffics(sources: subscriptionSources)
                }
                OverviewGlassCapsuleButton(title: "代理") {
                    onNavigate?(.proxies)
                }
            }
        } content: {
            VStack(alignment: .leading, spacing: 12) {
                VStack(alignment: .leading, spacing: 6) {
                    HStack(alignment: .top) {
                        VStack(alignment: .leading, spacing: 3) {
                            HStack(alignment: .firstTextBaseline, spacing: 6) {
                                Text("总流量")
                                    .font(.caption)
                                    .foregroundStyle(.white.opacity(0.76))
                                OverviewNumericText(
                                    text: totalFmt.value,
                                    font: .title2.weight(.semibold),
                                    color: .white
                                )
                                .equatable()
                                OverviewNumericText(
                                    text: totalFmt.unit,
                                    font: .subheadline.weight(.light),
                                    color: .white.opacity(0.80)
                                )
                                .equatable()
                            }
                            OverviewNumericText(
                                text: String(format: "%.2f%% 已用", totalPercentage),
                                font: .caption.weight(.medium),
                                color: usedTint
                            )
                            .equatable()
                        }

                        Spacer(minLength: 12)

                        VStack(alignment: .trailing, spacing: 6) {
                            HStack(alignment: .firstTextBaseline, spacing: 5) {
                                Circle().fill(usedTint).frame(width: 7, height: 7)
                                OverviewNumericText(
                                    text: usedFmt.value,
                                    font: .subheadline.weight(.semibold),
                                    color: .white
                                )
                                .equatable()
                                OverviewNumericText(
                                    text: usedFmt.unit,
                                    font: .caption.weight(.light),
                                    color: .white.opacity(0.80)
                                )
                                .equatable()
                            }
                            HStack(alignment: .firstTextBaseline, spacing: 5) {
                                Circle().fill(Color.white.opacity(0.45)).frame(width: 7, height: 7)
                                OverviewNumericText(
                                    text: remFmt.value,
                                    font: .subheadline.weight(.semibold),
                                    color: .white
                                )
                                .equatable()
                                OverviewNumericText(
                                    text: remFmt.unit,
                                    font: .caption.weight(.light),
                                    color: .white.opacity(0.80)
                                )
                                .equatable()
                            }
                        }
                    }

                    OverviewPercentageUsageGrid(
                        percentage: totalPercentage,
                        unitPercentage: 1,
                        rows: 5,
                        usedTint: usedTint
                    )
                    .equatable()
                }
                .contentShape(Rectangle())
                .onTapGesture {
                    guard !probes.providerTraffics.isEmpty else { return }
                    withAnimation(.smooth(duration: 0.35)) {
                        providerDetailsExpanded.toggle()
                    }
                }

                if providerDetailsExpanded && !probes.providerTraffics.isEmpty {
                    Rectangle()
                        .fill(Color.white.opacity(0.20))
                        .frame(height: 0.5)

                    ForEach(probes.providerTraffics) { summary in
                        let sUsed = OverviewFormat.splitBytes(UInt64(max(0, summary.used)))
                        let sRem = OverviewFormat.splitBytes(UInt64(max(0, summary.remaining)))
                        VStack(alignment: .leading, spacing: 4) {
                            HStack(alignment: .firstTextBaseline) {
                                Text(summary.name)
                                    .font(.subheadline.weight(.medium))
                                    .foregroundStyle(.white)
                                    .lineLimit(1)
                                    .truncationMode(.tail)

                                Spacer(minLength: 8)

                                HStack(alignment: .firstTextBaseline, spacing: 5) {
                                    HStack(alignment: .firstTextBaseline, spacing: 2) {
                                        OverviewNumericText(
                                            text: sUsed.value,
                                            font: .subheadline.weight(.medium),
                                            color: .white
                                        )
                                        .equatable()
                                        OverviewNumericText(
                                            text: sUsed.unit,
                                            font: .caption2.weight(.light),
                                            color: .white.opacity(0.78)
                                        )
                                        .equatable()
                                    }

                                    Text("/")
                                        .font(.footnote)
                                        .foregroundStyle(.white.opacity(0.65))

                                    HStack(alignment: .firstTextBaseline, spacing: 2) {
                                        OverviewNumericText(
                                            text: sRem.value,
                                            font: .subheadline.weight(.medium),
                                            color: .white
                                        )
                                        .equatable()
                                        OverviewNumericText(
                                            text: sRem.unit,
                                            font: .caption2.weight(.light),
                                            color: .white.opacity(0.78)
                                        )
                                        .equatable()
                                    }
                                }
                                .fixedSize(horizontal: true, vertical: false)
                            }

                            OverviewPercentageUsageGrid(
                                percentage: summary.percentage,
                                unitPercentage: 5,
                                rows: 1,
                                usedTint: usedTint
                            )
                            .equatable()
                        }
                    }
                } else if probes.providerTraffics.isEmpty {
                    Text(
                        probes.refreshingProviders
                            ? "正在获取订阅流量…"
                            : (subscriptionSources.isEmpty ? "当前配置暂无订阅链接" : "订阅未返回流量信息，点击刷新重试")
                    )
                    .font(.caption)
                    .foregroundStyle(.white.opacity(0.76))
                }
            }
        }
        .onChange(of: profileStore.activeID) { _, _ in
            let sources = subscriptionSources
            probes.loadCachedProviderTraffics(sources: sources)
            if !sources.isEmpty {
                probes.refreshProviderTraffics(sources: sources)
            }
        }
    }
}

// MARK: - 7. 网络信息 (Network Info)

private struct OverviewNetworkInfoCard: View {
    private let probes = OverviewProbeStore.shared
    @State private var hidePrivateIP = false

    var body: some View {
        OverviewGlassCard(
            title: "网络信息",
            systemImage: "network",
            gradient: .indigo
        ) {
            HStack(spacing: 4) {
                OverviewGlassCapsuleButton(
                    title: hidePrivateIP ? "显示" : "隐藏",
                    systemImage: hidePrivateIP ? "eye" : "eye.slash"
                ) {
                    hidePrivateIP.toggle()
                }
                OverviewGlassCapsuleButton(title: "刷新", systemImage: "tachometer") {
                    probes.refreshNetworkInfo()
                }
            }
        } content: {
            VStack(alignment: .leading, spacing: 0) {
                ForEach(Array(probes.networkInfos.enumerated()), id: \.element.id) { index, info in
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 8) {
                            Image(systemName: info.symbolName)
                                .font(.system(size: 14, weight: .semibold))
                                .foregroundStyle(.white)
                            Text(info.source)
                                .font(.subheadline.weight(.semibold))
                                .foregroundStyle(.white)
                            Spacer(minLength: 8)
                            Text(info.title)
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.white)
                                .frame(height: 22)
                                .overviewOutlinedCapsuleTag(tint: Color.white.opacity(0.82))
                        }

                        if info.loading {
                            Text("查询中…")
                                .font(.title3.weight(.bold))
                                .foregroundStyle(.white.opacity(0.75))
                        } else if info.failed || info.ip.isEmpty {
                            Text("获取失败")
                                .font(.title3.weight(.bold))
                                .foregroundStyle(.white.opacity(0.75))
                        } else {
                            Text(hidePrivateIP ? "•••.•••.•••.•••" : info.ip)
                                .font(.title3.weight(.bold))
                                .foregroundStyle(.white)
                                .monospacedDigit()
                                .textSelection(.enabled)
                        }

                        Text(info.location.isEmpty ? " " : info.location)
                            .font(.caption)
                            .foregroundStyle(.white.opacity(0.78))
                            .lineLimit(1)
                    }
                    if index < probes.networkInfos.count - 1 {
                        Rectangle()
                            .fill(Color.white.opacity(0.18))
                            .frame(height: 0.5)
                            .padding(.vertical, 12)
                    }
                }
            }
        }
    }
}

// MARK: - 8. 连接流向 (Connection Flows)

private struct OverviewRouteFlowsCard: View {
    @State private var flowsPaused = false
    @State private var cachedTopologyFlows: [OverviewRouteFlow] = []
    @State private var lastFlowsUpdatedAt: Date = .distantPast
    @State private var showingTopologyFullScreen = false
    private let minRefreshInterval: TimeInterval = 1.5

    var body: some View {
        let flows = cachedTopologyFlows

        OverviewGlassCard(
            title: "连接流向",
            systemImage: "water.waves",
            gradient: .sand
        ) {
            HStack(spacing: 4) {
                OverviewGlassCapsuleButton(
                    title: flowsPaused ? "继续" : "暂停",
                    systemImage: flowsPaused ? "play.fill" : "pause.fill"
                ) {
                    flowsPaused.toggle()
                    if !flowsPaused {
                        refreshFlowsIfChanged(force: true)
                    }
                }
                OverviewGlassCapsuleButton(
                    title: "全屏",
                    systemImage: "arrow.up.left.and.arrow.down.right"
                ) {
                    showingTopologyFullScreen = true
                }
            }
        } content: {
            if flows.isEmpty {
                VStack(spacing: 8) {
                    Image(systemName: "apple.meditate")
                        .font(.title2)
                    Text("暂无连接流向数据，请稍候…")
                        .font(.footnote)
                }
                .foregroundStyle(.white.opacity(0.80))
                .frame(maxWidth: .infinity, minHeight: 200)
            } else {
                OverviewTopologyChart(flows: flows)
                    .equatable()
                    .frame(maxWidth: .infinity, minHeight: 220, maxHeight: 260)
            }
        }
        .onAppear {
            refreshFlowsIfChanged(force: true)
        }
        .onReceive(NEStateStore.shared.$revision) { _ in
            guard !flowsPaused else { return }
            refreshFlowsIfChanged(force: false)
        }
        .sheet(isPresented: $showingTopologyFullScreen) {
            topologyFullScreenSheet
        }
    }

    private func refreshFlowsIfChanged(force: Bool) {
        let now = Date()
        if !force, now.timeIntervalSince(lastFlowsUpdatedAt) < minRefreshInterval {
            return
        }
        lastFlowsUpdatedAt = now
        let next = OverviewCardHelpers.buildTopologyFlows(from: NEStateStore.shared.requests)
        if next != cachedTopologyFlows {
            cachedTopologyFlows = next
        }
    }

    private var topologyFullScreenSheet: some View {
        let flows = cachedTopologyFlows
        return VStack(spacing: 12) {
            HStack {
                Text("连接流向拓扑")
                    .font(.headline)
                Spacer()
                Button("关闭") { showingTopologyFullScreen = false }
            }
            if flows.isEmpty {
                Text("暂无连接流向数据")
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                OverviewTopologyChart(flows: flows, exitLabelWidthRatio: 0.12)
                    .equatable()
                    .padding(12)
                    .background(OverviewCardGradient.sand.linearGradient,
                                in: RoundedRectangle(cornerRadius: 16, style: .continuous))
            }
        }
        .padding(18)
        .frame(minWidth: 720, minHeight: 480)
    }
}
