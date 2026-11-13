import SwiftUI
import AppKit
import UniformTypeIdentifiers

// MARK: - SDP 代理

/// SDP 页：复用 menubar 面板里的登录流程（二维码 / 认证中 / 掉线 / 已登录）
struct SDPPane: View {
    @ObservedObject var model: AppModel
    @State private var resourcesExpanded = true
    @State private var logsExpanded = true

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            Card {
                HStack {
                    Label("参与这条隧道", systemImage: "shield.lefthalf.filled")
                        .font(.system(size: 12))
                    Spacer()
                    Toggle("", isOn: Binding(
                        get: { model.neActive },
                        set: { _ in model.toggleNE() }
                    ))
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .controlSize(.small)
                }
            }

            statusCard

            loginFlow

            if !model.resources.isEmpty {
                SectionBlock(title: "可用资源 \(model.resources.count)",
                             expanded: $resourcesExpanded) {
                    VStack(spacing: 0) {
                        ForEach(model.resources) { r in
                            HStack(spacing: 10) {
                                Text(r.domain)
                                    .font(.system(size: 11, design: .monospaced))
                                Spacer()
                                Text(r.ports.isEmpty ? "全部端口" : r.ports)
                                    .font(.system(size: 10)).foregroundColor(.secondary)
                                Text("resid \(r.resid)")
                                    .font(.system(size: 10)).foregroundColor(.secondary)
                                    .frame(width: 72, alignment: .trailing)
                            }
                            .padding(.vertical, 5)
                            if r.id != model.resources.last?.id { Divider() }
                        }
                    }
                }
            }

            SectionBlock(title: "日志", expanded: $logsExpanded) {
                LogBox(text: model.logsText)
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
        // 未参与这条隧道时，状态不反映任何真实运转情况，统一置灰，
        // 避免「功能没开、状态却绿着」的误导。
        guard model.neActive else { return .secondary }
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
                    Label("参与这条隧道", systemImage: "lock.shield")
                        .font(.system(size: 12))
                    Spacer()
                    Toggle("", isOn: Binding(
                        get: { model.wgActive },
                        set: { _ in model.toggleWG() }
                    ))
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .controlSize(.small)
                }
            }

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

            SectionBlock(title: "日志") {
                LogBox(text: model.wgLogsText)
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
        guard model.wgActive else { return .secondary }
        if !model.wgError.isEmpty { return .red }
        return wgRunning ? .green : .secondary
    }

    private var wgStatusText: String {
        guard model.wgActive else { return "未启用" }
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
                HStack {
                    Label("参与这条隧道", systemImage: "network")
                        .font(.system(size: 12))
                    Spacer()
                    Toggle("", isOn: Binding(
                        get: { model.tsActive },
                        set: { _ in model.toggleTS() }
                    ))
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .controlSize(.small)
                }
            }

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
                    if model.tsActive {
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
            } else if model.tsActive
                        && (model.tsBackendState == "NeedsLogin" || !model.tsLoginURL.isEmpty) {
                // 只在「参与这条隧道」时才有登录入口：
                // 功能没启用时不该出现登录按钮（点了也不会有意义）。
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

            SectionBlock(title: "日志") {
                LogBox(text: model.tsLogsText)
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

    /// 未参与隧道时置灰，避免误导
    private var tsStatusColor: Color {
        guard model.tsActive else { return .secondary }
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

/// 概览页：上部居中放 VPN 总开关，下部用卡片并列展示三个功能。
struct OverviewPane: View {
    @ObservedObject var model: AppModel


    var body: some View {
        VStack(spacing: 0) {
            // 开关区块吃掉剩余空间并居中（上下左右都居中）
            vpnSwitchBlock
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            nodesBlock
                .fixedSize(horizontal: false, vertical: true)
            rulesBlock
                .fixedSize(horizontal: false, vertical: true)
            // 卡片固定在页面底部，保持自然高度（不参与剩余空间分配）
            featureCards
                .fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .bottom)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    /// 分流规则：按顺序生效，首条命中决定出站。
    ///
    /// ip-cidr 规则决定「哪些网段走哪条隧道 / 直连 / 拒绝」，
    /// final 是兜底（相当于 Surge 的 FINAL）。
    @State private var newRuleValue = ""
    @State private var newRuleOutbound = "direct"
    @State private var ruleError = ""

    /// 节点管理：同一协议可以有多个实例（wg / wg-home / wg-office…），
    /// 每个实例有独立的 Go 侧句柄与设备，规则可指名到具体节点。
    @State private var newNodeKind = "wg"
    @State private var newNodeID = ""
    @State private var nodeError = ""

    private var nodesBlock: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Image(systemName: "point.3.connected.trianglepath.dotted")
                    .font(.system(size: 10)).foregroundColor(.secondary)
                Text("节点").font(.system(size: 11, weight: .medium))
                Text("同一协议可多实例，规则按节点名指名")
                    .font(.system(size: 9)).foregroundColor(.secondary)
                Spacer()
            }

            if model.nodes.isEmpty {
                Text("暂无节点")
                    .font(.system(size: 10)).foregroundColor(.secondary)
            } else {
                ForEach(model.nodes) { n in
                    HStack(spacing: 6) {
                        Toggle("", isOn: Binding(
                            get: { n.enabled },
                            set: { model.setNodeEnabled(n.id, $0) }
                        ))
                        .labelsHidden().toggleStyle(.checkbox).controlSize(.mini)

                        Text(n.id)
                            .font(.system(size: 10, design: .monospaced))
                        Text(kindLabel(n.kind))
                            .font(.system(size: 9)).foregroundColor(.secondary)
                            .padding(.horizontal, 4).padding(.vertical, 1)
                            .background(Color.secondary.opacity(0.12))
                            .clipShape(RoundedRectangle(cornerRadius: 3))
                        Spacer()
                        // 内置三节点是功能开关的宿主，删掉会连功能一起没了
                        if !["sdp", "wg", "ts"].contains(n.id) {
                            Button {
                                model.removeNode(n.id)
                            } label: {
                                Image(systemName: "minus.circle").font(.system(size: 10))
                            }
                            .buttonStyle(.borderless)
                            .help("移除节点")
                        }
                    }
                }
            }

            HStack(spacing: 6) {
                Picker("", selection: $newNodeKind) {
                    Text("WireGuard").tag("wg")
                    Text("Tailscale").tag("ts")
                }
                .labelsHidden().frame(width: 100).font(.system(size: 10))

                TextField("节点名，如 wg-home", text: $newNodeID)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(size: 10, design: .monospaced))
                    .onSubmit { addNode() }
                Button("添加") { addNode() }
                    .font(.system(size: 10))
                    .disabled(newNodeID.trimmingCharacters(in: .whitespaces).isEmpty)
            }

            if !nodeError.isEmpty {
                Text(nodeError).font(.system(size: 9)).foregroundColor(.red)
            }
        }
        .padding(.horizontal, 14).padding(.vertical, 10)
        .background(
            RoundedRectangle(cornerRadius: 10)
                .fill(Color.secondary.opacity(0.06))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .strokeBorder(Color.secondary.opacity(0.15), lineWidth: 1)
        )
        .padding(.horizontal, 24)
        .padding(.bottom, 8)
    }

    private func kindLabel(_ kind: String) -> String {
        switch kind {
        case "sdp": return "SDP"
        case "wg": return "WireGuard"
        case "ts": return "Tailscale"
        default: return kind
        }
    }

    private func addNode() {
        let v = newNodeID.trimmingCharacters(in: .whitespaces)
        guard !v.isEmpty else { return }
        if model.addNode(kind: newNodeKind, id: v) {
            newNodeID = ""
            nodeError = ""
        } else {
            nodeError = "节点名已存在或为空"
        }
    }

    private var rulesBlock: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Image(systemName: "arrow.triangle.branch")
                    .font(.system(size: 10)).foregroundColor(.secondary)
                Text("分流规则").font(.system(size: 11, weight: .medium))
                Text("按顺序匹配，首条命中生效")
                    .font(.system(size: 9)).foregroundColor(.secondary)
                Spacer()
            }

            if model.routingRules.isEmpty {
                Text("暂无规则，所有流量按隧道路由走")
                    .font(.system(size: 10)).foregroundColor(.secondary)
            } else {
                ForEach(Array(model.routingRules.enumerated()), id: \.offset) { idx, rule in
                    HStack(spacing: 6) {
                        Text("\(idx + 1).")
                            .font(.system(size: 9)).foregroundColor(.secondary)
                            .frame(width: 16, alignment: .trailing)
                        Text(ruleLabel(rule))
                            .font(.system(size: 10, design: .monospaced))
                            .textSelection(.enabled)
                        Spacer()
                        Button {
                            model.removeRoutingRule(at: idx)
                        } label: {
                            Image(systemName: "minus.circle").font(.system(size: 10))
                        }
                        .buttonStyle(.borderless)
                        .help("移除")
                    }
                }
            }

            // 新增 ip-cidr 规则
            HStack(spacing: 6) {
                TextField("IP-CIDR，如 192.168.1.0/24", text: $newRuleValue)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(size: 10, design: .monospaced))
                    .onSubmit { addRule() }
                Picker("", selection: $newRuleOutbound) {
                    ForEach(model.outboundChoices, id: \.self) { o in
                        Text(outboundLabel(o)).tag(o)
                    }
                }
                .labelsHidden()
                .frame(width: 90)
                .font(.system(size: 10))
                Button("添加") { addRule() }
                    .font(.system(size: 10))
                    .disabled(newRuleValue.trimmingCharacters(in: .whitespaces).isEmpty)
            }

            // 兜底规则（FINAL）
            HStack(spacing: 6) {
                Text("其余流量")
                    .font(.system(size: 10)).foregroundColor(.secondary)
                Picker("", selection: Binding(
                    get: { model.routingRules.first { $0["type"] == "final" }?["outbound"] ?? "" },
                    set: { model.setFinalRule(outbound: $0.isEmpty ? nil : $0) }
                )) {
                    Text("跟随引擎路由").tag("")
                    ForEach(model.outboundChoices, id: \.self) { o in
                        Text(outboundLabel(o)).tag(o)
                    }
                }
                .labelsHidden()
                .frame(width: 110)
                .font(.system(size: 10))
                Spacer()
            }

            if !ruleError.isEmpty {
                Text(ruleError).font(.system(size: 9)).foregroundColor(.red)
            }
        }
        .padding(.horizontal, 14).padding(.vertical, 10)
        .background(
            RoundedRectangle(cornerRadius: 10)
                .fill(Color.secondary.opacity(0.06))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10)
                .strokeBorder(Color.secondary.opacity(0.15), lineWidth: 1)
        )
        .padding(.horizontal, 24)
        .padding(.bottom, 12)
    }

    private func ruleLabel(_ rule: [String: String]) -> String {
        let type = rule["type"] ?? ""
        let out = outboundLabel(rule["outbound"] ?? "")
        if type == "final" { return "FINAL → \(out)" }
        return "\(rule["value"] ?? "") → \(out)"
    }

    private func outboundLabel(_ name: String) -> String {
        switch name {
        case "direct": return "直连"
        case "reject": return "拒绝"
        case "sdp": return "SDP"
        case "wg": return "WireGuard"
        case "ts": return "Tailscale"
        default: return name
        }
    }

    private func addRule() {
        let v = newRuleValue.trimmingCharacters(in: .whitespaces)
        guard !v.isEmpty else { return }
        if model.addRoutingRule(type: "ip-cidr", value: v, outbound: newRuleOutbound) {
            newRuleValue = ""
            ruleError = ""
        } else {
            ruleError = "格式无效或规则已存在（需要 IPv4 CIDR，如 192.168.1.0/24）"
        }
    }

    private var vpnSwitchBlock: some View {
        VStack(spacing: 14) {
            ZStack {
                // 圆形、图标、文字、开关全部读 model.vpnOn（同一个值）
                Circle()
                    .fill(model.vpnOn
                          ? Color.green.opacity(0.14)
                          : Color.secondary.opacity(0.10))
                    .frame(width: 78, height: 78)
                Image(systemName: model.vpnOn ? "checkmark.shield.fill" : "shield.slash.fill")
                    .font(.system(size: 34, weight: .medium))
                    .foregroundColor(model.vpnOn ? .green : .secondary)
            }

            VStack(spacing: 4) {
                Text(model.vpnStatus)
                    .font(.system(size: 17, weight: .semibold))
                Text("总开关只控制隧道本身；下方卡片决定各功能是否参与这条隧道")
                    .font(.system(size: 11))
                    .foregroundColor(.secondary)
                    .multilineTextAlignment(.center)
            }

            // 用传入的 newValue 而不是自己取反：取反会和 get 的陈旧值竞争，
            // 表现为点一次没反应、或来回抖。
            Toggle("", isOn: Binding(
                get: { model.vpnOn },
                set: { newValue in model.setVPNWanted(newValue) }
            ))
            .labelsHidden()
            .toggleStyle(.switch)
            .controlSize(.large)
        }
        .frame(maxWidth: .infinity)
    }

    private var featureCards: some View {
        HStack(alignment: .top, spacing: 14) {
            FeatureCard(
                title: "SDP 代理",
                symbol: "shield.lefthalf.filled",
                active: model.neActive,
                status: sdpStatus,
                statusColor: sdpStatusColor,
                onToggle: { model.toggleNE() }
            )
            FeatureCard(
                title: "WireGuard",
                symbol: "lock.shield",
                active: model.wgActive,
                status: wgStatus,
                statusColor: model.wgActive
                    ? (model.wgStatus == "已连接" ? .green : .secondary)
                    : .secondary,
                onToggle: { model.toggleWG() }
            )
            FeatureCard(
                title: "Tailscale",
                symbol: "network",
                active: model.tsActive,
                status: tsStatus,
                statusColor: tsStatusColor,
                onToggle: { model.toggleTS() }
            )
        }
    }

    private var sdpStatus: String {
        switch model.state {
        // username 是登录凭据里的用户标识（形如 -10232068），对用户没有意义，
        // 概览卡片只显示状态；真实账号信息在 SDP 页里以「账号」呈现。
        case "connected": return "已登录"
        case "scanning": return "等待扫码"
        case "checking": return "认证中"
        case "offline": return "已掉线"
        default: return "未登录"
        }
    }

    private var sdpStatusColor: Color {
        switch model.state {
        case "connected": return .green
        case "offline": return .red
        case "scanning", "checking": return .blue
        default: return .secondary
        }
    }

    private var wgStatus: String {
        // 显示真实连接状态，不是配置名：概览卡片要回答「现在通不通」，
        // 配置名在 WireGuard 页的配置区里已经有了。
        if !model.wgActive { return "未启用" }
        if !model.wgError.isEmpty { return "配置错误" }
        return model.wgStatus
    }

    private var tsStatus: String {
        if model.tsNeedsRelocation { return "需移到「应用程序」" }
        if !model.tsLoginURL.isEmpty { return "等待浏览器授权" }
        if !model.tsBackendState.isEmpty {
            return TSBackendState.localized(model.tsBackendState)
        }
        return model.tsActive ? (model.tsSelfIP == "-" ? "已启用" : model.tsSelfIP) : "未启用"
    }

    private var tsStatusColor: Color {
        if model.tsNeedsRelocation { return .orange }
        if model.tsBackendState == "Running" { return .green }
        if !model.tsLoginURL.isEmpty || model.tsBackendState == "NeedsLogin" { return .orange }
        return model.tsActive ? .green : .secondary
    }
}

struct FeatureCard: View {
    @Environment(\.colorScheme) private var colorScheme
    let title: String
    let symbol: String
    let active: Bool
    let status: String
    let statusColor: Color
    let onToggle: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 8) {
                Image(systemName: symbol)
                    .font(.system(size: 16, weight: .medium))
                    .foregroundColor(active ? .accentColor : .secondary)
                Text(title).font(.system(size: 13, weight: .semibold))
                Spacer()
            }

            Text(status)
                .font(.system(size: 11))
                .foregroundColor(statusColor)
                .lineLimit(2)
                .frame(maxWidth: .infinity, alignment: .leading)

            Spacer(minLength: 0)

            HStack {
                Text(active ? "参与这条隧道" : "未参与")
                    .font(.system(size: 10))
                    .foregroundColor(.secondary)
                Spacer()
                Toggle("", isOn: Binding(get: { active }, set: { _ in onToggle() }))
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .controlSize(.small)
            }
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .topLeading)
        .background(
            RoundedRectangle(cornerRadius: 10)
                .fill(colorScheme == .light
                      ? Color(nsColor: .windowBackgroundColor).opacity(0.55)
                      : Color(nsColor: .controlBackgroundColor))
        )
        .overlay(
            // 未启用时也要有可见边框：之前用 clear，关掉开关卡片就像消失了
            RoundedRectangle(cornerRadius: 10)
                .strokeBorder(
                    active ? Color.accentColor.opacity(0.45)
                           : Color.primary.opacity(colorScheme == .light ? 0.10 : 0.06),
                    lineWidth: 1
                )
        )
        .clipShape(RoundedRectangle(cornerRadius: 10))
    }
}
