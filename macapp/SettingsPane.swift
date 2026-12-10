import SwiftUI
import FlameShared
import AppKit

/// 设置页。
///
/// 目前只有「配置列表」——多份配置档案的入口。以后有更多全局项
/// （更新、外观等）也放这里，保持「系统设置」那种一列条目的形态。
struct SettingsPane: View {
    let model: AppModel
    @ObservedObject var store = ProfileStore.shared
    let nav: Navigation
    @ObservedObject private var vpn = MergedVPN.shared
    @ObservedObject private var tour = SnapshotTour.shared
    @ObservedObject private var icloudSync = ICloudProfileSync.shared
    @ObservedObject private var policyNotifier = PolicySwitchNotifier.shared
    @ObservedObject private var helperStore = HelperGatewayStore.shared
    /// 供 MITM 入口行展示摘要（返回设置页时刷新）。
    @State private var caStatus: MITMCA.Status = .notGenerated
    @State private var mitmEnabled = MITMSettings.isEnabled
    @State private var mitmHostCount = MITMSettings.hostnames.count
    /// 最近请求保留条数：存在 UserDefaults，写进共享配置后由 NE 热应用。
    @State private var requestLimit = RequestsLimit.value
    @State private var showHelperServiceSheet = false

    var body: some View {
        Form {
            Section {
                Button {
                    nav.push(.list)
                } label: {
                    HStack(spacing: 12) {
                        Image(systemName: "doc.on.doc")
                            .frame(width: 20)
                            .foregroundStyle(.secondary)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("配置列表").font(.system(size: 12))
                            Text("\(store.entries.count) 份 · 当前「\(activeName)」")
                                .font(.system(size: 10)).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Image(systemName: "chevron.right")
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundStyle(.tertiary)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)

                Toggle(isOn: Binding(
                    get: { icloudSync.isEnabled },
                    set: { icloudSync.setEnabled($0) }
                )) {
                    HStack(spacing: 12) {
                        Image(systemName: "icloud")
                            .frame(width: 20)
                            .foregroundStyle(icloudSync.isEnabled ? Color.accentColor : Color.secondary)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("iCloud Drive 同步配置").font(.system(size: 12))
                            Text(icloudSync.status.summary)
                                .font(.system(size: 10))
                                .foregroundStyle(.secondary)
                        }
                    }
                }

                if icloudSync.isEnabled {
                    HStack(spacing: 10) {
                        Button("立即同步") {
                            icloudSync.syncNow()
                        }
                        .disabled(icloudSync.status == .syncing)
                        Button("在 Finder 中打开") {
                            icloudSync.openInFinder()
                        }
                        .disabled(icloudSync.folderURL == nil)
                        Spacer()
                    }
                    .padding(.leading, 32)
                }
            } header: {
                Text("配置")
            } footer: {
                Text("每份配置是一套完整的代理、策略组与规则。开启 iCloud Drive 后，完整配置原文将自动同步至「iCloud Drive / Flame」，也可直接在 Finder 中放入或编辑 .conf / .yaml 文件。")
            }

            Section {
                Button {
                    nav.push(.mitm)
                } label: {
                    HStack(spacing: 12) {
                        Image(systemName: caStatus.isTrusted
                                ? "checkmark.seal.fill" : "lock.shield")
                            .frame(width: 20)
                            .foregroundStyle(mitmEnabled && caStatus.isTrusted
                                             ? Color.green : Color.secondary)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("HTTPS 解密（MITM）")
                                .font(.system(size: 12))
                            Text(mitmSummary)
                                .font(.system(size: 10))
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Image(systemName: "chevron.right")
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundStyle(.tertiary)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .onAppear {
                    mitmEnabled = MITMSettings.isEnabled
                    mitmHostCount = MITMSettings.hostnames.count
                    DispatchQueue.global(qos: .utility).async {
                        let status = MITMCA.status()
                        DispatchQueue.main.async {
                            caStatus = status
                        }
                    }
                }
            } header: {
                Text("HTTPS 解密（MITM）")
            } footer: {
                Text("管理 CA 证书信任与导出、HTTP/2 解密、QUIC 屏蔽、解密名单、自定义服务器证书、改写规则与脚本。")
            }

            Section {
                Button {
                    nav.push(.capture)
                } label: {
                    HStack(spacing: 12) {
                        Image(systemName: "square.stack.3d.down.right")
                            .frame(width: 20)
                            .foregroundStyle(.secondary)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("解密抓包")
                                .font(.system(size: 12))
                            Text("浏览解密的请求、响应头与正文，导出 HAR")
                                .font(.system(size: 10))
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Image(systemName: "chevron.right")
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundStyle(.tertiary)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            } header: {
                Text("抓包记录")
            }

            Section {
                Picker("出站模式", selection: Binding(
                    get: { model.routingMode },
                    set: { model.setRoutingMode($0) }
                )) {
                    ForEach(RoutingMode.allCases) { mode in
                        Text(mode.title).tag(mode)
                    }
                }
                .pickerStyle(.segmented)

                if model.routingMode == .global && !model.globalProxyChoices.isEmpty {
                    let choices = model.globalProxyChoices
                    Picker("全局出口", selection: Binding(
                        get: {
                            let current = model.globalProxy
                            if current.isEmpty { return "" }
                            return choices.first { $0.caseInsensitiveCompare(current) == .orderedSame } ?? ""
                        },
                        set: { model.setGlobalProxy($0) }
                    )) {
                        Text("自动（\(model.defaultGlobalProxyTarget ?? "无")）")
                            .tag("")
                        Divider()
                        ForEach(choices, id: \.self) { name in
                            Text(name).tag(name)
                        }
                    }
                    .pickerStyle(.menu)
                }
            } header: {
                Text("出站模式")
            } footer: {
                Text(model.routingMode.explanation)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Section {
                Picker("接管模式", selection: Binding(
                    get: { vpn.takeoverMode },
                    set: { vpn.setTakeoverMode($0) }
                )) {
                    ForEach(TakeoverMode.allCases, id: \.self) { mode in
                        Text(mode.title).tag(mode)
                    }
                }
                .pickerStyle(.menu)
            } header: {
                Text("接管模式")
            } footer: {
                // 逐行展示当前选中模式的说明与代价。VStack 控制行距：
                // 多行字符串里的缩进会被保留，正文中间也不能有连续空格，
                // 否则会把一句话拆成左右两列。
                VStack(alignment: .leading, spacing: 6) {
                    Text(vpn.takeoverMode.explanation)
                    if let caveat = vpn.takeoverMode.caveat {
                        Text(caveat)
                    }
                }
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            }

            Section {
                Toggle(isOn: Binding(
                    get: { policyNotifier.isEnabled },
                    set: { policyNotifier.setEnabled($0) }
                )) {
                    HStack(spacing: 12) {
                        Image(systemName: policyNotifier.isEnabled ? "bell.badge" : "bell")
                            .frame(width: 20)
                            .foregroundStyle(policyNotifier.isEnabled ? Color.accentColor : Color.secondary)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("策略自动切换通知").font(.system(size: 12))
                            Text("自动测速、故障转移或智能选优切换节点时发送系统通知。")
                                .font(.system(size: 10))
                                .foregroundStyle(.secondary)
                        }
                    }
                }

                if policyNotifier.isEnabled && policyNotifier.authorizationStatus == .denied {
                    HStack(spacing: 8) {
                        Text("系统通知权限已关闭，请在系统设置中允许 Flame 发送通知。")
                            .font(.system(size: 10))
                            .foregroundStyle(.orange)
                        Spacer()
                        Button("打开系统通知设置") {
                            if let url = URL(string: "x-apple.systempreferences:com.apple.Notifications-Settings.extension") {
                                NSWorkspace.shared.open(url)
                            }
                        }
                        .font(.system(size: 11))
                    }
                    .padding(.leading, 32)
                }
            } header: {
                Text("通知")
            } footer: {
                Text("仅在代理组自动切换节点时触发；可在单个代理组的「选项」中单独关闭。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .onAppear {
                policyNotifier.refreshAuthorizationStatus()
            }

            Section {
                HStack(spacing: 12) {
                    Image(systemName: "list.number")
                        .frame(width: 20)
                        .foregroundStyle(.secondary)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("最近请求保留条数")
                        Text("超出后覆盖最旧的记录")
                            .font(.system(size: 10))
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Stepper(value: $requestLimit,
                            in: RequestsLimit.range,
                            step: 50) {
                        Text("\(requestLimit)")
                            .font(.system(size: 12))
                            .monospacedDigit()
                    }
                    .fixedSize()
                }
            } header: {
                Text("最近请求")
            } footer: {
                Text("请求记录保存在隧道核心内存里，隧道断开即清空。条数越多，占用的内存越大。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Section {
                Button {
                    showHelperServiceSheet = true
                } label: {
                    HStack(spacing: 12) {
                        Image(systemName: helperStore.helperNeedsUpdate ? "exclamationmark.shield.fill" : "bolt.shield")
                            .frame(width: 20)
                            .foregroundStyle(helperStore.helperNeedsUpdate ? Color.orange : (helperStore.isHelperRunning ? Color.green : Color.secondary))
                        VStack(alignment: .leading, spacing: 2) {
                            Text("本地后台服务")
                                .font(.system(size: 12))
                            Text(helperServiceSummary)
                                .font(.system(size: 10))
                                .foregroundStyle(helperStore.helperNeedsUpdate ? Color.orange : Color.secondary)
                        }
                        Spacer()
                        Image(systemName: "chevron.right")
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundStyle(.tertiary)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            } header: {
                Text("增强服务")
            } footer: {
                Text("可选的本地守护进程，用于支持请求来源应用识别、局域网透明旁路由与 DHCP 接管。未安装时不影响核心代理功能。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .formStyle(.grouped)
        .sheet(isPresented: $showHelperServiceSheet) {
            HelperServiceSheet(onClose: { showHelperServiceSheet = false })
        }
        .onChange(of: requestLimit) { _, value in
            RequestsLimit.value = value
            // 写进共享配置；NE 在下一轮配置检查里热应用，不用重连。
            MergedTunnel.shared.syncSharedConfig()
        }
        // 调试快照：由 SnapshotTour 打开配置列表
        .onReceive(tour.$showProfileList) { want in
            if want { nav.push(.list) }
        }
    }

    private var mitmSummary: String {
        var parts = [mitmEnabled ? "已启用" : "未启用", "证书\(caStatus.title)"]
        if mitmEnabled {
            parts.append("\(mitmHostCount) 条规则")
        }
        return parts.joined(separator: " · ")
    }

    private var helperServiceSummary: String {
        if helperStore.helperNeedsUpdate {
            return "需更新（当前 v\(helperStore.helperVersion)）"
        }
        if helperStore.isHelperRunning {
            return "运行中（v\(helperStore.helperVersion)）"
        }
        return "未检测到本地服务"
    }

    private var activeName: String {
        store.entries.first { $0.id == store.activeID }?.name ?? "默认配置"
    }
}


/// HTTPS 解密（MITM）二级设置页。
struct MITMSettingsPage: View {
    @ObservedObject var nav: Navigation

    @State private var caStatus: MITMCA.Status = .notGenerated
    @State private var caStatusGeneration = 0
    @State private var caBusy = false
    @State private var caError: String?
    @State private var caNotice: String?
    @State private var mitmEnabled = MITMSettings.isEnabled
    @State private var mitmSkipServerCertVerify = MITMSettings.skipServerCertVerify
    @State private var mitmH2 = MITMSettings.isH2Enabled
    @State private var mitmAutoQUICBlock = MITMSettings.isAutoQUICBlockEnabled
    @State private var mitmServerCerts = MITMSettings.serverCertificates
    @State private var mitmHostEntries = MITMSettings.hostnameEntries
    @State private var mitmCapture = MITMSettings.isCaptureEnabled
    @State private var mitmMaskSensitiveHeaders = MITMSettings.maskSensitiveHeaders
    @State private var rewriteEntries = MITMSettings.rewriteEntries
    @State private var upstreamCAPath = MITMSettings.upstreamCAPath
    @State private var mitmScriptRequest = MITMSettings.scriptRequestText
    @State private var mitmScriptResponse = MITMSettings.scriptResponseText
    @State private var showP12Export = false
    @State private var p12Password = ""
    @State private var p12Busy = false
    @State private var showWriteCAToProfile = false
    @State private var profileCAPassphrase = ""
    @State private var showRegenerateConfirm = false
    @State private var showAddServerCert = false
    @State private var newCertHost = ""
    @State private var newCertPEM = ""
    @State private var newKeyPEM = ""
    @State private var newCertError: String?
    @State private var showHostEditor = false
    @State private var editingHostID: String?
    @State private var hostDraft = ""
    @State private var hostDraftError: String?
    @State private var rewriteEditorDraft: MITMSettings.RewriteEntry?
    @State private var confirmingDiscard = false
    @State private var savedSnapshot = ""

    private var currentSnapshot: String {
        [
            String(mitmEnabled),
            String(mitmSkipServerCertVerify),
            String(mitmH2),
            String(mitmAutoQUICBlock),
            mitmHostEntries.map { "\($0.id)|\($0.pattern)|\($0.enabled)" }.joined(separator: "\u{1f}"),
            String(mitmCapture),
            String(mitmMaskSensitiveHeaders),
            MITMSettings.encodeRewrites(rewriteEntries),
            upstreamCAPath,
            mitmScriptRequest,
            mitmScriptResponse,
            mitmServerCerts.map { "\($0.hostname)|\($0.certPEM)|\($0.keyPEM)" }.joined(separator: "\u{1f}")
        ].joined(separator: "\u{1e}")
    }

    private var hasUnsavedChanges: Bool {
        !savedSnapshot.isEmpty && currentSnapshot != savedSnapshot
    }

    var body: some View {
        Form {
            Section {
                HStack(spacing: 12) {
                    Image(systemName: caStatus.isTrusted
                            ? "checkmark.seal.fill" : "exclamationmark.shield")
                        .frame(width: 20)
                        .foregroundStyle(caStatus.isTrusted ? Color.green : Color.orange)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("MITM 根证书")
                            .font(.system(size: 12))
                        Text(caStatus.title)
                            .font(.system(size: 10))
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    if caStatus.isTrusted {
                        Button("移除信任") { removeTrust() }
                            .disabled(caBusy)
                    } else {
                        Button("安装证书") { installCertificate() }
                            .disabled(caBusy || caStatus == .notGenerated)
                    }
                }
                if let caNotice {
                    Text(caNotice)
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                }
                if let caError {
                    Text(caError)
                        .font(.system(size: 10))
                        .foregroundStyle(.red)
                }
            } header: {
                Text("CA 证书")
            } footer: {
                VStack(alignment: .leading, spacing: 8) {
                    Text(caStatus.isTrusted
                         ? "CA 证书已安装且已被信任，不需要再次进行安装。"
                         : "只有安装并信任根证书后，解密名单中的 HTTPS 流量才能被解密（用于抓包、URL 改写与 USER-AGENT 规则）。开启 HTTPS 解密并连接隧道后会自动生成根证书。")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                    HStack(spacing: 8) {
                        Button(caBusy ? "正在生成…" : (caStatus == .notGenerated ? "生成新的 CA 证书" : "重新生成 CA 证书…")) {
                            if caStatus == .notGenerated {
                                generateNewCA()
                            } else {
                                showRegenerateConfirm = true
                            }
                        }
                        .disabled(caBusy || p12Busy)
                        Button("导出 .crt") { exportCRT() }
                            .disabled(caStatus == .notGenerated)
                        Button(p12Busy ? "正在导出 .p12…" : "导出 .p12") {
                            p12Password = ""
                            showP12Export = true
                        }
                        .disabled(caStatus == .notGenerated || p12Busy)
                        Button("写入配置…") {
                            let existingPass = ProfileStore.shared.profile.mitm.caPassphrase
                            profileCAPassphrase = existingPass.isEmpty ? Self.randomCAPassphrase() : existingPass
                            showWriteCAToProfile = true
                        }
                        .disabled(caStatus == .notGenerated || p12Busy || ProfileStore.shared.activeIsSubscription)
                        Spacer()
                    }
                }
            }

            Section {
                Toggle("启用 HTTPS 解密", isOn: $mitmEnabled)
                VStack(alignment: .leading, spacing: 2) {
                    Toggle("跳过服务端证书验证", isOn: $mitmSkipServerCertVerify)
                    Text("允许连接自签名或证书异常的上游站点，会降低安全性，仅建议调试时开启。")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                }
                VStack(alignment: .leading, spacing: 2) {
                    Toggle("通过 HTTP/2 进行 HTTPS 解密", isOn: $mitmH2)
                    Text("使用 HTTP/2 协议进行 HTTPS 解密，可在高并发下优化性能。")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                }
                VStack(alignment: .leading, spacing: 2) {
                    Toggle("自动屏蔽 QUIC", isOn: $mitmAutoQUICBlock)
                    Text("当 QUIC 连接（即 HTTP/3）命中解密名单时，自动阻止该连接，使其回退至 HTTP/2 或 HTTP/1.1 以便解密。")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                }
                Toggle("落盘保存请求/响应内容", isOn: $mitmCapture)
                VStack(alignment: .leading, spacing: 2) {
                    Toggle("抓包头脱敏（隐藏敏感凭证头）", isOn: $mitmMaskSensitiveHeaders)
                    Text("默认开启，同时作用于实时请求预览与落盘抓包；关闭后将保留原始明文请求/响应头。")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                }
            } header: {
                Text("选项")
            }

            Section {
                if mitmHostEntries.isEmpty {
                    Text("暂无解密主机")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                } else {
                    ForEach($mitmHostEntries) { $entry in
                        HStack(spacing: 8) {
                            Toggle("", isOn: $entry.enabled)
                                .toggleStyle(.switch)
                                .controlSize(.mini)
                                .labelsHidden()
                                .help(entry.enabled ? "禁用此解密主机" : "启用此解密主机")
                            Button {
                                editingHostID = entry.id
                                hostDraft = entry.pattern
                                hostDraftError = nil
                                showHostEditor = true
                            } label: {
                                HStack(spacing: 6) {
                                    Text(entry.pattern)
                                        .font(.system(size: 12, design: .monospaced))
                                        .foregroundStyle(entry.enabled ? .primary : .secondary)
                                        .strikethrough(!entry.enabled)
                                        .lineLimit(1)
                                    if entry.pattern.hasPrefix("-") {
                                        Text("排除")
                                            .font(.system(size: 9, weight: .medium))
                                            .padding(.horizontal, 5)
                                            .padding(.vertical, 1)
                                            .background(Color.orange.opacity(0.15))
                                            .foregroundStyle(.orange)
                                            .clipShape(RoundedRectangle(cornerRadius: 3))
                                    }
                                    if !entry.enabled {
                                        Text("已禁用")
                                            .font(.system(size: 9))
                                            .padding(.horizontal, 5)
                                            .padding(.vertical, 1)
                                            .background(Color.secondary.opacity(0.12))
                                            .foregroundStyle(.secondary)
                                            .clipShape(RoundedRectangle(cornerRadius: 3))
                                    }
                                    Spacer()
                                }
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            Button {
                                mitmHostEntries.removeAll { $0.id == entry.id }
                            } label: {
                                Image(systemName: "minus.circle.fill")
                                    .foregroundStyle(.red)
                                    .font(.system(size: 13))
                            }
                            .buttonStyle(.borderless)
                            .help("删除")
                        }
                        .contextMenu {
                            Button("编辑", systemImage: "pencil") {
                                editingHostID = entry.id
                                hostDraft = entry.pattern
                                hostDraftError = nil
                                showHostEditor = true
                            }
                            Button(entry.enabled ? "禁用" : "启用",
                                   systemImage: entry.enabled ? "pause.circle" : "play.circle") {
                                entry.enabled.toggle()
                            }
                            Divider()
                            Button("删除", systemImage: "trash", role: .destructive) {
                                mitmHostEntries.removeAll { $0.id == entry.id }
                            }
                        }
                    }
                }
                VStack(alignment: .leading, spacing: 4) {
                    Text("上游信任根（PEM 文件路径，可留空）")
                        .font(.system(size: 11))
                    TextField("", text: $upstreamCAPath, prompt: Text("/path/to/upstream-ca.pem"))
                        .labelsHidden()
                        .font(.system(size: 10, design: .monospaced))
                    Text("上游是自签/内网证书时可显式指定信任根，或开启上方「跳过服务端证书验证」。")
                        .font(.system(size: 9))
                        .foregroundStyle(.secondary)
                }
            } header: {
                Text("解密范围")
            } footer: {
                HStack(alignment: .top, spacing: 12) {
                    Text("支持域名、* 通配符、- 前缀排除与 :端口 后缀；关闭开关可临时禁用。只解密名单命中的站点。")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button {
                        editingHostID = nil
                        hostDraft = ""
                        hostDraftError = nil
                        showHostEditor = true
                    } label: {
                        Image(systemName: "plus")
                    }
                    .fixedSize()
                    .help("添加解密主机")
                }
            }

            Section {
                if mitmServerCerts.isEmpty {
                    Text("未配置自定义服务器证书")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(mitmServerCerts) { cert in
                        HStack(spacing: 8) {
                            Text(cert.hostname)
                                .font(.system(size: 11, design: .monospaced))
                                .lineLimit(1)
                            Spacer()
                            Button {
                                mitmServerCerts.removeAll { $0.id == cert.id }
                                applyMITMSettings()
                            } label: {
                                Image(systemName: "minus.circle.fill")
                                    .foregroundStyle(.red)
                                    .font(.system(size: 13))
                            }
                            .buttonStyle(.borderless)
                            .help("删除")
                        }
                    }
                }
            } header: {
                Text("服务器证书")
            } footer: {
                HStack(alignment: .top, spacing: 12) {
                    Text("为匹配的主机名出示你自己的证书，而不是由 CA 签发的证书，例如用于调试固定了证书的应用。使用第一个匹配的条目，且主机名也必须在解密名单中。")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button {
                        newCertHost = ""
                        newCertPEM = ""
                        newKeyPEM = ""
                        newCertError = nil
                        showAddServerCert = true
                    } label: {
                        Image(systemName: "plus")
                    }
                    .fixedSize()
                    .help("添加服务器证书")
                }
            }

            ForEach(MITMSettings.RewriteCategory.allCases) { category in
                let categoryRules = rewriteEntries.filter { $0.category == category }
                Section {
                    if categoryRules.isEmpty {
                        Text("暂无\(category.title)规则")
                            .font(.system(size: 11))
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(categoryRules) { rule in
                            rewriteRuleRow(rule)
                        }
                    }
                } header: {
                    Text(category.title)
                } footer: {
                    HStack(alignment: .top, spacing: 12) {
                        Text(category.footer)
                            .font(.system(size: 10))
                            .foregroundStyle(.secondary)
                        Spacer()
                        Button {
                            rewriteEditorDraft = MITMSettings.RewriteEntry(
                                category: category,
                                direction: category == .body ? .response : .request,
                                mockDataType: .text,
                                match: "",
                                replace: ""
                            )
                        } label: {
                            Image(systemName: "plus")
                        }
                        .fixedSize()
                        .help("添加\(category.title)")
                    }
                }
            }

            Section {
                VStack(alignment: .leading, spacing: 4) {
                    Text("请求脚本（QuickJS）")
                        .font(.system(size: 11))
                    TextEditor(text: $mitmScriptRequest)
                        .font(.system(size: 10, design: .monospaced))
                        .frame(minHeight: 72)
                        .overlay(RoundedRectangle(cornerRadius: 6)
                            .stroke(Color.secondary.opacity(0.25)))
                    Text(#"function processRequest(ctx) { ctx.headers["X-Foo"]="1"; return ctx; }"#)
                        .font(.system(size: 9, design: .monospaced))
                        .foregroundStyle(.secondary)
                }
                VStack(alignment: .leading, spacing: 4) {
                    Text("响应脚本（QuickJS）")
                        .font(.system(size: 11))
                    TextEditor(text: $mitmScriptResponse)
                        .font(.system(size: 10, design: .monospaced))
                        .frame(minHeight: 72)
                        .overlay(RoundedRectangle(cornerRadius: 6)
                            .stroke(Color.secondary.opacity(0.25)))
                    Text(#"function processResponse(ctx) { ctx.status=201; ctx.body=(ctx.body||"").replace("a","b"); return ctx; }"#)
                        .font(.system(size: 9, design: .monospaced))
                        .foregroundStyle(.secondary)
                    Text("支持修改 URL/方法/请求头/状态码/响应头，以及文本类请求/响应正文 ctx.body（≤ 512 KiB、合法 UTF-8，自动解码 chunked 与 gzip/deflate/br 并重算 Content-Length）。脚本有 8MiB 内存与 100ms/次 CPU 上限。")
                        .font(.system(size: 9))
                        .foregroundStyle(.secondary)
                }
            } header: {
                Text("脚本")
            }
        }
        .formStyle(.grouped)
        .navigationTitle(hasUnsavedChanges ? "HTTPS 解密（MITM） •" : "HTTPS 解密（MITM）")
        .navigationBarBackButtonHidden(true)
        .toolbar {
            ToolbarItem(placement: .navigation) {
                Button {
                    if hasUnsavedChanges { confirmingDiscard = true } else { nav.back() }
                } label: {
                    Image(systemName: "chevron.backward")
                }
                .help("返回")
            }
            ToolbarItem(placement: .primaryAction) {
                Button {
                    _ = applyMITMSettings()
                } label: {
                    Image(systemName: "checkmark")
                }
                .buttonStyle(.borderedProminent)
                .tint(Color(nsColor: .controlAccentColor))
                .backgroundStyle(.quaternary)
                .help(hasUnsavedChanges ? "应用 MITM 设置（⌘S）" : "没有未保存的改动")
                .disabled(!hasUnsavedChanges)
                .keyboardShortcut("s", modifiers: .command)
                .opacity(hasUnsavedChanges ? 1 : 0.45)
            }
        }
        .onAppear { reloadState() }
        .confirmationDialog("有未保存的改动", isPresented: $confirmingDiscard) {
            Button("保存并返回") {
                if applyMITMSettings() { nav.back() }
            }
            Button("丢弃改动", role: .destructive) { nav.back() }
            Button("取消", role: .cancel) {}
        } message: {
            Text("返回后这些改动会丢失。")
        }
        .sheet(isPresented: $showP12Export) { p12ExportSheet }
        .sheet(isPresented: $showWriteCAToProfile) { writeCAToProfileSheet }
        .sheet(isPresented: $showAddServerCert) { addServerCertSheet }
        .sheet(isPresented: $showHostEditor) { hostEditorSheet }
        .sheet(item: $rewriteEditorDraft) { draft in
            MITMRewriteEditorSheet(initial: draft) { saved in
                if let idx = rewriteEntries.firstIndex(where: { $0.id == saved.id }) {
                    rewriteEntries[idx] = saved
                } else {
                    rewriteEntries.append(saved)
                }
                rewriteEditorDraft = nil
            } onCancel: {
                rewriteEditorDraft = nil
            }
        }
        .alert("重新生成 CA 证书？", isPresented: $showRegenerateConfirm) {
            Button("取消", role: .cancel) {}
            Button("重新生成", role: .destructive) { generateNewCA() }
        } message: {
            Text("重新生成将覆盖现有根证书和私钥，此前在本机或其他设备上信任的旧证书将失效，需要重新安装并信任。")
        }
    }

    private func refreshCAStatusAsync() {
        caStatusGeneration += 1
        let gen = caStatusGeneration
        DispatchQueue.global(qos: .userInitiated).async {
            let latest = MITMCA.status()
            DispatchQueue.main.async {
                guard gen == caStatusGeneration else { return }
                caStatus = latest
            }
        }
    }

    private func reloadState() {
        refreshCAStatusAsync()
        mitmEnabled = MITMSettings.isEnabled
        mitmSkipServerCertVerify = MITMSettings.skipServerCertVerify
        mitmH2 = MITMSettings.isH2Enabled
        mitmAutoQUICBlock = MITMSettings.isAutoQUICBlockEnabled
        mitmServerCerts = MITMSettings.serverCertificates
        mitmHostEntries = MITMSettings.hostnameEntries
        mitmCapture = MITMSettings.isCaptureEnabled
        mitmMaskSensitiveHeaders = MITMSettings.maskSensitiveHeaders
        rewriteEntries = MITMSettings.rewriteEntries
        upstreamCAPath = MITMSettings.upstreamCAPath
        mitmScriptRequest = MITMSettings.scriptRequestText
        mitmScriptResponse = MITMSettings.scriptResponseText
        savedSnapshot = currentSnapshot
    }

    @discardableResult
    private func applyMITMSettings() -> Bool {
        let encodedRewrites = MITMSettings.encodeRewrites(rewriteEntries)
        let activeHostText = mitmHostEntries
            .filter(\.enabled)
            .map(\.pattern)
            .joined(separator: "\n")
        MITMSettings.save(enabled: mitmEnabled, hostnameText: activeHostText,
                          capture: mitmCapture, rewriteText: encodedRewrites,
                          upstreamCAPath: upstreamCAPath,
                          scriptRequest: mitmScriptRequest,
                          scriptResponse: mitmScriptResponse,
                          skipServerCertVerify: mitmSkipServerCertVerify,
                          h2: mitmH2,
                          autoQUICBlock: mitmAutoQUICBlock,
                          serverCertificates: mitmServerCerts,
                          maskSensitiveHeaders: mitmMaskSensitiveHeaders,
                          hostnameEntries: mitmHostEntries)
        MergedTunnel.shared.refreshMITMConfig()
        savedSnapshot = currentSnapshot
        refreshCAStatusAsync()
        return true
    }

    private func rewriteRuleRow(_ rule: MITMSettings.RewriteEntry) -> some View {
        HStack(spacing: 8) {
            Toggle("", isOn: Binding(
                get: { rule.enabled },
                set: { newValue in
                    if let idx = rewriteEntries.firstIndex(where: { $0.id == rule.id }) {
                        rewriteEntries[idx].enabled = newValue
                    }
                }
            ))
            .toggleStyle(.switch)
            .controlSize(.mini)
            .labelsHidden()
            .help(rule.enabled ? "禁用此改写规则" : "启用此改写规则")

            Button {
                rewriteEditorDraft = rule
            } label: {
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(rule.comment.isEmpty ? rule.match : rule.comment)
                            .font(rule.comment.isEmpty
                                  ? .system(size: 12, design: .monospaced)
                                  : .system(size: 12))
                            .foregroundStyle(rule.enabled ? .primary : .secondary)
                            .strikethrough(!rule.enabled)
                            .lineLimit(1)
                        if let badge = rewriteBadge(for: rule) {
                            Text(badge)
                                .font(.system(size: 9, weight: .medium))
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1)
                                .background(Color.accentColor.opacity(0.12))
                                .foregroundStyle(Color.accentColor)
                                .clipShape(RoundedRectangle(cornerRadius: 3))
                        }
                        if !rule.enabled {
                            Text("已禁用")
                                .font(.system(size: 9))
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1)
                                .background(Color.secondary.opacity(0.12))
                                .foregroundStyle(.secondary)
                                .clipShape(RoundedRectangle(cornerRadius: 3))
                        }
                        Spacer()
                    }
                    Text(rewriteSubtitle(for: rule))
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)

            Button {
                rewriteEntries.removeAll { $0.id == rule.id }
            } label: {
                Image(systemName: "minus.circle.fill")
                    .foregroundStyle(.red)
                    .font(.system(size: 13))
            }
            .buttonStyle(.borderless)
            .help("删除")
        }
        .contextMenu {
            Button("编辑", systemImage: "pencil") {
                rewriteEditorDraft = rule
            }
            Button(rule.enabled ? "禁用" : "启用",
                   systemImage: rule.enabled ? "pause.circle" : "play.circle") {
                if let idx = rewriteEntries.firstIndex(where: { $0.id == rule.id }) {
                    rewriteEntries[idx].enabled.toggle()
                }
            }
            Divider()
            Button("删除", systemImage: "trash", role: .destructive) {
                rewriteEntries.removeAll { $0.id == rule.id }
            }
        }
    }

    private func rewriteBadge(for rule: MITMSettings.RewriteEntry) -> String? {
        switch rule.category {
        case .url:
            return nil
        case .header:
            return rule.direction == .request ? "请求头" : "响应头"
        case .body:
            return rule.direction == .request ? "请求体" : "响应体"
        case .mock:
            return "\(rule.mockDataType.title) · \(rule.statusCode)"
        }
    }

    private func rewriteSubtitle(for rule: MITMSettings.RewriteEntry) -> String {
        var parts: [String] = []
        if !rule.comment.isEmpty {
            parts.append(rule.match)
        }
        switch rule.category {
        case .url:
            parts.append("→ \(rule.replace)")
        case .header:
            parts.append(rule.replace)
        case .body:
            parts.append(rule.bodyIsFile ? "文件: \(rule.replace)" : rule.replace)
        case .mock:
            if rule.mockDataType == .tinygif {
                parts.append("1×1 透明 GIF")
            } else {
                parts.append(rule.replace.isEmpty ? "（空响应体）" : rule.replace)
            }
        }
        if !rule.hosts.isEmpty {
            parts.append("主机: \(rule.hosts.joined(separator: ", "))")
        }
        return parts.joined(separator: " · ")
    }

    private var hostEditorSheet: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(editingHostID == nil ? "添加解密主机" : "编辑解密主机")
                .font(.headline)
            Text("支持域名、* 通配符、- 前缀排除与 :端口 后缀；新增时可用逗号或换行一次添加多条。")
                .font(.caption)
                .foregroundStyle(.secondary)
            TextField("例如 *.example.com 或 -*.apple.com", text: $hostDraft)
                .textFieldStyle(.roundedBorder)
                .font(.system(size: 12, design: .monospaced))
                .onSubmit { saveHostDraft() }
            if let hostDraftError {
                Text(hostDraftError)
                    .font(.system(size: 10))
                    .foregroundStyle(.red)
            }
            HStack {
                Spacer()
                Button("取消") { showHostEditor = false }
                Button(editingHostID == nil ? "添加" : "保存") { saveHostDraft() }
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(18)
        .frame(width: 400)
    }

    private func saveHostDraft() {
        let items = MITMSettings.parseHostnameLines(hostDraft)
        guard !items.isEmpty else {
            hostDraftError = "请输入至少一个主机模式"
            return
        }
        if let editingID = editingHostID {
            guard items.count == 1 else {
                hostDraftError = "编辑单条记录时只能填写一个主机模式"
                return
            }
            let pattern = items[0]
            if mitmHostEntries.contains(where: { $0.id != editingID && $0.pattern.lowercased() == pattern.lowercased() }) {
                hostDraftError = "主机已存在：\(pattern)"
                return
            }
            if let idx = mitmHostEntries.firstIndex(where: { $0.id == editingID }) {
                mitmHostEntries[idx].pattern = pattern
            }
        } else {
            var added = 0
            for pattern in items {
                if !mitmHostEntries.contains(where: { $0.pattern.lowercased() == pattern.lowercased() }) {
                    mitmHostEntries.append(MITMSettings.HostnameEntry(pattern: pattern, enabled: true))
                    added += 1
                }
            }
            if added == 0 {
                hostDraftError = "输入的主机均已在列表中"
                return
            }
        }
        hostDraftError = nil
        showHostEditor = false
    }

    private func exportCRT() {
        caError = nil
        caNotice = nil
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "Flame-MITM-CA.crt"
        panel.allowedContentTypes = []
        panel.canCreateDirectories = true
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try MITMCA.exportCRT(to: url)
            caNotice = "已导出 .crt：\(url.lastPathComponent)"
        } catch {
            caError = "导出 .crt 失败：\(error.localizedDescription)"
        }
    }

    private func runExportP12() {
        let password = p12Password
        showP12Export = false
        caError = nil
        caNotice = nil
        // 等密码输入 sheet 收起后再打开保存面板，避免同步 runModal 与关闭中的 sheet 争抢焦点层级。
        DispatchQueue.main.async {
            let panel = NSSavePanel()
            panel.nameFieldStringValue = "Flame-MITM-CA.p12"
            panel.allowedContentTypes = []
            panel.canCreateDirectories = true
            panel.begin { response in
                guard response == .OK, let url = panel.url else { return }
                p12Busy = true
                MergedTunnel.exportMITMPKCS12(password: password) { result in
                    p12Busy = false
                    switch result {
                    case .success(let data):
                        do {
                            try data.write(to: url, options: .atomic)
                            caNotice = "已导出 .p12：\(url.lastPathComponent)"
                        } catch {
                            caError = "写入 .p12 失败：\(error.localizedDescription)"
                        }
                    case .failure(let error):
                        caError = "导出 .p12 失败：\(error.localizedDescription)"
                    }
                }
            }
        }
    }

    private var writeCAToProfileSheet: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("将当前 CA 证书写入配置")
                .font(.headline)
            Text("将当前隧道核心的 MITM 根证书与私钥打包写入当前配置的 [MITM] 段落（包含证书口令与 PKCS#12 数据），便于跨设备同步或在重新导入配置时自动生效。")
                .font(.caption)
                .foregroundStyle(.secondary)
            TextField("证书保护口令（可留空）", text: $profileCAPassphrase)
                .textFieldStyle(.roundedBorder)
                .font(.system(size: 11, design: .monospaced))
            HStack {
                Spacer()
                Button("取消") { showWriteCAToProfile = false }
                Button("写入配置") { runWriteCAToProfile() }
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(18)
        .frame(width: 380)
    }

    private static func randomCAPassphrase() -> String {
        String(UUID().uuidString.replacingOccurrences(of: "-", with: "").prefix(8))
    }

    private func runWriteCAToProfile() {
        let passphrase = profileCAPassphrase.trimmingCharacters(in: .whitespacesAndNewlines)
        showWriteCAToProfile = false
        writeCurrentCAToProfile(passphrase: passphrase, silent: false)
    }

    private func writeCurrentCAToProfile(passphrase: String, silent: Bool) {
        let store = ProfileStore.shared
        guard !store.activeIsSubscription else {
            if !silent { caError = "当前为订阅配置，不支持直接写入，请先切换到本地配置。" }
            return
        }
        if !silent {
            caError = nil
            caNotice = nil
        }
        p12Busy = true
        MergedTunnel.exportMITMPKCS12(password: passphrase) { result in
            p12Busy = false
            switch result {
            case .success(let p12Data):
                var profile = store.profile
                profile.mitm.hasMITMSection = true
                profile.mitm.caPassphrase = passphrase
                profile.mitm.caP12 = p12Data.base64EncodedString()
                _ = store.replace(text: ProfileCodec.serialize(profile, matching: store.text))
                MergedVPN.shared.applyConfigLive()
                if !silent {
                    caNotice = "已将当前 MITM CA 证书写入配置。"
                }
            case .failure(let error):
                if !silent {
                    caError = "写入配置失败：\(error.localizedDescription)"
                }
            }
        }
    }

    private var p12ExportSheet: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("导出 .p12 证书")
                .font(.headline)
            Text("请输入 .p12 导出密码（可留空），随后选择保存路径。需要隧道处于连接状态以读取 CA 私钥。")
                .font(.caption)
                .foregroundStyle(.secondary)
            SecureField("导出密码（可选）", text: $p12Password)
                .textFieldStyle(.roundedBorder)
            HStack {
                Spacer()
                Button("取消") { showP12Export = false }
                Button("下一步…") { runExportP12() }
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(18)
        .frame(width: 360)
    }

    private var addServerCertSheet: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("添加服务器证书")
                .font(.headline)
            TextField("主机名（如 api.example.com 或 *.example.com）", text: $newCertHost)
                .textFieldStyle(.roundedBorder)
                .font(.system(size: 11, design: .monospaced))
            HStack {
                Text("证书（PEM）").font(.system(size: 11))
                Spacer()
                Button("从文件导入…") {
                    if let text = pickPEMFile(title: "选择服务器证书（.crt / .pem）") {
                        newCertPEM = text
                    }
                }
            }
            TextEditor(text: $newCertPEM)
                .font(.system(size: 10, design: .monospaced))
                .frame(minHeight: 80)
                .overlay(RoundedRectangle(cornerRadius: 6).stroke(Color.secondary.opacity(0.25)))
            HStack {
                Text("私钥（PEM）").font(.system(size: 11))
                Spacer()
                Button("从文件导入…") {
                    if let text = pickPEMFile(title: "选择服务器私钥（.key / .pem）") {
                        newKeyPEM = text
                    }
                }
            }
            TextEditor(text: $newKeyPEM)
                .font(.system(size: 10, design: .monospaced))
                .frame(minHeight: 80)
                .overlay(RoundedRectangle(cornerRadius: 6).stroke(Color.secondary.opacity(0.25)))
            if let newCertError {
                Text(newCertError)
                    .font(.system(size: 10))
                    .foregroundStyle(.red)
            }
            HStack {
                Spacer()
                Button("取消") { showAddServerCert = false }
                Button("添加") { saveNewServerCert() }
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(18)
        .frame(width: 480)
    }

    private func pickPEMFile(title: String) -> String? {
        let panel = NSOpenPanel()
        panel.title = title
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        guard panel.runModal() == .OK, let url = panel.url else { return nil }
        return try? String(contentsOf: url, encoding: .utf8)
    }

    private func saveNewServerCert() {
        let host = newCertHost.trimmingCharacters(in: .whitespacesAndNewlines)
        let cert = newCertPEM.trimmingCharacters(in: .whitespacesAndNewlines)
        let key = newKeyPEM.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !host.isEmpty else {
            newCertError = "请填写主机名"
            return
        }
        guard cert.contains("BEGIN CERTIFICATE") else {
            newCertError = "证书内容不是有效的 PEM（缺少 BEGIN CERTIFICATE）"
            return
        }
        guard key.contains("PRIVATE KEY") else {
            newCertError = "私钥内容不是有效的 PEM（缺少 PRIVATE KEY）"
            return
        }
        newCertError = nil
        mitmServerCerts.append(.init(hostname: host, certPEM: cert, keyPEM: key))
        showAddServerCert = false
        applyMITMSettings()
    }

    /// 请求 NE 生成（或覆盖重新生成）MITM 根证书。
    private func generateNewCA() {
        caBusy = true
        caError = nil
        caNotice = nil
        MergedTunnel.generateMITMCA { result in
            caBusy = false
            refreshCAStatusAsync()
            switch result {
            case .success:
                let store = ProfileStore.shared
                if !store.activeIsSubscription, !store.profile.mitm.caP12.isEmpty {
                    let pass = store.profile.mitm.caPassphrase.isEmpty
                        ? Self.randomCAPassphrase()
                        : store.profile.mitm.caPassphrase
                    writeCurrentCAToProfile(passphrase: pass, silent: true)
                    caNotice = "已生成新的 CA 证书并同步更新到当前配置，请点击「安装证书」以在本机信任。"
                } else {
                    caNotice = "已生成新的 CA 证书，请点击「安装证书」以在本机信任。"
                }
            case .failure(let error):
                caError = error.localizedDescription
            }
        }
    }

    /// 安装/移除根证书都在后台跑：`security` 会弹系统确认，阻塞主线程会卡住界面。
    private func installCertificate() {
        caBusy = true
        caError = nil
        DispatchQueue.global(qos: .userInitiated).async {
            var failure: String?
            do {
                try MITMCA.install()
            } catch {
                failure = error.localizedDescription
            }
            let latest = MITMCA.status()
            DispatchQueue.main.async {
                caError = failure
                caBusy = false
                caStatus = latest
            }
        }
    }

    private func removeTrust() {
        caBusy = true
        caError = nil
        DispatchQueue.global(qos: .userInitiated).async {
            var failure: String?
            do {
                try MITMCA.removeTrust()
            } catch {
                failure = error.localizedDescription
            }
            let latest = MITMCA.status()
            DispatchQueue.main.async {
                caError = failure
                caBusy = false
                caStatus = latest
            }
        }
    }
}


/// 改写规则新增/编辑面板（支持 URL 重写 / Header 重写 / Body 重写 / Mock 四类）。
private struct MITMRewriteEditorSheet: View {
    private struct HeaderRow: Identifiable, Equatable {
        let id = UUID().uuidString
        var name: String
        var value: String
    }

    let initial: MITMSettings.RewriteEntry
    let onSave: (MITMSettings.RewriteEntry) -> Void
    let onCancel: () -> Void

    @State private var direction: MITMSettings.RewriteDirection
    @State private var mockDataType: MITMSettings.MockDataType
    @State private var match: String
    @State private var replace: String
    @State private var bodyIsFile: Bool
    @State private var hostsText: String
    @State private var statusCodeText: String
    @State private var responseHeaders: [HeaderRow]
    @State private var comment: String
    @State private var enabled: Bool
    @State private var errorMessage: String?

    init(initial: MITMSettings.RewriteEntry,
         onSave: @escaping (MITMSettings.RewriteEntry) -> Void,
         onCancel: @escaping () -> Void) {
        self.initial = initial
        self.onSave = onSave
        self.onCancel = onCancel
        _direction = State(initialValue: initial.direction)
        _mockDataType = State(initialValue: initial.mockDataType)
        _match = State(initialValue: initial.match)
        _replace = State(initialValue: initial.replace)
        _bodyIsFile = State(initialValue: initial.bodyIsFile)
        _hostsText = State(initialValue: initial.hosts.joined(separator: ", "))
        _statusCodeText = State(initialValue: String(initial.statusCode))
        let parsedHeaders: [HeaderRow] = initial.responseHeaders.compactMap { line in
            guard let colon = line.firstIndex(of: ":") else {
                let trimmed = line.trimmingCharacters(in: .whitespaces)
                return trimmed.isEmpty ? nil : HeaderRow(name: trimmed, value: "")
            }
            let name = String(line[..<colon]).trimmingCharacters(in: .whitespaces)
            let value = String(line[line.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
            return name.isEmpty ? nil : HeaderRow(name: name, value: value)
        }
        _responseHeaders = State(initialValue: parsedHeaders)
        _comment = State(initialValue: initial.comment)
        _enabled = State(initialValue: initial.enabled)
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text(initial.match.isEmpty ? "添加\(initial.category.title)" : "编辑\(initial.category.title)")
                    .font(.headline)
                Spacer()
                Toggle("启用", isOn: $enabled)
                    .toggleStyle(.switch)
                    .controlSize(.small)
            }
            .padding(.horizontal, 18)
            .padding(.top, 16)
            .padding(.bottom, 8)

            Form {
                if initial.category == .mock {
                    Section {
                        Picker("数据类型", selection: $mockDataType) {
                            ForEach(MITMSettings.MockDataType.allCases) { kind in
                                Text(kind.title).tag(kind)
                            }
                        }
                    } header: {
                        Text("数据类型")
                    }
                } else if initial.category == .header || initial.category == .body {
                    Section {
                        Picker("作用阶段", selection: $direction) {
                            Text(initial.category == .header ? "请求头" : "请求体")
                                .tag(MITMSettings.RewriteDirection.request)
                            Text(initial.category == .header ? "响应头" : "响应体")
                                .tag(MITMSettings.RewriteDirection.response)
                        }
                        .pickerStyle(.segmented)
                        if initial.category == .body {
                            Picker("内容来源", selection: $bodyIsFile) {
                                Text("内联文本").tag(false)
                                Text("本地文件").tag(true)
                            }
                            .pickerStyle(.segmented)
                        }
                    }
                }

                Section {
                    TextField("", text: $match, prompt: Text("^https://example\\.com/api$"))
                        .labelsHidden()
                        .font(.system(size: 11, design: .monospaced))
                    TextField("生效主机", text: $hostsText, prompt: Text("可选，逗号分隔，如 api.example.com"))
                        .font(.system(size: 11, design: .monospaced))
                } header: {
                    Text("URL 正则表达式")
                }

                switch initial.category {
                case .url:
                    Section {
                        TextField("", text: $replace, prompt: Text("支持 $1，如 https://new.example.com/$1"))
                            .labelsHidden()
                            .font(.system(size: 11, design: .monospaced))
                    } header: {
                        Text("替换目标")
                    }

                case .header:
                    Section {
                        TextField("", text: $replace, prompt: Text("Name: Value（留空值如 User-Agent: 表示删除该头）"))
                            .labelsHidden()
                            .font(.system(size: 11, design: .monospaced))
                    } header: {
                        Text("Header 内容")
                    }

                case .body:
                    Section {
                        if bodyIsFile {
                            HStack(spacing: 8) {
                                TextField("", text: $replace, prompt: Text("/path/to/body.json"))
                                    .labelsHidden()
                                    .font(.system(size: 11, design: .monospaced))
                                Button("选择文件…") { pickLocalFile() }
                            }
                        } else {
                            TextEditor(text: $replace)
                                .font(.system(size: 11, design: .monospaced))
                                .frame(minHeight: 84)
                        }
                    } header: {
                        Text("替换 Body")
                    }

                case .mock:
                    Section {
                        switch mockDataType {
                        case .file:
                            HStack(spacing: 8) {
                                TextField("", text: $replace, prompt: Text("选择已有文件或新建空文件…"))
                                    .labelsHidden()
                                    .font(.system(size: 11, design: .monospaced))
                                Menu("文件") {
                                    Section("新建空文件") {
                                        Button("JSON", systemImage: "curlybraces") {
                                            createMockFile(defaultName: "mock.json", template: "{\n}\n")
                                        }
                                        Button("纯文本", systemImage: "doc.text") {
                                            createMockFile(defaultName: "mock.txt", template: "")
                                        }
                                        Button("HTML", systemImage: "chevron.left.forwardslash.chevron.right") {
                                            createMockFile(defaultName: "mock.html",
                                                           template: "<!doctype html>\n<html>\n<body></body>\n</html>\n")
                                        }
                                    }
                                    Divider()
                                    Button("选择或导入…", systemImage: "folder") {
                                        pickLocalFile()
                                    }
                                }
                                .fixedSize()
                                let trimmedPath = replace.trimmingCharacters(in: .whitespacesAndNewlines)
                                if !trimmedPath.isEmpty, FileManager.default.fileExists(atPath: trimmedPath) {
                                    Button("打开") {
                                        NSWorkspace.shared.open(URL(fileURLWithPath: trimmedPath))
                                    }
                                    .fixedSize()
                                }
                            }
                        case .text:
                            TextEditor(text: $replace)
                                .font(.system(size: 11, design: .monospaced))
                                .frame(minHeight: 84)
                        case .base64:
                            TextEditor(text: $replace)
                                .font(.system(size: 11, design: .monospaced))
                                .frame(minHeight: 72)
                        case .tinygif:
                            Text("命中后直接返回 1×1 透明 GIF 图像，无需填写正文。")
                                .font(.system(size: 11))
                                .foregroundStyle(.secondary)
                        }
                    } header: {
                        Text("响应 Body")
                    }

                    Section {
                        LabeledContent("自定义状态码") {
                            TextField("", text: $statusCodeText, prompt: Text("200"))
                                .labelsHidden()
                                .multilineTextAlignment(.trailing)
                                .frame(width: 72)
                                .font(.system(size: 11, design: .monospaced))
                        }
                    } header: {
                        Text("状态码")
                    }

                    Section {
                        if responseHeaders.isEmpty {
                            Text("暂无自定义响应 Header")
                                .font(.system(size: 11))
                                .foregroundStyle(.secondary)
                        } else {
                            ForEach($responseHeaders) { $row in
                                HStack(spacing: 6) {
                                    TextField("", text: $row.name, prompt: Text("Header 名称"))
                                        .labelsHidden()
                                        .font(.system(size: 11, design: .monospaced))
                                        .frame(maxWidth: 160)
                                    Text(":")
                                        .foregroundStyle(.secondary)
                                    TextField("", text: $row.value, prompt: Text("值"))
                                        .labelsHidden()
                                        .font(.system(size: 11, design: .monospaced))
                                    Button {
                                        responseHeaders.removeAll { $0.id == row.id }
                                    } label: {
                                        Image(systemName: "minus.circle.fill")
                                            .foregroundStyle(.red)
                                            .font(.system(size: 13))
                                    }
                                    .buttonStyle(.borderless)
                                    .help("删除")
                                }
                            }
                        }
                    } header: {
                        Text("自定义响应 Header")
                    } footer: {
                        HStack(alignment: .top, spacing: 12) {
                            Text("覆盖或追加模拟响应的 HTTP 头，例如 Content-Type: application/json。")
                                .font(.system(size: 10))
                                .foregroundStyle(.secondary)
                            Spacer()
                            Button {
                                responseHeaders.append(HeaderRow(name: "", value: ""))
                            } label: {
                                Image(systemName: "plus")
                            }
                            .fixedSize()
                            .help("添加自定义响应 Header")
                        }
                    }
                }

                Section {
                    TextField("", text: $comment, prompt: Text("可选"))
                        .labelsHidden()
                        .font(.system(size: 12))
                } header: {
                    Text("注释")
                }

                if let errorMessage {
                    Section {
                        Text(errorMessage)
                            .font(.system(size: 11))
                            .foregroundStyle(.red)
                    }
                }
            }
            .formStyle(.grouped)

            Divider()
            HStack {
                Spacer()
                Button("取消") { onCancel() }
                    .keyboardShortcut(.cancelAction)
                Button("保存") { commit() }
                    .keyboardShortcut(.defaultAction)
            }
            .padding(.horizontal, 18)
            .padding(.vertical, 12)
        }
        .frame(width: 520, height: initial.category == .mock ? 590 : 440)
    }

    private func pickLocalFile() {
        let panel = NSOpenPanel()
        panel.title = "选择本地文件"
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        if panel.runModal() == .OK, let url = panel.url {
            replace = url.path
        }
    }

    private func createMockFile(defaultName: String, template: String) {
        let panel = NSSavePanel()
        panel.title = "新建 Mock 文件"
        panel.nameFieldStringValue = defaultName
        panel.canCreateDirectories = true
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try Data(template.utf8).write(to: url, options: .atomic)
            replace = url.path
            errorMessage = nil
        } catch {
            errorMessage = "创建文件失败：\(error.localizedDescription)"
        }
    }

    private func commit() {
        let trimmedMatch = match.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedMatch.isEmpty else {
            errorMessage = "请填写 URL 正则表达式"
            return
        }
        do {
            _ = try NSRegularExpression(pattern: trimmedMatch)
        } catch {
            errorMessage = "URL 正则表达式无效：\(error.localizedDescription)"
            return
        }

        let trimmedReplace = replace.trimmingCharacters(in: .whitespacesAndNewlines)
        var statusCode = 200
        switch initial.category {
        case .url:
            guard !trimmedReplace.isEmpty else {
                errorMessage = "请填写替换目标 URL"
                return
            }
        case .header:
            guard let colon = trimmedReplace.firstIndex(of: ":"),
                  !trimmedReplace[..<colon].trimmingCharacters(in: .whitespaces).isEmpty else {
                errorMessage = "Header 格式应为 Name: Value（删除头请写 Name:）"
                return
            }
        case .body:
            if bodyIsFile && trimmedReplace.isEmpty {
                errorMessage = "请选择或填写本地文件路径"
                return
            }
        case .mock:
            let trimmedStatus = statusCodeText.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmedStatus.isEmpty {
                guard let parsedStatus = Int(trimmedStatus), (100...599).contains(parsedStatus) else {
                    errorMessage = "自定义状态码应为 100–599 之间的整数"
                    return
                }
                statusCode = parsedStatus
            }
            if mockDataType == .file && trimmedReplace.isEmpty {
                errorMessage = "请选择或新建本地文件"
                return
            }
            if mockDataType == .base64 {
                let compact = trimmedReplace.components(separatedBy: .whitespacesAndNewlines).joined()
                guard !compact.isEmpty, Data(base64Encoded: compact) != nil else {
                    errorMessage = "请输入有效的 Base64 二进制内容"
                    return
                }
            }
        }

        let hosts = hostsText
            .split(whereSeparator: { $0 == "," || $0.isNewline })
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }

        let encodedResponseHeaders: [String] = responseHeaders.compactMap { row in
            let name = row.name.trimmingCharacters(in: .whitespacesAndNewlines)
            let value = row.value.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !name.isEmpty else { return nil }
            return "\(name): \(value)"
        }

        let saved = MITMSettings.RewriteEntry(
            id: initial.id,
            category: initial.category,
            direction: direction,
            mockDataType: mockDataType,
            match: trimmedMatch,
            replace: initial.category == .body && !bodyIsFile ? replace : (initial.category == .mock && mockDataType == .text ? replace : trimmedReplace),
            bodyIsFile: bodyIsFile,
            hosts: hosts,
            statusCode: statusCode,
            responseHeaders: encodedResponseHeaders,
            comment: comment.trimmingCharacters(in: .whitespacesAndNewlines),
            enabled: enabled
        )
        errorMessage = nil
        onSave(saved)
    }
}

/// DNS 二级设置页。
///
/// 上游服务器一行一个：直接编辑列表，避免把多个地址挤在一个
/// 逗号分隔的 TextField 里；超时/冷却也用独立的 LabeledContent。
struct DnsSettingsPage: View {
    @ObservedObject var nav: Navigation
    @State private var mode = MergedTunnel.shared.dnsMode
    @State private var plain: [String] = MergedTunnel.shared.dnsServers
    @State private var encrypted: [String] = MergedTunnel.shared.dnsEncryptedServers
    @State private var deadline = String(MergedTunnel.shared.dnsDeadline)
    @State private var cooldown = String(MergedTunnel.shared.dnsCooldown)
    @State private var fallbackPhysical = MergedTunnel.shared.dnsFallbackPhysical
    @State private var policyText = MergedTunnel.shared.dnsPolicy.joined(separator: "\n")
    @State private var fallback = MergedTunnel.shared.dnsFallbackConfig.servers
    @State private var fallbackGeoIP = MergedTunnel.shared.dnsFallbackConfig.geoip
    @State private var fallbackDomainsText = MergedTunnel.shared.dnsFallbackConfig.domains
        .joined(separator: "\n")
    @State private var fallbackCIDRsText = MergedTunnel.shared.dnsFallbackConfig.cidrs
        .joined(separator: "\n")
    @State private var newPlain = ""
    @State private var newEncrypted = ""
    @State private var newFallback = ""
    @State private var confirmingDiscard = false
    @State private var savedSnapshot = ""

    private var currentSnapshot: String {
        [
            mode,
            plain.joined(separator: "\n"),
            encrypted.joined(separator: "\n"),
            deadline,
            cooldown,
            String(fallbackPhysical),
            policyText,
            fallback.joined(separator: "\n"),
            String(fallbackGeoIP),
            fallbackDomainsText,
            fallbackCIDRsText
        ].joined(separator: "\u{1e}")
    }

    private var hasUnsavedChanges: Bool {
        !savedSnapshot.isEmpty && currentSnapshot != savedSnapshot
    }

    private var canApply: Bool {
        hasUnsavedChanges
            && !plain.contains { $0.trimmingCharacters(in: .whitespaces).isEmpty }
            && !encrypted.contains { $0.trimmingCharacters(in: .whitespaces).isEmpty }
    }

    var body: some View {
        Form {
            Section {
                Picker("DNS 服务器", selection: $mode) {
                    Text("使用系统 DNS").tag("system")
                    Text("使用自定义 DNS").tag("custom")
                    Text("混合系统和自定义").tag("mixed")
                }
                .pickerStyle(.inline)
            } header: {
                Text("DNS 服务器")
            } footer: {
                Text("系统：沿用引擎/系统 DNS；自定义：只用下面的列表；混合：系统 DNS 与自定义列表一起用。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Section {
                if plain.isEmpty {
                    Text("未配置自定义 DNS")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                }
                ForEach(plain.indices, id: \.self) { i in
                    HStack(spacing: 8) {
                        TextField("", text: Binding(
                            get: { i < plain.count ? plain[i] : "" },
                            set: { if i < plain.count { plain[i] = $0 } }),
                            prompt: Text("223.5.5.5"))
                            .labelsHidden()
                        Button {
                            if i < plain.count { plain.remove(at: i) }
                        } label: {
                            Image(systemName: "minus.circle.fill").foregroundStyle(.red)
                        }
                        .buttonStyle(.plain)
                    }
                }
                HStack(spacing: 8) {
                    TextField("", text: $newPlain, prompt: Text("增加自定义 DNS…"))
                        .labelsHidden()
                        .onSubmit { add(&plain, newPlain); newPlain = "" }
                    Button("增加") {
                        add(&plain, newPlain); newPlain = ""
                    }
                    .disabled(newPlain.trimmingCharacters(in: .whitespaces).isEmpty)
                }
            } header: {
                Text("自定义 DNS 服务器")
            } footer: {
                Text("明文 DNS（IP 地址），一行一个。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Section {
                if encrypted.isEmpty {
                    Text("未配置加密 DNS")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                }
                ForEach(encrypted.indices, id: \.self) { i in
                    HStack(spacing: 8) {
                        TextField("", text: Binding(
                            get: { i < encrypted.count ? encrypted[i] : "" },
                            set: { if i < encrypted.count { encrypted[i] = $0 } }),
                            prompt: Text("tls://1.1.1.1"))
                            .labelsHidden()
                        Button {
                            if i < encrypted.count { encrypted.remove(at: i) }
                        } label: {
                            Image(systemName: "minus.circle.fill").foregroundStyle(.red)
                        }
                        .buttonStyle(.plain)
                    }
                }
                HStack(spacing: 8) {
                    TextField("", text: $newEncrypted, prompt: Text("增加加密 DNS…"))
                        .labelsHidden()
                        .onSubmit { add(&encrypted, newEncrypted); newEncrypted = "" }
                    Button("增加") {
                        add(&encrypted, newEncrypted); newEncrypted = ""
                    }
                    .disabled(newEncrypted.trimmingCharacters(in: .whitespaces).isEmpty)
                }
            } header: {
                Text("加密 DNS")
            } footer: {
                Text("支持 tls://（DoT）、https://（DoH）、quic://（DoQ）。配置后传统 DNS 只用于连通性测试和解析服务器域名。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Section {
                TextEditor(text: $policyText)
                    .font(.system(size: 11, design: .monospaced))
                    .frame(minHeight: 72)
                    .overlay(RoundedRectangle(cornerRadius: 6)
                        .stroke(Color.secondary.opacity(0.25)))
                Text("一行一条：<域名后缀> <上游>，如 corp.example.com tls://10.0.0.53。多个上游用逗号分隔，最长后缀优先；# 开头忽略。")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            } header: {
                Text("域名分流 DNS")
            } footer: {
                Text("命中的域名只问这里列的上游（不再混用默认列表），适合企业内网域名。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Section {
                if fallback.isEmpty {
                    Text("未配置备用 DNS")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                }
                ForEach(fallback.indices, id: \.self) { i in
                    HStack(spacing: 8) {
                        TextField("", text: Binding(
                            get: { i < fallback.count ? fallback[i] : "" },
                            set: { if i < fallback.count { fallback[i] = $0 } }),
                            prompt: Text("tls://1.1.1.1"))
                            .labelsHidden()
                        Button {
                            if i < fallback.count { fallback.remove(at: i) }
                        } label: {
                            Image(systemName: "minus.circle.fill").foregroundStyle(.red)
                        }
                        .buttonStyle(.plain)
                    }
                }
                HStack(spacing: 8) {
                    TextField("", text: $newFallback, prompt: Text("增加备用 DNS…"))
                        .labelsHidden()
                        .onSubmit { add(&fallback, newFallback); newFallback = "" }
                    Button("增加") {
                        add(&fallback, newFallback); newFallback = ""
                    }
                    .disabled(newFallback.trimmingCharacters(in: .whitespaces).isEmpty)
                }
                Toggle("GEOIP 污染检测（应答里出现非 CN 地址时改用备用 DNS）",
                       isOn: $fallbackGeoIP)
                Text("触发条件（可组合）：上面域名后缀命中、应答 IP 落在下面 CIDR、或 GEOIP 检测到非 CN。")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
                TextEditor(text: $fallbackDomainsText)
                    .font(.system(size: 11, design: .monospaced))
                    .frame(minHeight: 44)
                    .overlay(RoundedRectangle(cornerRadius: 6)
                        .stroke(Color.secondary.opacity(0.25)))
                Text("触发备用 DNS 的域名后缀，一行一个（可空）")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
                TextEditor(text: $fallbackCIDRsText)
                    .font(.system(size: 11, design: .monospaced))
                    .frame(minHeight: 44)
                    .overlay(RoundedRectangle(cornerRadius: 6)
                        .stroke(Color.secondary.opacity(0.25)))
                Text("触发备用 DNS 的 IP 网段，一行一个，如 203.0.113.0/24（可空）")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            } header: {
                Text("备用 DNS / 污染过滤")
            } footer: {
                Text("主上游的应答疑似被污染时才请求备用 DNS；备用 DNS 全部失败时会保留主应答。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Section {
                LabeledContent("查询超时") {
                    HStack(spacing: 6) {
                        TextField("", text: $deadline, prompt: Text("2.0"))
                            .labelsHidden()
                            .frame(width: 70)
                            .multilineTextAlignment(.trailing)
                        Text("秒").foregroundStyle(.secondary)
                    }
                }
                LabeledContent("上游冷却") {
                    HStack(spacing: 6) {
                        TextField("", text: $cooldown, prompt: Text("30"))
                            .labelsHidden()
                            .frame(width: 70)
                            .multilineTextAlignment(.trailing)
                        Text("秒").foregroundStyle(.secondary)
                    }
                }
            } header: {
                Text("超时与冷却")
            }

            Section {
                Toggle("加密上游全部失败时回落物理 DNS", isOn: $fallbackPhysical)
            } header: {
                Text("回落")
            } footer: {
                Text("默认关闭。开启后只有所有加密上游都不可用时才使用系统/物理 DNS。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .navigationTitle(hasUnsavedChanges ? "DNS •" : "DNS")
        .navigationBarBackButtonHidden(true)
        .toolbar {
            ToolbarItem(placement: .navigation) {
                Button {
                    if hasUnsavedChanges { confirmingDiscard = true } else { nav.back() }
                } label: {
                    Image(systemName: "chevron.backward")
                }
                .help("返回")
            }
            ToolbarItem(placement: .primaryAction) {
                Button {
                    apply()
                } label: {
                    Image(systemName: "checkmark")
                }
                .buttonStyle(.borderedProminent)
                .tint(Color(nsColor: .controlAccentColor))
                .backgroundStyle(.quaternary)
                .help(canApply ? "应用 DNS 设置（⌘S）" : "没有未保存的改动")
                .disabled(!canApply)
                .keyboardShortcut("s", modifiers: .command)
                .opacity(canApply ? 1 : 0.45)
            }
        }
        .onAppear {
            if savedSnapshot.isEmpty {
                savedSnapshot = currentSnapshot
            }
        }
        .confirmationDialog("有未保存的改动", isPresented: $confirmingDiscard) {
            Button("保存并返回") {
                apply()
                nav.back()
            }
            Button("丢弃改动", role: .destructive) { nav.back() }
            Button("取消", role: .cancel) {}
        } message: {
            Text("返回后这些改动会丢失。")
        }
    }

    private func add(_ list: inout [String], _ value: String) {
        let v = value.trimmingCharacters(in: .whitespaces)
        guard !v.isEmpty else { return }
        list.append(v)
    }

    private func apply() {
        let p = plain.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        let e = encrypted.map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        MergedTunnel.shared.setDNSConfig(mode: mode, servers: p, encrypted: e)
        MergedTunnel.shared.setDNSTiming(deadline: Double(deadline) ?? 2,
                                         cooldown: Double(cooldown) ?? 30)
        MergedTunnel.shared.setDNSFallbackPhysical(fallbackPhysical)
        let policy = policyText
            .split(whereSeparator: { $0 == "\n" || $0 == "\r" })
            .map(String.init)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        MergedTunnel.shared.setDNSPolicy(policy)
        let lines = { (text: String) -> [String] in
            text.split(whereSeparator: { $0 == "\n" || $0 == "\r" })
                .map(String.init)
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
        }
        MergedTunnel.shared.setDNSFallback(.init(
            servers: fallback.map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty },
            geoip: fallbackGeoIP,
            cidrs: lines(fallbackCIDRsText),
            domains: lines(fallbackDomainsText)))
        savedSnapshot = currentSnapshot
    }
}
