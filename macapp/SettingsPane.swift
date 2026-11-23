import SwiftUI
import AppKit

/// 设置页。
///
/// 目前只有「配置列表」——多份配置档案的入口。以后有更多全局项
/// （更新、外观等）也放这里，保持「系统设置」那种一列条目的形态。
struct SettingsPane: View {
    @ObservedObject var model: AppModel
    @ObservedObject var store = ProfileStore.shared
    @ObservedObject var nav: Navigation
    @ObservedObject private var tour = SnapshotTour.shared
    /// MITM 根证书状态。默认按「未生成」显示，出现时再刷新。
    @State private var caStatus: MITMCA.Status = .notGenerated
    @State private var caBusy = false
    @State private var caError: String?
    @State private var mitmEnabled = MITMSettings.isEnabled
    @State private var mitmHosts = MITMSettings.hostnameText
    @State private var mitmCapture = MITMSettings.isCaptureEnabled
    @State private var rewriteText = MITMSettings.rewriteText
    @State private var rewriteError: String?
    @State private var upstreamCAPath = MITMSettings.upstreamCAPath
    @State private var mitmScriptRequest = MITMSettings.scriptRequestText
    @State private var mitmScriptResponse = MITMSettings.scriptResponseText
    @State private var localHTTPPort = String(MergedTunnel.shared.localProxyConfig.httpPort)
    @State private var localSOCKSPort = String(MergedTunnel.shared.localProxyConfig.socksPort)
    @State private var localAllowLAN = MergedTunnel.shared.localProxyConfig.allowLAN
    @State private var localUser = MergedTunnel.shared.localProxyConfig.username
    @State private var localPass = MergedTunnel.shared.localProxyConfig.password
    @State private var localProxyError: String?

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
            } header: {
                Text("配置")
            } footer: {
                Text("每份配置是一套完整的代理、策略组与规则。切换后立即生效。")
            }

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
                .onAppear {
                    caStatus = MITMCA.status()
                    mitmEnabled = MITMSettings.isEnabled
                    mitmHosts = MITMSettings.hostnameText
                    mitmCapture = MITMSettings.isCaptureEnabled
                    rewriteText = MITMSettings.rewriteText
                    upstreamCAPath = MITMSettings.upstreamCAPath
                    mitmScriptRequest = MITMSettings.scriptRequestText
                    mitmScriptResponse = MITMSettings.scriptResponseText
                }
                if let caError {
                    Text(caError)
                        .font(.system(size: 10))
                        .foregroundStyle(.red)
                }
            } header: {
                Text("HTTPS 解密（MITM）")
            } footer: {
                Text("只有装了根证书，配置里 hostname 命中的 HTTPS 才能被解密（抓包、URL 改写、USER-AGENT 规则）。不装不会影响正常上网，MITM 只是不生效。证书由 NE 在启用 MITM 后生成。")
            }

            Section {
                LabeledContent("HTTP 端口") {
                    TextField("11096", text: $localHTTPPort)
                        .frame(width: 72)
                        .multilineTextAlignment(.trailing)
                }
                LabeledContent("SOCKS5 端口") {
                    TextField("11095", text: $localSOCKSPort)
                        .frame(width: 72)
                        .multilineTextAlignment(.trailing)
                }
                Toggle("允许局域网连接", isOn: $localAllowLAN)
                if localAllowLAN {
                    LabeledContent("用户名") {
                        TextField("user", text: $localUser)
                            .frame(width: 150)
                    }
                    LabeledContent("密码") {
                        SecureField("password", text: $localPass)
                            .frame(width: 150)
                    }
                }
                if let localProxyError {
                    Text(localProxyError)
                        .font(.system(size: 10))
                        .foregroundStyle(.red)
                }
                Button("应用本地代理设置") { applyLocalProxy() }
            } header: {
                Text("本地代理")
            } footer: {
                Text("系统代理指向本机 HTTP 端口。允许局域网时必须设置用户名/密码（HTTP Basic / SOCKS5 username-password），否则会退回仅回环。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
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
                            Text("浏览解密的请求、响应头与 body，导出 HAR")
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
                Toggle("启用 HTTPS 解密", isOn: $mitmEnabled)
                VStack(alignment: .leading, spacing: 4) {
                    Text("解密名单")
                        .font(.system(size: 11))
                    TextEditor(text: $mitmHosts)
                        .font(.system(size: 11, design: .monospaced))
                        .frame(minHeight: 80)
                        .overlay(RoundedRectangle(cornerRadius: 6)
                            .stroke(Color.secondary.opacity(0.25)))
                    Text("一行一个：域名、* 通配符、减号前缀表示排除、冒号后缀指定端口。")
                        .font(.system(size: 10))
                        .foregroundStyle(.secondary)
                }
                Toggle("落盘保存请求/响应内容", isOn: $mitmCapture)
                VStack(alignment: .leading, spacing: 4) {
                    Text("上游信任根（PEM 文件路径，可留空）")
                        .font(.system(size: 11))
                    TextField("/path/to/upstream-ca.pem", text: $upstreamCAPath)
                        .font(.system(size: 10, design: .monospaced))
                    Text("上游是自签/内网证书时显式信任它的根；不提供「跳过校验」。")
                        .font(.system(size: 9))
                        .foregroundStyle(.secondary)
                }
                VStack(alignment: .leading, spacing: 4) {
                    Text("改写规则（JSON 数组）")
                        .font(.system(size: 11))
                    TextEditor(text: $rewriteText)
                        .font(.system(size: 10, design: .monospaced))
                        .frame(minHeight: 96)
                        .overlay(RoundedRectangle(cornerRadius: 6)
                            .stroke(Color.secondary.opacity(0.25)))
                    Text(#"[{"type":"url","match":"^https://a\.com/x$","replace":"https://b.com/y","hosts":["a.com"]}]"#)
                        .font(.system(size: 9, design: .monospaced))
                        .foregroundStyle(.secondary)
                    Text(#"删除头：{"type":"header-request","match":"^https://a\.com/","replace":"User-Agent:"}"#)
                        .font(.system(size: 9, design: .monospaced))
                        .foregroundStyle(.secondary)
                    Text(#"替换响应体：{"type":"body-response","match":"^https://a\.com/api$","replace":"inline:{\"ok\":true}"}"#)
                        .font(.system(size: 9, design: .monospaced))
                        .foregroundStyle(.secondary)
                    Text(#"替换请求体：{"type":"body-request","match":"^https://a\.com/upload$","replace":"inline:REPLACED"}"#)
                        .font(.system(size: 9, design: .monospaced))
                        .foregroundStyle(.secondary)
                    if let rewriteError {
                        Text(rewriteError)
                            .font(.system(size: 10))
                            .foregroundStyle(.red)
                    }
                }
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
                    Text(#"function processResponse(ctx) { ctx.status=201; return ctx; }"#)
                        .font(.system(size: 9, design: .monospaced))
                        .foregroundStyle(.secondary)
                    Text("脚本只能改 URL/方法/请求头/状态码/响应头；body 暂不进入脚本。脚本有 8MiB 内存与 100ms/次 CPU 上限。")
                        .font(.system(size: 9))
                        .foregroundStyle(.secondary)
                }
                Button("应用 MITM 设置") { applyMITMSettings() }
            } header: {
                Text("解密范围")
            } footer: {
                Text("只解密名单命中的站点。抓包默认关闭：关闭时只在内存里保留最近请求，不写磁盘。")
            }

            Section {
                Button {
                    nav.push(.dns)
                } label: {
                    HStack(spacing: 12) {
                        Image(systemName: "network")
                            .frame(width: 20)
                            .foregroundStyle(.secondary)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("DNS")
                            Text(dnsSummary)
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
            } header: {
                Text("DNS")
            } footer: {
                Text("自定义上游、加密 DNS、查询超时与回落策略。")
            }

            Section {
                Picker("接管模式", selection: Binding(
                    get: { MergedVPN.shared.takeoverMode },
                    set: { MergedVPN.shared.setTakeoverMode($0) }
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
                    Text(MergedVPN.shared.takeoverMode.explanation)
                    if let caveat = MergedVPN.shared.takeoverMode.caveat {
                        Text(caveat)
                    }
                }
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            }

            Section {
                Button {
                    nav.push(.geoip)
                } label: {
                    HStack(spacing: 12) {
                        Image(systemName: "globe.asia.australia")
                            .frame(width: 20)
                            .foregroundStyle(.secondary)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("GeoIP 数据库")
                            Text(geoIPSummary)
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
            } header: {
                Text("GeoIP 数据库")
            } footer: {
                Text("国家与 ASN 数据，用于 GEOIP 规则和请求记录里的地区显示。可自定义来源。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .formStyle(.grouped)
        // 调试快照：由 SnapshotTour 打开配置列表
        .onReceive(tour.$showProfileList) { want in
            if want { nav.push(.list) }
        }
    }

    /// GeoIP 入口行的副标题：来源 + 更新时间。让不点进去也能看出数据是否新鲜。
    private var geoIPSummary: String {
        let src = GeoIPSource.activeSourceText
        let time = GeoIPUpdater.lastUpdateText()
        return "\(src) · \(time)"
    }

    private func applyLocalProxy() {
        guard let http = Int(localHTTPPort.trimmingCharacters(in: .whitespaces)),
              (1024...65535).contains(http),
              let socks = Int(localSOCKSPort.trimmingCharacters(in: .whitespaces)),
              (1024...65535).contains(socks) else {
            localProxyError = "端口必须是 1024...65535 的整数"
            return
        }
        guard http != socks else {
            localProxyError = "HTTP 与 SOCKS5 端口不能相同"
            return
        }
        let user = localUser.trimmingCharacters(in: .whitespaces)
        if localAllowLAN && user.isEmpty {
            localProxyError = "允许局域网连接时必须设置用户名/密码"
            return
        }
        localProxyError = nil
        MergedTunnel.shared.setLocalProxyConfig(.init(
            httpPort: http, socksPort: socks, allowLAN: localAllowLAN,
            username: user, password: localPass))
    }

    private func applyMITMSettings() {
        // 改写规则是 JSON：语法错了就不下发（否则会出现「配了但没生效」）。
        let parsed = MITMSettings.parseRewrites()
        if let error = parsed.error {
            rewriteError = error
            return
        }
        rewriteError = nil
        MITMSettings.save(enabled: mitmEnabled, hostnameText: mitmHosts,
                          capture: mitmCapture, rewriteText: rewriteText,
                          upstreamCAPath: upstreamCAPath,
                          scriptRequest: mitmScriptRequest,
                          scriptResponse: mitmScriptResponse)
        // 写 ne-config.json：NE 热更新会重建 MITM 运行时，不必重连隧道。
        MergedTunnel.shared.refreshMITMConfig()
        caStatus = MITMCA.status()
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
            DispatchQueue.main.async {
                caError = failure
                caBusy = false
                caStatus = MITMCA.status()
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
            DispatchQueue.main.async {
                caError = failure
                caBusy = false
                caStatus = MITMCA.status()
            }
        }
    }

    private var dnsSummary: String {
        let mode = MergedTunnel.shared.dnsMode
        let count = MergedTunnel.shared.dnsServers.count
            + MergedTunnel.shared.dnsEncryptedServers.count
        switch mode {
        case "system": return "使用系统 DNS"
        case "mixed": return "系统 + 自定义 · \(count) 个"
        default: return count == 0 ? "自定义 DNS" : "自定义 · \(count) 个"
        }
    }

    // MARK: - GeoIP 数据库



    private var activeName: String {
        store.entries.first { $0.id == store.activeID }?.name ?? "默认配置"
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
                        TextField("223.5.5.5", text: Binding(
                            get: { i < plain.count ? plain[i] : "" },
                            set: { if i < plain.count { plain[i] = $0 } }))
                        Button {
                            if i < plain.count { plain.remove(at: i) }
                        } label: {
                            Image(systemName: "minus.circle.fill").foregroundStyle(.red)
                        }
                        .buttonStyle(.plain)
                    }
                }
                HStack(spacing: 8) {
                    TextField("增加自定义 DNS…", text: $newPlain)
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
                        TextField("tls://1.1.1.1", text: Binding(
                            get: { i < encrypted.count ? encrypted[i] : "" },
                            set: { if i < encrypted.count { encrypted[i] = $0 } }))
                        Button {
                            if i < encrypted.count { encrypted.remove(at: i) }
                        } label: {
                            Image(systemName: "minus.circle.fill").foregroundStyle(.red)
                        }
                        .buttonStyle(.plain)
                    }
                }
                HStack(spacing: 8) {
                    TextField("增加加密 DNS…", text: $newEncrypted)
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
                    Text("未配置 fallback DNS")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                }
                ForEach(fallback.indices, id: \.self) { i in
                    HStack(spacing: 8) {
                        TextField("tls://1.1.1.1", text: Binding(
                            get: { i < fallback.count ? fallback[i] : "" },
                            set: { if i < fallback.count { fallback[i] = $0 } }))
                        Button {
                            if i < fallback.count { fallback.remove(at: i) }
                        } label: {
                            Image(systemName: "minus.circle.fill").foregroundStyle(.red)
                        }
                        .buttonStyle(.plain)
                    }
                }
                HStack(spacing: 8) {
                    TextField("增加 fallback DNS…", text: $newFallback)
                        .onSubmit { add(&fallback, newFallback); newFallback = "" }
                    Button("增加") {
                        add(&fallback, newFallback); newFallback = ""
                    }
                    .disabled(newFallback.trimmingCharacters(in: .whitespaces).isEmpty)
                }
                Toggle("GEOIP 污染检测（应答里出现非 CN 地址时改用 fallback）",
                       isOn: $fallbackGeoIP)
                Text("触发条件（可组合）：上面域名后缀命中、应答 IP 落在下面 CIDR、或 GEOIP 检测到非 CN。")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
                TextEditor(text: $fallbackDomainsText)
                    .font(.system(size: 11, design: .monospaced))
                    .frame(minHeight: 44)
                    .overlay(RoundedRectangle(cornerRadius: 6)
                        .stroke(Color.secondary.opacity(0.25)))
                Text("触发 fallback 的域名后缀，一行一个（可空）")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
                TextEditor(text: $fallbackCIDRsText)
                    .font(.system(size: 11, design: .monospaced))
                    .frame(minHeight: 44)
                    .overlay(RoundedRectangle(cornerRadius: 6)
                        .stroke(Color.secondary.opacity(0.25)))
                Text("触发 fallback 的 IP 网段，一行一个，如 203.0.113.0/24（可空）")
                    .font(.system(size: 10))
                    .foregroundStyle(.secondary)
            } header: {
                Text("Fallback / 污染过滤")
            } footer: {
                Text("主上游的应答像被污染时才问 fallback；fallback 全部失败会保留主应答。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Section {
                LabeledContent("查询 deadline") {
                    HStack(spacing: 6) {
                        TextField("2.0", text: $deadline)
                            .frame(width: 70)
                            .multilineTextAlignment(.trailing)
                        Text("秒").foregroundStyle(.secondary)
                    }
                }
                LabeledContent("上游冷却") {
                    HStack(spacing: 6) {
                        TextField("30", text: $cooldown)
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

            Section {
                Button("应用 DNS 设置") { apply() }
                    .disabled(plain.contains { $0.trimmingCharacters(in: .whitespaces).isEmpty }
                              || encrypted.contains { $0.trimmingCharacters(in: .whitespaces).isEmpty })
            }
        }
        .formStyle(.grouped)
        .navigationTitle("DNS")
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
    }
}
