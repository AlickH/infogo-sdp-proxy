import SwiftUI
import FlameShared

/// GeoIP 数据库二级设置页。
///
/// 结构参照 Surge 的「GeoIP 数据库」页：最后更新时间 + 现在更新 +
/// 自定义来源 URL + 自动更新开关。多出来的「当前数据来源」一行是因为
/// 我们支持三种来源（自定义 / MaxMind 官方 / 内置兜底），不写清会让人
/// 分不清 GEOIP 规则到底用的是哪份数据。
struct GeoIPSettingsPage: View {
    let nav: Navigation

    @ObservedObject private var store = ProfileStore.shared
    @State private var updating = false
    @State private var errorText: String?
    @State private var customURL = GeoIPSource.customURL
    @State private var autoUpdate = GeoIPSource.autoUpdate
    @State private var lastUpdated = "读取中…"
    @State private var hasCountryDB = true

    var body: some View {
        Form {
            Section {
                LabeledContent("最后更新") {
                    Text(lastUpdated)
                        .foregroundStyle(statusColor)
                }
                Button(updating ? "正在更新…" : "现在更新…") {
                    runUpdate()
                }
                .disabled(updating)
                if let errorText {
                    Text(errorText)
                        .font(.caption)
                        .foregroundStyle(.red)
                        .fixedSize(horizontal: false, vertical: true)
                }
            } header: {
                Text("GeoIP 数据库")
            } footer: {
                VStack(alignment: .leading, spacing: 6) {
                    Text("使用由 MaxMind 创建的 GeoLite2 数据库。它提供全球国家与 ASN 数据，"
                         + "用于 GEOIP 规则和请求记录里的地区显示。")
                    Text("当前来源：\(GeoIPSource.activeSourceText)")
                }
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            }

            Section {
                TextField("", text: $customURL, prompt: Text("https://geoip.example.com"))
                    .labelsHidden()
                    .onSubmit { saveCustomURL() }
                if !customURL.isEmpty {
                    Button("清除（改用 MaxMind 官方）") {
                        customURL = ""
                        saveCustomURL()
                    }
                }
            } header: {
                Text("自定义 GeoIP 数据库 URL")
            } footer: {
                Text("填 base 地址（如 https://geoip.example.com，会拼成 "
                     + "/GeoLite2-Country.mmdb 与 /GeoLite2-ASN.mmdb，优先取 .gz），"
                     + "或填单个 .mmdb 直链。留空则用 MaxMind 官方 API（需账号凭证）。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Section {
                Toggle("GeoData 模式", isOn: Binding(
                    get: { store.profile.general.geodataMode ?? false },
                    set: { val in
                        guard !store.activeIsSubscription else { return }
                        var profile = store.profile
                        profile.general.geodataMode = val
                        _ = store.replace(text: ProfileCodec.serialize(profile, matching: store.text))
                        MergedVPN.shared.applyConfigLive()
                    }
                ))
                .disabled(store.activeIsSubscription)
            } header: {
                Text("规则库格式")
            } footer: {
                Text("使用 .dat 规则库替代 .mmdb，开启后支持 GeoSite 分类匹配。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }

            Section {
                Toggle("自动更新", isOn: $autoUpdate)
                    .onChange(of: autoUpdate) { _, new in
                        GeoIPSource.autoUpdate = new
                        // 开关归 NE 执行，必须写进共享配置它才看得到。
                        MergedTunnel.shared.syncGeoIPSettings()
                    }
            } header: {
                Text("自动更新")
            } footer: {
                Text("开启后，隧道启动约 1 分钟会检查一次版本；数据库超过 7 天未更新才重新下载。"
                     + "下载失败会保留现有数据，并在上面标红提示。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .formStyle(.grouped)
        // 每次进入页面重新读一次：自动更新可能在后台改过文件。
        .onAppear { refreshState() }
        .onReceive(NotificationCenter.default.publisher(for: .geoIPUpdated)) { _ in
            refreshState()
        }
    }

    // MARK: - 状态

    /// 状态颜色：有数据是次要色，缺失或损坏用红色。
    private var statusColor: Color {
        hasCountryDB ? .secondary : .red
    }

    private func refreshState() {
        customURL = GeoIPSource.customURL
        autoUpdate = GeoIPSource.autoUpdate
        DispatchQueue.global(qos: .utility).async {
            let updated = GeoIPUpdater.lastUpdateText()
            let exists = GeoIPUpdater.countryPathExists()
            DispatchQueue.main.async {
                lastUpdated = updated
                hasCountryDB = exists
            }
        }
    }

    private func saveCustomURL() {
        let trimmed = customURL.trimmingCharacters(in: .whitespaces)
        guard trimmed != GeoIPSource.customURL else { return }
        // 保存前先校验格式：非法地址当场提示，而不是等点了更新才报错。
        if !trimmed.isEmpty, GeoIPUpdater.candidateURLs(
            base: trimmed, edition: "GeoLite2-Country").isEmpty {
            errorText = "URL 格式不可用：需为 base 地址或以 .mmdb/.mmdb.gz 结尾的直链"
            return
        }
        GeoIPSource.customURL = trimmed
        MergedTunnel.shared.syncGeoIPSettings()
        if !ProfileStore.shared.activeIsSubscription {
            var profile = ProfileStore.shared.profile
            profile.general.geoipMaxmindURL = trimmed.isEmpty ? nil : trimmed
            _ = ProfileStore.shared.replace(
                text: ProfileCodec.serialize(profile, matching: ProfileStore.shared.text)
            )
            MergedVPN.shared.applyConfigLive()
        }
        errorText = nil
    }

    private func runUpdate() {
        errorText = nil
        updating = true
        GeoIPUpdater.update { result in
            DispatchQueue.main.async {
                updating = false
                switch result {
                case .success:
                    lastUpdated = GeoIPUpdater.lastUpdateText()
                    // 数据库换了要让 NE 重新载入。
                    NotificationCenter.default.post(name: .geoIPUpdated, object: nil)
                case .failure(let e):
                    errorText = e.localizedDescription
                }
            }
        }
    }
}

// MARK: - GeoIPUpdater 的界面辅助

extension GeoIPUpdater {
    /// 数据库是否就位（用于状态着色）。
    static func countryPathExists() -> Bool {
        guard let p = countryPath() else { return false }
        return FileManager.default.fileExists(atPath: p)
    }

    /// 「最后更新」文案：缺文件说未下载，有文件给时间。
    static func lastUpdateText() -> String {
        guard let p = countryPath(),
              let attrs = try? FileManager.default.attributesOfItem(atPath: p),
              let date = attrs[.modificationDate] as? Date else {
            return "未下载（当前仅能匹配内置 CN 段）"
        }
        var t = time_t(date.timeIntervalSince1970)
        var cal = tm()
        localtime_r(&t, &cal)
        return String(
            format: "%04d/%02d/%02d %02d:%02d",
            cal.tm_year + 1900, cal.tm_mon + 1, cal.tm_mday,
            cal.tm_hour, cal.tm_min
        )
    }
}
