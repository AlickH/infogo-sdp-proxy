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
                Toggle(isOn: Binding(
                    get: { MergedVPN.shared.proxyTakeover },
                    set: { MergedVPN.shared.setProxyTakeover($0) }
                )) {
                    Text("代理接管优先")
                }
            } header: {
                Text("接管模式")
            } footer: {
                // 多行字符串里每行开头的缩进会被保留，正文中间也不能有
                // 额外的连续空格——那会把一句话拆成左右两列。这里用单行
                // 分段，靠 VStack 控制行距。
                VStack(alignment: .leading, spacing: 6) {
                    Text("让支持系统代理的 App 直接走本地代理，减少一层包转发开销，并使 USER-AGENT 等需要读取请求头的规则生效。")
                    Text("不支持代理的 App 与 UDP 流量仍由隧道接管；个别 App 在代理模式下可能变慢或需要重试。")
                }
                .font(.caption)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            }

            Section {
                LabeledContent("最后更新") {
                    Text(geoIPUpdatedText)
                        .foregroundStyle(.secondary)
                }
                Button(updating ? "正在更新…" : "现在更新…") {
                    updateGeoIP()
                }
                .disabled(updating || !hasGeoIPCredentials)
                if !hasGeoIPCredentials {
                    Text("需要 Account ID 与 License Key（MaxMind 免费账号）")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                if let err = geoIPError {
                    Text(err).font(.caption).foregroundStyle(.red)
                }
            } header: {
                Text("GeoIP 数据库")
            } footer: {
                Text("使用由 MaxMind 创建的 GeoLite2 数据库。它提供全球国家与 ASN 数据，用于 GEOIP 规则和请求记录里的地区显示。")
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

    // MARK: - GeoIP 数据库

    @State private var updating = false
    @State private var geoIPError: String?

    private var geoIPStored: Bool {
        guard let dir = GeoIPUpdater.directory else { return false }
        return FileManager.default.fileExists(
            atPath: dir.appendingPathComponent("GeoLite2-Country.mmdb").path)
    }

    private var hasGeoIPCredentials: Bool { true }

    private var geoIPUpdatedText: String {
        guard let dir = GeoIPUpdater.directory else { return "未下载" }
        let path = dir.appendingPathComponent("GeoLite2-Country.mmdb").path
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: path),
              let date = attrs[.modificationDate] as? Date else { return "未下载" }
        let f = DateFormatter()
        f.dateFormat = "yyyy/MM/dd HH:mm"
        return f.string(from: date)
    }

    private func updateGeoIP() {
        updating = true
        geoIPError = nil
        GeoIPUpdater.update(accountID: GeoIPCredentials.accountID,
                            licenseKey: GeoIPCredentials.licenseKey) { result in
            DispatchQueue.main.async {
                updating = false
                switch result {
                case .success:
                    // 数据库换了要让 NE 重新载入：写一次配置标记。
                    NotificationCenter.default.post(name: .geoIPUpdated, object: nil)
                case .failure(let e):
                    geoIPError = e.localizedDescription
                }
            }
        }
    }

    private var activeName: String {
        store.entries.first { $0.id == store.activeID }?.name ?? "默认配置"
    }
}
