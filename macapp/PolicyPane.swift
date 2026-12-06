import SwiftUI
import FlameShared

/// 跨策略组共享的测速与智能统计缓存：所有策略组卡片与详情 sheet 共享同一份叶子节点测速数据，
/// 避免每次打开 sheet 被清空或组间不共享。
@MainActor
final class PolicyLatencyCache: ObservableObject {
    static let shared = PolicyLatencyCache()

    /// 策略名 → 毫秒；-1 表示最近一次探测超时/失败。
    @Published var latencies: [String: Int] = [:]
    @Published var smartStats: [String: MergedTunnel.SmartNodeStat] = [:]
    @Published var probingGroups: Set<String> = []
    @Published var isProbingAll = false

    private var probeAllPollTimer: Timer?

    private init() {}

    func mergeLatencies(_ incoming: [String: Int]) {
        guard !incoming.isEmpty else { return }
        var next = latencies
        var changed = false
        for (k, v) in incoming where next[k] != v {
            next[k] = v
            changed = true
        }
        if next.count > 2000 {
            let validNames = Set(ProfileStore.shared.effective.proxies.map(\.name))
                .union(ProfileStore.shared.effective.proxyGroups.map(\.name))
            for k in next.keys where incoming[k] == nil && !validNames.contains(k) {
                next.removeValue(forKey: k)
                changed = true
            }
        }
        if changed {
            latencies = next
        }
    }

    func refresh(includeSmart: Bool = true) {
        MergedTunnel.probeLatencies(measure: false) { [weak self] result in
            Task { @MainActor in
                self?.mergeLatencies(result)
            }
        }
        if includeSmart {
            MergedTunnel.fetchSmartStats { [weak self] stats in
                Task { @MainActor in
                    guard let self, self.smartStats != stats else { return }
                    self.smartStats = stats
                }
            }
        }
    }

    func probeGroup(_ group: Profile.ProxyGroup) {
        guard !probingGroups.contains(group.name) else { return }
        let groupsByKey = PolicyGroupResolver.groupsDictionary(from: ProfileStore.shared.effective.proxyGroups)
        let targets = PolicyGroupResolver.probeTargetPolicies(for: group, groupsByKey: groupsByKey)
        probingGroups.insert(group.name)
        MergedTunnel.probeLatencies(measure: true, policies: targets) { result in
            Task { @MainActor in
                PolicyLatencyCache.shared.mergeLatencies(result)
                if group.type.lowercased() == "smart" {
                    PolicyLatencyCache.shared.refresh(includeSmart: true)
                }
                PolicyLatencyCache.shared.probingGroups.remove(group.name)
            }
        }
    }

    func probeAllVisibleGroups() {
        guard !isProbingAll else { return }
        let allGroups = ProfileStore.shared.effective.proxyGroups
        let visibleGroups = allGroups.filter { !$0.hidden }
        guard !visibleGroups.isEmpty else { return }

        let groupsByKey = PolicyGroupResolver.groupsDictionary(from: allGroups)
        var targets: [String] = []
        var seen = Set<String>()
        for group in visibleGroups {
            for target in PolicyGroupResolver.probeTargetPolicies(for: group, groupsByKey: groupsByKey) {
                if seen.insert(target).inserted {
                    targets.append(target)
                }
            }
        }
        guard !targets.isEmpty else { return }

        let groupNames = visibleGroups.map(\.name)
        let hasSmart = visibleGroups.contains { $0.type.lowercased() == "smart" }
        isProbingAll = true
        for name in groupNames { probingGroups.insert(name) }

        probeAllPollTimer?.invalidate()
        probeAllPollTimer = Timer.scheduledTimer(withTimeInterval: 0.5, repeats: true) { _ in
            MergedTunnel.probeLatencies(measure: false) { partial in
                Task { @MainActor in
                    PolicyLatencyCache.shared.mergeLatencies(partial)
                }
            }
        }
        MergedTunnel.probeLatencies(measure: true, policies: targets) { result in
            Task { @MainActor in
                let cache = PolicyLatencyCache.shared
                cache.probeAllPollTimer?.invalidate()
                cache.probeAllPollTimer = nil
                cache.mergeLatencies(result)
                if hasSmart { cache.refresh(includeSmart: true) }
                for name in groupNames { cache.probingGroups.remove(name) }
                cache.isProbingAll = false
            }
        }
    }
}

/// 策略组实际生效成员与叶子节点延迟解析（与 NE 的 `MergedProvider+Policy` 对齐）。
enum PolicyGroupResolver {
    nonisolated(unsafe) private static let sharedDefaults = UserDefaults(suiteName: "KLU8GF65GP.com.alick.flame")

    static func groupsDictionary(from groups: [Profile.ProxyGroup]) -> [String: Profile.ProxyGroup] {
        Dictionary(groups.map { ($0.name.lowercased(), $0) }, uniquingKeysWith: { first, _ in first })
    }

    static func effectiveMember(
        of group: Profile.ProxyGroup,
        groupsByKey: [String: Profile.ProxyGroup],
        latencies: [String: Int],
        smartStats: [String: MergedTunnel.SmartNodeStat],
        visited: Set<String> = []
    ) -> String? {
        if let forced = MergedTunnel.shared.selection(for: group.name), !forced.isEmpty {
            return forced
        }
        let members = group.proxies.filter { !Profile.isInfoNode($0) }
        guard !members.isEmpty else { return nil }
        let nextVisited = visited.union([group.name.lowercased()])

        func leafLatency(_ member: String) -> Int? {
            resolvedLatency(of: member, groupsByKey: groupsByKey, latencies: latencies,
                            smartStats: smartStats, visited: nextVisited)
        }
        func leafName(_ member: String) -> String {
            resolvedLeaf(of: member, groupsByKey: groupsByKey, latencies: latencies,
                         smartStats: smartStats, visited: nextVisited) ?? member
        }
        func isConfirmedHealthy(_ member: String) -> Bool {
            if RejectPolicy.isBuiltinPolicy(member) { return true }
            let leaf = leafName(member)
            if (smartStats[leaf]?.cooldownSec ?? 0) > 0 { return false }
            guard let ms = latencies[leaf] else { return false }
            return ms >= 0
        }
        func isNotFailing(_ member: String) -> Bool {
            if RejectPolicy.isBuiltinPolicy(member) { return true }
            let leaf = leafName(member)
            if (smartStats[leaf]?.cooldownSec ?? 0) > 0 { return false }
            if let ms = latencies[leaf], ms < 0 { return false }
            return true
        }

        switch group.type.lowercased() {
        case "select":
            return members.first
        case "fallback":
            if let confirmed = members.first(where: { isConfirmedHealthy($0) }) { return confirmed }
            if let notFail = members.first(where: { isNotFailing($0) }) { return notFail }
            return members.first
        case "load-balance":
            if let confirmed = members.first(where: { isConfirmedHealthy($0) }) { return confirmed }
            if let notFail = members.first(where: { isNotFailing($0) }) { return notFail }
            return members.first
        case "persistent":
            let persistedKey = "sdp.merged.persistent." + group.name.lowercased()
            if let saved = sharedDefaults?.string(forKey: persistedKey),
               members.contains(saved), isNotFailing(saved) {
                return saved
            }
            if let confirmed = members.first(where: { isConfirmedHealthy($0) }) { return confirmed }
            if let notFail = members.first(where: { isNotFailing($0) }) { return notFail }
            return members.first
        case "smart":
            let healthySmart = members.compactMap { m -> (String, Int)? in
                guard isNotFailing(m) else { return nil }
                let leaf = leafName(m)
                guard let st = smartStats[leaf], st.cooldownSec == 0 else { return nil }
                return (m, st.scoreMs)
            }
            if let best = healthySmart.min(by: { $0.1 < $1.1 })?.0 { return best }
            let byLat = members.compactMap { m -> (String, Int)? in
                guard isNotFailing(m), let ms = leafLatency(m), ms >= 0 else { return nil }
                return (m, ms)
            }
            if let bestLat = byLat.min(by: { $0.1 < $1.1 })?.0 { return bestLat }
            return members.first(where: { isNotFailing($0) }) ?? members.first
        case "url-test":
            let healthy = members.compactMap { m -> (String, Int)? in
                guard isNotFailing(m), let ms = leafLatency(m), ms >= 0 else { return nil }
                return (m, ms)
            }
            if let best = healthy.min(by: { $0.1 < $1.1 })?.0 { return best }
            return members.first(where: { isNotFailing($0) }) ?? members.first
        default:
            return members.first
        }
    }

    static func resolvedLeaf(
        of member: String,
        groupsByKey: [String: Profile.ProxyGroup],
        latencies: [String: Int],
        smartStats: [String: MergedTunnel.SmartNodeStat],
        visited: Set<String> = []
    ) -> String? {
        let key = member.lowercased()
        guard !visited.contains(key), let subGroup = groupsByKey[key] else {
            return nil
        }
        guard let next = effectiveMember(of: subGroup, groupsByKey: groupsByKey,
                                         latencies: latencies, smartStats: smartStats,
                                         visited: visited) else {
            return nil
        }
        return resolvedLeaf(of: next, groupsByKey: groupsByKey,
                            latencies: latencies, smartStats: smartStats,
                            visited: visited.union([key])) ?? next
    }

    static func resolvedLatency(
        of member: String,
        groupsByKey: [String: Profile.ProxyGroup],
        latencies: [String: Int],
        smartStats: [String: MergedTunnel.SmartNodeStat],
        visited: Set<String> = []
    ) -> Int? {
        if let direct = latencies[member] { return direct }
        if let leaf = resolvedLeaf(of: member, groupsByKey: groupsByKey,
                                   latencies: latencies, smartStats: smartStats,
                                   visited: visited) {
            return latencies[leaf]
        }
        return nil
    }

    static func probeTargetPolicies(
        for group: Profile.ProxyGroup,
        groupsByKey: [String: Profile.ProxyGroup]
    ) -> [String] {
        var visited: Set<String> = [group.name.lowercased()]
        var result: [String] = []
        var seenLeaf = Set<String>()

        func collect(_ members: [String]) {
            for m in members where !Profile.isInfoNode(m) {
                if RejectPolicy.isBuiltinPolicy(m) { continue }
                let key = m.lowercased()
                if let sub = groupsByKey[key] {
                    if visited.insert(key).inserted {
                        collect(sub.proxies)
                    }
                } else if seenLeaf.insert(m).inserted {
                    result.append(m)
                }
            }
        }
        collect(group.proxies)
        return result
    }
}

// MARK: - 策略卡片自定义外观（颜色 + 图标）

struct PolicyCardAppearance: Codable, Equatable {
    var colorID: String?
    var icon: String?
}

struct PolicyCardColorOption: Identifiable {
    let id: String
    let swatch: Color
    let gradient: LinearGradient

    static let all: [PolicyCardColorOption] = [
        .init(id: "red", swatch: Color(red: 0.98, green: 0.32, blue: 0.34),
              gradient: pair(0.98, 0.36, 0.36, 0.88, 0.20, 0.24)),
        .init(id: "coral", swatch: Color(red: 0.99, green: 0.46, blue: 0.34),
              gradient: pair(0.99, 0.50, 0.38, 0.91, 0.30, 0.20)),
        .init(id: "orange", swatch: Color(red: 0.98, green: 0.62, blue: 0.24),
              gradient: MetricTileGradient.orange),
        .init(id: "yellow", swatch: Color(red: 0.98, green: 0.78, blue: 0.16),
              gradient: pair(0.98, 0.80, 0.20, 0.88, 0.62, 0.08)),
        .init(id: "green", swatch: Color(red: 0.24, green: 0.78, blue: 0.38),
              gradient: MetricTileGradient.green),
        .init(id: "mint", swatch: Color(red: 0.09, green: 0.78, blue: 0.63),
              gradient: MetricTileGradient.teal),
        .init(id: "cyan", swatch: Color(red: 0.08, green: 0.70, blue: 0.94),
              gradient: pair(0.14, 0.74, 0.96, 0.04, 0.56, 0.84)),
        .init(id: "blue", swatch: Color(red: 0.14, green: 0.52, blue: 0.98),
              gradient: MetricTileGradient.blue),
        .init(id: "indigo", swatch: Color(red: 0.27, green: 0.36, blue: 0.76),
              gradient: pair(0.32, 0.42, 0.82, 0.20, 0.27, 0.68)),
        .init(id: "purple", swatch: Color(red: 0.58, green: 0.31, blue: 0.78),
              gradient: pair(0.62, 0.36, 0.82, 0.46, 0.20, 0.68)),
        .init(id: "lavender", swatch: Color(red: 0.72, green: 0.45, blue: 0.92),
              gradient: pair(0.76, 0.50, 0.94, 0.58, 0.32, 0.80)),
        .init(id: "pink", swatch: Color(red: 0.94, green: 0.46, blue: 0.76),
              gradient: pair(0.95, 0.50, 0.79, 0.82, 0.30, 0.62)),
        .init(id: "slate", swatch: Color(red: 0.48, green: 0.53, blue: 0.59),
              gradient: pair(0.52, 0.57, 0.63, 0.36, 0.41, 0.47)),
        .init(id: "sage", swatch: Color(red: 0.53, green: 0.64, blue: 0.56),
              gradient: pair(0.56, 0.67, 0.59, 0.40, 0.52, 0.44)),
        .init(id: "brown", swatch: Color(red: 0.66, green: 0.52, blue: 0.40),
              gradient: pair(0.70, 0.56, 0.44, 0.54, 0.40, 0.29)),
    ]

    static func find(_ id: String?) -> PolicyCardColorOption? {
        guard let id else { return nil }
        return all.first { $0.id == id }
    }

    private static func pair(_ r1: Double, _ g1: Double, _ b1: Double,
                             _ r2: Double, _ g2: Double, _ b2: Double) -> LinearGradient {
        LinearGradient(colors: [Color(red: r1, green: g1, blue: b1),
                                Color(red: r2, green: g2, blue: b2)],
                       startPoint: .top, endPoint: .bottom)
    }
}

@MainActor
final class PolicyCardAppearanceStore: ObservableObject {
    static let shared = PolicyCardAppearanceStore()
    private static let storageKey = "sdp.policy.cardAppearance"

    @Published private(set) var items: [String: PolicyCardAppearance] = [:]

    private init() {
        if let data = UserDefaults.standard.data(forKey: Self.storageKey),
           let decoded = try? JSONDecoder().decode([String: PolicyCardAppearance].self, from: data) {
            items = decoded
        }
    }

    func appearance(for groupName: String) -> PolicyCardAppearance? {
        items[groupName]
    }

    func setColor(_ colorID: String?, for groupName: String) {
        var entry = items[groupName] ?? PolicyCardAppearance()
        entry.colorID = colorID
        saveEntry(entry, for: groupName)
    }

    func setIcon(_ icon: String?, for groupName: String) {
        var entry = items[groupName] ?? PolicyCardAppearance()
        entry.icon = icon
        saveEntry(entry, for: groupName)
    }

    func reset(for groupName: String) {
        items.removeValue(forKey: groupName)
        persist()
    }

    private func saveEntry(_ entry: PolicyCardAppearance, for groupName: String) {
        if entry.colorID == nil && entry.icon == nil {
            items.removeValue(forKey: groupName)
        } else {
            items[groupName] = entry
        }
        persist()
    }

    private func persist() {
        if let data = try? JSONEncoder().encode(items) {
            UserDefaults.standard.set(data, forKey: Self.storageKey)
        }
    }
}

struct PolicyCardSymbolCategory: Identifiable {
    let id: String
    let title: String
    let symbols: [String]

    static let fallback: [PolicyCardSymbolCategory] = [
        .init(id: "network", title: "NETWORK", symbols: [
            "globe", "globe.asia.australia", "network", "wifi",
            "antenna.radiowaves.left.and.right", "bolt.fill", "sparkles", "shield.lefthalf.filled",
            "lock.shield", "paperplane.fill", "arrow.triangle.branch", "arrow.left.arrow.right",
            "arrow.down.forward.circle", "hand.tap", "dot.radiowaves.left.and.right", "cloud.fill",
        ]),
        .init(id: "maps", title: "MAPS", symbols: [
            "car.fill", "bus.fill", "tram.fill", "bicycle",
            "fuelpump.fill", "binoculars.fill", "map.fill", "figure.walk",
            "location.fill", "mappin.and.ellipse", "arrow.up.and.down.and.arrow.left.and.right", "arrow.triangle.turn.up.right.diamond.fill",
            "arrowshape.turn.up.right.fill", "airplane", "ferry.fill", "signpost.right.fill",
        ]),
        .init(id: "devices", title: "DEVICES", symbols: [
            "laptopcomputer", "desktopcomputer", "display", "iphone",
            "ipad", "applewatch", "airpodspro", "headphones",
            "gamecontroller.fill", "keyboard.fill", "printer.fill", "server.rack",
            "externaldrive.fill", "cpu.fill", "tv.fill", "hifispeaker.fill",
        ]),
        .init(id: "media", title: "MEDIA", symbols: [
            "play.circle.fill", "music.note", "film.fill", "photo.fill",
            "camera.fill", "mic.fill", "video.fill", "sparkles.tv.fill",
            "book.fill", "newspaper.fill", "safari.fill", "envelope.fill",
            "bubble.left.and.bubble.right.fill", "bell.fill", "bookmark.fill", "star.fill",
        ]),
        .init(id: "work", title: "WORK & HOME", symbols: [
            "house.fill", "building.2.fill", "briefcase.fill", "folder.fill",
            "tray.full.fill", "terminal.fill", "chevron.left.forwardslash.chevron.right", "hammer.fill",
            "wrench.and.screwdriver.fill", "gearshape.fill", "creditcard.fill", "cart.fill",
            "bag.fill", "gift.fill", "key.fill", "crown.fill",
        ]),
        .init(id: "nature", title: "NATURE & OBJECTS", symbols: [
            "flame.fill", "drop.fill", "leaf.fill", "pawprint.fill",
            "sun.max.fill", "moon.fill", "snowflake", "tornado",
            "hare.fill", "tortoise.fill", "cup.and.saucer.fill", "fork.knife",
            "lightbulb.fill", "flag.fill", "tag.fill", "heart.fill",
        ]),
    ]
}

@MainActor
final class SFSymbolCatalog: ObservableObject {
    static let shared = SFSymbolCatalog()

    @Published private(set) var categories: [PolicyCardSymbolCategory] = PolicyCardSymbolCategory.fallback
    @Published private(set) var searchKeywords: [String: [String]] = [:]

    private var loaded = false

    private init() {}

    func loadIfNeeded() {
        guard !loaded else { return }
        loaded = true
        Task.detached(priority: .userInitiated) {
            guard let built = Self.loadFromCoreGlyphs() else { return }
            await MainActor.run {
                self.categories = built.categories
                self.searchKeywords = built.keywords
            }
        }
    }

    func unloadIfUnused() {
        guard loaded else { return }
        loaded = false
        categories = PolicyCardSymbolCategory.fallback
        searchKeywords.removeAll()
    }

    nonisolated private static func loadFromCoreGlyphs() -> (categories: [PolicyCardSymbolCategory], keywords: [String: [String]])? {
        let base = "/System/Library/CoreServices/CoreGlyphs.bundle/Contents/Resources"
        guard let catData = try? Data(contentsOf: URL(fileURLWithPath: "\(base)/categories.plist")),
              let rawCats = try? PropertyListSerialization.propertyList(from: catData, format: nil) as? [[String: Any]],
              let orderData = try? Data(contentsOf: URL(fileURLWithPath: "\(base)/symbol_order.plist")),
              let symbolOrder = try? PropertyListSerialization.propertyList(from: orderData, format: nil) as? [String],
              let mapData = try? Data(contentsOf: URL(fileURLWithPath: "\(base)/symbol_categories.plist")),
              let symbolCats = try? PropertyListSerialization.propertyList(from: mapData, format: nil) as? [String: [String]] else {
            return nil
        }

        var keywords: [String: [String]] = [:]
        if let searchData = try? Data(contentsOf: URL(fileURLWithPath: "\(base)/symbol_search.plist")),
           let rawSearch = try? PropertyListSerialization.propertyList(from: searchData, format: nil) as? [String: [String]] {
            keywords.reserveCapacity(rawSearch.count)
            for (sym, words) in rawSearch {
                keywords[sym] = words.map { $0.lowercased() }
            }
        }

        let skipCats: Set<String> = ["all", "whatsnew", "draw", "variable", "multicolor", "restricted"]
        let localeSuffixes: Set<String> = [
            "ar", "hi", "he", "th", "el", "ja", "ko", "zh", "rtl",
            "km", "my", "bn", "gu", "kn", "ml", "mni", "or", "pa",
            "sat", "si", "ta", "te", "bo", "dz"
        ]

        var buckets: [String: [String]] = [:]
        for symbol in symbolOrder {
            if let last = symbol.split(separator: ".").last,
               localeSuffixes.contains(String(last)) {
                continue
            }
            guard let cats = symbolCats[symbol],
                  let primary = cats.first(where: { !skipCats.contains($0) }) else {
                continue
            }
            buckets[primary, default: []].append(symbol)
        }

        let orderedKeys: [String] = {
            var keys = rawCats.compactMap { $0["key"] as? String }.filter { !skipCats.contains($0) }
            if let idx = keys.firstIndex(of: "connectivity") {
                keys.remove(at: idx)
                keys.insert("connectivity", at: 0)
            }
            return keys
        }()

        let titleOverrides: [String: String] = [
            "objectsandtools": "OBJECTS & TOOLS",
            "cameraandphotos": "CAMERA & PHOTOS",
            "privacyandsecurity": "PRIVACY & SECURITY",
            "textformatting": "TEXT FORMATTING",
        ]

        let result: [PolicyCardSymbolCategory] = orderedKeys.compactMap { key in
            guard let list = buckets[key], !list.isEmpty else { return nil }
            let title = titleOverrides[key] ?? key.uppercased()
            return PolicyCardSymbolCategory(id: key, title: title, symbols: list)
        }
        guard !result.isEmpty else { return nil }
        return (result, keywords)
    }
}

private struct PolicyCardCustomizePopover: View {
    let groupName: String
    let defaultIcon: String
    let defaultColorID: String

    @ObservedObject private var appearanceStore = PolicyCardAppearanceStore.shared
    @ObservedObject private var symbolCatalog = SFSymbolCatalog.shared
    @State private var searchText = ""

    private var activeColorID: String {
        appearanceStore.appearance(for: groupName)?.colorID ?? defaultColorID
    }

    private var activeIcon: String {
        appearanceStore.appearance(for: groupName)?.icon ?? defaultIcon
    }

    private var isCustomized: Bool {
        appearanceStore.appearance(for: groupName) != nil
    }

    @State private var filteredCategories: [PolicyCardSymbolCategory] = []

    private func updateFilteredCategories() {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else {
            filteredCategories = symbolCatalog.categories
            return
        }
        filteredCategories = symbolCatalog.categories.compactMap { cat in
            let matched = cat.symbols.filter { symbol in
                if symbol.lowercased().contains(q) { return true }
                return symbolCatalog.searchKeywords[symbol]?.contains(where: { $0.contains(q) }) == true
            }
            guard !matched.isEmpty else { return nil }
            return PolicyCardSymbolCategory(id: cat.id, title: cat.title, symbols: matched)
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            VStack(spacing: 10) {
                LazyVGrid(
                    columns: Array(repeating: GridItem(.fixed(24), spacing: 7), count: 10),
                    spacing: 8
                ) {
                    ForEach(PolicyCardColorOption.all) { option in
                        let selected = activeColorID == option.id
                        Button {
                            appearanceStore.setColor(option.id, for: groupName)
                        } label: {
                            ZStack {
                                Circle()
                                    .fill(option.swatch)
                                    .frame(width: 22, height: 22)
                                if selected {
                                    Image(systemName: "checkmark")
                                        .font(.system(size: 10.5, weight: .bold))
                                        .foregroundStyle(.white)
                                }
                            }
                        }
                        .buttonStyle(.plain)
                    }
                }

                if isCustomized {
                    HStack {
                        Spacer()
                        Button("恢复默认") {
                            appearanceStore.reset(for: groupName)
                        }
                        .font(.system(size: 11))
                        .buttonStyle(.link)
                    }
                }
            }
            .padding(.horizontal, 14)
            .padding(.top, 14)
            .padding(.bottom, 12)

            Divider()

            HStack(spacing: 6) {
                Image(systemName: "magnifyingglass")
                    .font(.system(size: 12.5))
                    .foregroundStyle(.secondary)
                TextField("Search Symbols", text: $searchText)
                    .textFieldStyle(.plain)
                    .font(.system(size: 13))
                if !searchText.isEmpty {
                    Button {
                        searchText = ""
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
            .background {
                Capsule()
                    .fill(Color(nsColor: .textBackgroundColor))
            }
            .overlay {
                Capsule()
                    .strokeBorder(Color.accentColor.opacity(0.65), lineWidth: 2)
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 10)

            ScrollView {
                LazyVStack(alignment: .leading, spacing: 0) {
                    if filteredCategories.isEmpty {
                        Text("没有匹配的图标")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .frame(maxWidth: .infinity, alignment: .center)
                            .padding(.vertical, 24)
                    } else {
                        ForEach(filteredCategories) { cat in
                            Text(cat.title)
                                .font(.system(size: 11, weight: .medium))
                                .foregroundStyle(.secondary)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(.horizontal, 14)
                                .padding(.vertical, 5)
                                .background(Color.primary.opacity(0.04))

                            LazyVGrid(
                                columns: Array(repeating: GridItem(.flexible(), spacing: 4), count: 8),
                                spacing: 6
                            ) {
                                ForEach(cat.symbols, id: \.self) { symbol in
                                    let selected = activeIcon == symbol
                                    Button {
                                        appearanceStore.setIcon(symbol, for: groupName)
                                    } label: {
                                        Image(systemName: symbol)
                                            .font(.system(size: 16))
                                            .foregroundStyle(selected ? Color.accentColor : Color.primary.opacity(0.78))
                                            .frame(width: 32, height: 32)
                                            .background {
                                                if selected {
                                                    RoundedRectangle(cornerRadius: 7, style: .continuous)
                                                        .fill(Color.accentColor.opacity(0.16))
                                                }
                                            }
                                    }
                                    .buttonStyle(.plain)
                                }
                            }
                            .padding(.horizontal, 12)
                            .padding(.vertical, 8)
                        }
                    }
                }
            }
            .frame(height: 260)
        }
        .frame(width: 332)
        .onAppear {
            symbolCatalog.loadIfNeeded()
            updateFilteredCategories()
        }
        .onChange(of: searchText) { _, _ in
            updateFilteredCategories()
        }
        .onDisappear {
            symbolCatalog.unloadIfUnused()
        }
    }
}

/// 策略页：先列策略组，点进 sheet 再选具体节点。
///
/// 之前每个组把成员直接铺在页面上，组一多就是一大片；而且 select 组的
/// 当前出口混在卡片里，既不好找也不好点。现在一级只显示组卡片 + 当前出口，
/// 点进去选节点，和「代理」页的卡片 → 详情结构一致。
///
/// 卡片造型与代理页同一套（`MetricTileCard`）：当前出口是卡片的主标题，
/// 组类型与成员数在右上角，组名放在底部说明行。
struct PolicyPane: View {
    let model: AppModel
    @ObservedObject var store = ProfileStore.shared
    @ObservedObject private var vpn = MergedVPN.shared

    @State private var editing: Profile.ProxyGroup?
    @State private var customizingGroup: String?
    @State private var foldedSections: Set<String> = []

    private let minimumCardWidth: CGFloat = 210
    private static let syntheticGlobalGroupName = "全局"

    private struct GroupSection: Identifiable {
        let id: String
        let title: String
        let groups: [Profile.ProxyGroup]
    }

    private func isSyntheticGlobal(_ group: Profile.ProxyGroup) -> Bool {
        group.name == Self.syntheticGlobalGroupName
            && !store.effective.proxyGroups.contains { $0.name == Self.syntheticGlobalGroupName }
    }

    private var syntheticGlobalGroup: Profile.ProxyGroup? {
        guard vpn.routingMode == .global else { return nil }
        let choices = model.globalProxyChoices
        guard !choices.isEmpty else { return nil }
        if store.effective.proxyGroups.contains(where: {
            !$0.hidden && ($0.name.caseInsensitiveCompare("GLOBAL") == .orderedSame
                           || $0.name == Self.syntheticGlobalGroupName)
        }) {
            return nil
        }
        return Profile.ProxyGroup(
            name: Self.syntheticGlobalGroupName,
            type: "select",
            proxies: choices,
            icon: "globe"
        )
    }

    private func groupSections(from groups: [Profile.ProxyGroup], globalGroup: Profile.ProxyGroup?) -> [GroupSection] {
        var out: [GroupSection] = []
        if let globalGroup {
            out.append(GroupSection(id: "__global__", title: "全局代理", groups: [globalGroup]))
        }
        guard !groups.isEmpty else { return out }
        var uncategorized: [Profile.ProxyGroup] = []
        var categoryOrder: [String] = []
        var byCategory: [String: [Profile.ProxyGroup]] = [:]
        for g in groups {
            let cat = g.category.trimmingCharacters(in: .whitespacesAndNewlines)
            if cat.isEmpty {
                uncategorized.append(g)
            } else {
                if byCategory[cat] == nil { categoryOrder.append(cat) }
                byCategory[cat, default: []].append(g)
            }
        }
        if categoryOrder.isEmpty {
            out.append(GroupSection(id: "__default__", title: "代理组", groups: groups))
            return out
        }
        if !uncategorized.isEmpty {
            out.append(GroupSection(id: "__default__", title: "代理组", groups: uncategorized))
        }
        for cat in categoryOrder {
            if let members = byCategory[cat] {
                out.append(GroupSection(id: cat, title: cat, groups: members))
            }
        }
        return out
    }

    var body: some View {
        let allGroups = store.effective.proxyGroups
        let groupsByKey = PolicyGroupResolver.groupsDictionary(from: allGroups)
        let visibleGroups = allGroups.filter { !$0.hidden }
        let globalGroup = syntheticGlobalGroup
        let sections = groupSections(from: visibleGroups, globalGroup: globalGroup)
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                if sections.isEmpty {
                    VStack(alignment: .leading, spacing: 12) {
                        TileSectionHeader(title: "代理组", count: 0) {}
                        Text("还没有代理组。在配置文件的 proxy-groups 里定义，或用配置面板导入。")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .padding(.vertical, 8)
                    }
                } else {
                    ForEach(sections) { section in
                        let isFolded = foldedSections.contains(section.id)
                        VStack(alignment: .leading, spacing: 12) {
                            TileSectionHeader(title: section.title, count: section.groups.count) {
                                TileFoldButton(folded: isFolded) {
                                    withAnimation(.easeInOut(duration: 0.2)) {
                                        if isFolded {
                                            foldedSections.remove(section.id)
                                        } else {
                                            foldedSections.insert(section.id)
                                        }
                                    }
                                }
                            }

                            TileFlow(minimumCardWidth: minimumCardWidth, folded: isFolded) {
                                ForEach(section.groups) { group in
                                    PolicyGroupCardLeaf(
                                        group: group,
                                        isGlobal: isSyntheticGlobal(group),
                                        groupsByKey: groupsByKey,
                                        globalProxy: vpn.globalProxy,
                                        effectiveGlobalTarget: model.effectiveGlobalProxyTarget,
                                        customizingGroup: $customizingGroup,
                                        onOpen: { editing = group }
                                    )
                                }
                            }
                        }
                    }
                }
            }
            .padding(.vertical, 16)
            .padding(.horizontal, AppPageLayout.horizontalPadding)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        // 同代理页：玻璃卡片的光晕不能被 ScrollView 边界裁掉。
        .scrollClipDisabled()
        // 调试快照：由 SnapshotTour 指定要打开的策略组
        .onReceive(SnapshotTour.shared.$policyGroup) { want in
            guard let want else { return }
            editing = store.effective.proxyGroups.first { $0.name == want }
        }
        // 调试快照：折叠态
        .onReceive(SnapshotTour.shared.$policyFold) { want in
            guard let want else { return }
            if want {
                foldedSections = Set(sections.map(\.id))
            } else {
                foldedSections.removeAll()
            }
        }
        .sheet(item: $editing) { group in
            let isGlobal = isSyntheticGlobal(group)
            PolicyGroupSheet(
                group: group,
                isGlobalGroup: isGlobal,
                onForce: { member in
                    if isGlobal {
                        model.setGlobalProxy(member)
                    } else {
                        model.setGroupSelection(group.name, member)
                    }
                },
                onClear: {
                    if isGlobal {
                        model.setGlobalProxy("")
                    } else {
                        MergedTunnel.shared.setSelection(group: group.name, member: nil)
                        model.applyProfileChange()
                    }
                },
                onClose: { editing = nil }
            )
        }
        .onAppear {
            refreshStats()
        }
        .onChange(of: editing?.name) { _, newValue in
            if newValue == nil {
                refreshStats()
            }
        }
    }

    private func refreshStats() {
        PolicyLatencyCache.shared.refresh(includeSmart: true)
    }
}

/// 策略组卡片叶视图：把延迟缓存与自定义外观的观察下沉到单卡，
/// 避免测速期间每 0.25s/0.5s 触发整个 `PolicyPane` 分组重算与全页网格重建。
private struct PolicyGroupCardLeaf: View {
    let group: Profile.ProxyGroup
    let isGlobal: Bool
    let groupsByKey: [String: Profile.ProxyGroup]
    let globalProxy: String
    let effectiveGlobalTarget: String?
    @Binding var customizingGroup: String?
    let onOpen: () -> Void

    @ObservedObject private var cache = PolicyLatencyCache.shared
    @ObservedObject private var appearanceStore = PolicyCardAppearanceStore.shared

    var body: some View {
        let exit = currentExit()
        let isProbing = cache.probingGroups.contains(group.name)
        let typeLabel = isGlobal ? "全局模式" : groupTypeTitle(group.type)
        MetricTileCard(
            icon: iconName(),
            gradient: cardGradient(),
            title: group.name,
            topTrailing: {
                if isProbing {
                    ProbingDotsText()
                } else {
                    MetricTileUnitText(text: "\(typeLabel) · \(group.proxies.count)")
                }
            },
            bottomLeading: {
                MetricTileCaptionText(text: exit)
            },
            bottomTrailing: {
                TileDisclosureArrow()
            }
        )
        .contentShape(RoundedRectangle(cornerRadius: AppCornerRadius.tile, style: .continuous))
        .onTapGesture(perform: onOpen)
        .contextMenu {
            Button("打开…", action: onOpen)
            Button(isProbing ? "测速中…" : "测速") { cache.probeGroup(group) }
                .disabled(isProbing)
            Divider()
            Button("自定义…") { customizingGroup = group.name }
        }
        .popover(
            isPresented: Binding(
                get: { customizingGroup == group.name },
                set: { if !$0 && customizingGroup == group.name { customizingGroup = nil } }
            ),
            arrowEdge: .trailing
        ) {
            PolicyCardCustomizePopover(
                groupName: group.name,
                defaultIcon: defaultIcon(),
                defaultColorID: defaultColorID()
            )
        }
    }

    private func groupTypeTitle(_ type: String) -> String {
        switch type.lowercased() {
        case "select": return "手动选择"
        case "url-test": return "自动测速"
        case "fallback": return "故障转移"
        case "smart": return "智能选优"
        case "load-balance": return "负载均衡"
        default: return type.uppercased()
        }
    }

    private func defaultIcon() -> String {
        if !group.icon.isEmpty { return group.icon }
        switch group.type.lowercased() {
        case "select": return "hand.tap"
        case "url-test": return "bolt.fill"
        case "fallback": return "arrow.down.forward.circle"
        case "smart": return "sparkles"
        case "load-balance": return "arrow.left.arrow.right"
        default: return "arrow.triangle.branch"
        }
    }

    private func iconName() -> String {
        if let custom = appearanceStore.appearance(for: group.name)?.icon, !custom.isEmpty {
            return custom
        }
        return defaultIcon()
    }

    private func defaultColorID() -> String {
        if isGlobal { return "orange" }
        switch group.type.lowercased() {
        case "select": return "blue"
        case "url-test": return "green"
        case "fallback": return "orange"
        case "smart": return "mint"
        default: return "blue"
        }
    }

    private func cardGradient() -> LinearGradient {
        if let customID = appearanceStore.appearance(for: group.name)?.colorID,
           let option = PolicyCardColorOption.find(customID) {
            return option.gradient
        }
        if isGlobal { return MetricTileGradient.orange }
        switch group.type.lowercased() {
        case "select": return MetricTileGradient.blue
        case "url-test": return MetricTileGradient.green
        case "fallback": return MetricTileGradient.orange
        case "smart": return MetricTileGradient.teal
        default: return MetricTileGradient.blue
        }
    }

    private func currentExit() -> String {
        if isGlobal {
            guard let target = effectiveGlobalTarget else { return "没有成员" }
            let leaf = PolicyGroupResolver.resolvedLeaf(
                of: target, groupsByKey: groupsByKey,
                latencies: cache.latencies, smartStats: cache.smartStats)
            let label = leaf.map { "\(target) · \($0)" } ?? target
            return globalProxy.isEmpty ? "自动：\(label)" : label
        }
        let isForcedNonSelect = (group.type.lowercased() != "select")
            && !(MergedTunnel.shared.selection(for: group.name) ?? "").isEmpty
        guard let picked = PolicyGroupResolver.effectiveMember(
            of: group, groupsByKey: groupsByKey,
            latencies: cache.latencies, smartStats: cache.smartStats) else {
            return "没有成员"
        }
        let leaf = PolicyGroupResolver.resolvedLeaf(
            of: picked, groupsByKey: groupsByKey,
            latencies: cache.latencies, smartStats: cache.smartStats,
            visited: [group.name.lowercased()])
        let label = leaf.map { "\(picked) · \($0)" } ?? picked
        return isForcedNonSelect ? "强制：\(label)" : label
    }
}

/// 单个策略组的详情：成员卡片网格，select 组的当前项打勾。
struct PolicyGroupSheet: View {
    // 不观察 AppModel：它每秒都在发布状态变化，观测会让整张 154 行的
    // 列表跟着重绘，滚动明显发卡。这里只要两个动作闭包。
    let group: Profile.ProxyGroup
    var isGlobalGroup: Bool = false
    var onForce: (String) -> Void
    var onClear: () -> Void
    var onClose: () -> Void

    @ObservedObject private var cache = PolicyLatencyCache.shared
    @State private var resettingSmart = false
    @State private var probing = false
    @State private var probingPolicies: Set<String> = []
    @State private var pollTimer: Timer?
    /// 缓存当前强制选择：每行都去 MergedTunnel 取锁会让滚动变卡。
    @State private var forced: String
    /// 成员协议类型：建一次表给整张网格用，不能每张卡自己遍历全量节点。
    private let types: [String: String]
    private let subGroupNames: Set<String>
    private let groupsByKey: [String: Profile.ProxyGroup]
    @State private var sortByLatency = false
    @State private var hideUnavailable = false

    init(
        group: Profile.ProxyGroup,
        isGlobalGroup: Bool = false,
        onForce: @escaping (String) -> Void,
        onClear: @escaping () -> Void,
        onClose: @escaping () -> Void
    ) {
        self.group = group
        self.isGlobalGroup = isGlobalGroup
        self.onForce = onForce
        self.onClear = onClear
        self.onClose = onClose
        let initialForced = isGlobalGroup
            ? MergedVPN.shared.globalProxy
            : (MergedTunnel.shared.selection(for: group.name) ?? "")
        _forced = State(initialValue: initialForced)
        let effective = ProfileStore.shared.effective
        var map: [String: String] = [:]
        map.reserveCapacity(effective.proxies.count)
        for p in effective.proxies {
            map[p.name] = p.type
        }
        self.types = map
        self.subGroupNames = Set(effective.proxyGroups.map(\.name))
        self.groupsByKey = PolicyGroupResolver.groupsDictionary(from: effective.proxyGroups)
    }

    private var isSelect: Bool { group.type.lowercased() == "select" }
    private var isSmart: Bool { group.type.lowercased() == "smart" }

    private func memberLatency(_ member: String) -> Int? {
        PolicyGroupResolver.resolvedLatency(
            of: member, groupsByKey: groupsByKey,
            latencies: cache.latencies, smartStats: cache.smartStats,
            visited: [group.name.lowercased()])
    }

    private func memberLeaf(_ member: String) -> String? {
        PolicyGroupResolver.resolvedLeaf(
            of: member, groupsByKey: groupsByKey,
            latencies: cache.latencies, smartStats: cache.smartStats,
            visited: [group.name.lowercased()])
    }

    private func isProbingMember(_ member: String) -> Bool {
        guard probing else { return false }
        if probingPolicies.contains(member) { return true }
        if let leaf = memberLeaf(member), probingPolicies.contains(leaf) { return true }
        return false
    }

    /// 自动组（url-test / fallback / smart / load-balance / persistent）实际会选谁。
    private var autoBest: String? {
        guard !isSelect else { return nil }
        return PolicyGroupResolver.effectiveMember(
            of: group, groupsByKey: groupsByKey,
            latencies: cache.latencies, smartStats: cache.smartStats)
    }

    private var selection: String {
        if !forced.isEmpty { return forced }
        if isGlobalGroup {
            return ProfileStore.shared.effective.defaultGlobalProxyTarget ?? group.proxies.first ?? ""
        }
        return group.proxies.first ?? ""
    }

    private var probeTargetPolicies: [String] {
        PolicyGroupResolver.probeTargetPolicies(for: group, groupsByKey: groupsByKey)
    }

    private func probe() {
        let targets = probeTargetPolicies
        let previousLatencies = Dictionary(
            uniqueKeysWithValues: targets.compactMap { name in
                PolicyLatencyCache.shared.latencies[name].map { (name, $0) }
            }
        )
        probing = true
        probingPolicies = Set(targets)
        // NE 的 probe 消息只会在全部测完后回一次；测速过程中高频轮询 latency 快照，
        // 谁先出结果就把谁从 probingPolicies 移出，让卡片测完一个显示一个。
        final class PollState: @unchecked Sendable {
            var clearedSeen = Set<String>()
        }
        let pollState = PollState()
        pollTimer?.invalidate()
        pollTimer = Timer.scheduledTimer(withTimeInterval: 0.25, repeats: true) { _ in
            MergedTunnel.probeLatencies(measure: false) { partial in
                Task { @MainActor in
                    PolicyLatencyCache.shared.mergeLatencies(partial)
                    for target in targets where probingPolicies.contains(target) {
                        if let newVal = partial[target] {
                            // 新版 NE 会在开测前清掉展示延迟（clearedSeen 命中）；
                            // 尚未重启的旧版 NE 则通过「之前无值或数值变化」提前揭晓。
                            if pollState.clearedSeen.contains(target)
                                || previousLatencies[target] == nil
                                || previousLatencies[target] != newVal {
                                probingPolicies.remove(target)
                            }
                        } else {
                            pollState.clearedSeen.insert(target)
                        }
                    }
                }
            }
        }
        MergedTunnel.probeLatencies(measure: true, policies: targets) { result in
            Task { @MainActor in
                pollTimer?.invalidate()
                pollTimer = nil
                PolicyLatencyCache.shared.mergeLatencies(result)
                if isSmart { loadSmartStats() }
                probingPolicies.removeAll()
                probing = false
            }
        }
    }

    private func loadCached() {
        cache.refresh(includeSmart: isSmart)
    }

    private func loadSmartStats() {
        MergedTunnel.fetchSmartStats { stats in
            Task { @MainActor in
                PolicyLatencyCache.shared.smartStats = stats
            }
        }
    }

    private func resetSmartStats() {
        resettingSmart = true
        MergedTunnel.resetSmartStats { _ in
            resettingSmart = false
            loadSmartStats()
        }
    }

    private func isCurrent(_ member: String, resolvedAutoBest: String?) -> Bool {
        // 强制选择优先于 select 的第一个成员/url-test 的自动最优；
        // 之前非 select 组只比较 autoBest，导致强制选中后勾仍停在自动节点。
        if !forced.isEmpty {
            return isGlobalGroup
                ? member.caseInsensitiveCompare(forced) == .orderedSame
                : member == forced
        }
        return (isSelect && member == selection) || member == resolvedAutoBest
    }

    /// 成员卡：紧凑三列自适应系统亮暗色卡片。
    private func memberCard(_ member: String, resolvedAutoBest: String?, leaf: String?, latency: Int?) -> some View {
        let current = isCurrent(member, resolvedAutoBest: resolvedAutoBest)
        let shape = RoundedRectangle(cornerRadius: 10, style: .continuous)
        return MetricTileCard(
            icon: memberIcon(member),
            gradient: memberGradient(member, selected: current),
            title: member,
            compact: true,
            adaptive: true,
            isSelected: current,
            topTrailing: {
                if isProbingMember(member) {
                    ProbingDotsText(compact: true, adaptive: false)
                } else if let ms = latency {
                    ProxyMetadataTag(
                        text: ms >= 0 ? "\(ms) ms" : "超时",
                        backgroundColor: memberLatencyBadgeTint(ms),
                        monospacedDigits: true,
                        font: .system(size: 9.5, weight: .medium).monospacedDigit()
                    )
                }
            },
            bottomLeading: {
                Text(memberSubtitle(member, leaf: leaf))
                    .font(.system(size: 9.5, weight: .medium))
                    .foregroundStyle(.white.opacity(0.80))
                    .lineLimit(1)
                    .truncationMode(.tail)
            },
            bottomTrailing: {
                if current {
                    Image(systemName: "checkmark.circle.fill")
                        .font(.system(size: 11, weight: .semibold))
                        .foregroundStyle(.white)
                }
            }
        )
        .contentShape(shape)
        .onTapGesture {
            guard isSelect else { return }
            onForce(member)
            forced = member
        }
        .contextMenu {
            if member != selection {
                Button(isGlobalGroup ? "设为全局出口「\(member)」" : "强制使用「\(member)」") {
                    onForce(member)
                    forced = member
                }
            }
            if isGlobalGroup {
                if !forced.isEmpty {
                    Button("恢复自动选择") {
                        onClear()
                        forced = ""
                    }
                }
            } else if !selection.isEmpty {
                Button("取消强制选择") {
                    onClear()
                    forced = ""
                }
            }
        }
    }

    /// 延迟角标底色。成员卡是中间调的灰蓝底，浅红字对比度只有约 1.8:1；
    /// 改成深底＋白字后对比度 ≥ 5:1，慢速/超时也仍然保持红色语义。
    private func memberLatencyBadgeTint(_ ms: Int) -> Color {
        if ms < 0 { return Color(red: 0.62, green: 0.15, blue: 0.16) }
        if ms < 100 { return Color(red: 0.09, green: 0.45, blue: 0.24) }
        if ms < 300 { return Color(red: 0.55, green: 0.36, blue: 0.06) }
        return Color(red: 0.62, green: 0.15, blue: 0.16)
    }

    private func memberIcon(_ member: String) -> String {
        if member.uppercased() == "DIRECT" {
            return "arrow.up.right.circle"
        }
        if let reject = RejectPolicy.parse(member) {
            switch reject {
            case .reject: return "hand.raised"
            case .tinygif: return "photo"
            case .drop: return "xmark.shield"
            case .noDrop: return "hand.raised.slash"
            }
        }
        return subGroupNames.contains(member) ? "arrow.down.circle" : "network"
    }

    private func memberGradient(_ member: String, selected: Bool) -> LinearGradient {
        let kind: ProxyFamily?
        if member.uppercased() == "DIRECT" {
            kind = .vpn
        } else if RejectPolicy.isRejectPolicy(member) {
            kind = .other
        } else {
            if subGroupNames.contains(member) {
                kind = .other
            } else if let type = types[member] {
                kind = ProxyFamily.of(type)
            } else {
                kind = .standard
            }
        }
        switch kind {
        case .standard, .none:
            return selected
                ? LinearGradient(colors: [Color(red: 0.07, green: 0.40, blue: 0.78),
                                          Color(red: 0.02, green: 0.28, blue: 0.68)],
                                 startPoint: .top, endPoint: .bottom)
                : MetricTileGradient.blue
        case .community:
            return selected
                ? LinearGradient(colors: [Color(red: 0.07, green: 0.48, blue: 0.50),
                                          Color(red: 0.02, green: 0.36, blue: 0.40)],
                                 startPoint: .top, endPoint: .bottom)
                : MetricTileGradient.teal
        case .vpn:
            return selected
                ? LinearGradient(colors: [Color(red: 0.14, green: 0.54, blue: 0.26),
                                          Color(red: 0.07, green: 0.42, blue: 0.16)],
                                 startPoint: .top, endPoint: .bottom)
                : MetricTileGradient.green
        case .other:
            return selected
                ? LinearGradient(colors: [Color(red: 0.78, green: 0.42, blue: 0.10),
                                          Color(red: 0.68, green: 0.28, blue: 0.03)],
                                 startPoint: .top, endPoint: .bottom)
                : MetricTileGradient.orange
        }
    }

    private func memberSubtitle(_ member: String, leaf: String?) -> String {
        var parts: [String] = []
        if member.uppercased() == "DIRECT" {
            parts.append("直连")
        } else if let reject = RejectPolicy.parse(member) {
            switch reject {
            case .reject: parts.append("拒绝")
            case .tinygif: parts.append("拒绝 · 1×1 GIF")
            case .drop: parts.append("静默丢弃")
            case .noDrop: parts.append("立即拒绝（不降级）")
            }
        } else {
            if subGroupNames.contains(member) {
                if let leaf {
                    parts.append("代理组 · \(leaf)")
                } else {
                    parts.append("代理组")
                }
            } else if let type = types[member] {
                parts.append(type.uppercased())
            } else {
                parts.append("节点")
            }
        }
        let statKey = leaf ?? member
        if isSmart, let st = cache.smartStats[statKey] {
            if st.cooldownSec > 0 {
                parts.append("冷却 \(st.cooldownSec)s")
            } else if st.samples > 0 {
                let score = displaySmartScore(st.scoreMs)
                parts.append("评分 \(score)")
            }
        }
        return parts.joined(separator: " · ")
    }

    /// 将内部等效延迟成本（scoreMs，越低越好）换算为直观的 0–100 评分（越高越好）。
    private func displaySmartScore(_ scoreMs: Int) -> Int {
        let clamped = max(0, scoreMs)
        let raw = 100.0 / (1.0 + Double(clamped) / 250.0)
        return min(100, max(0, Int(raw.rounded())))
    }

    var body: some View {
        VStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 8) {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text(group.name)
                        .font(.headline)
                        .lineLimit(1)
                    Spacer(minLength: 0)
                    Text("\(isGlobalGroup ? "全局模式" : groupTypeChinese) · \(group.proxies.count) 个成员")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }

                HStack(spacing: 8) {
                    Button {
                        sortByLatency.toggle()
                    } label: {
                        Label("按延迟排序", systemImage: "arrow.up.arrow.down")
                    }
                    .buttonStyle(.bordered)
                    .tint(sortByLatency ? .accentColor : nil)
                    .controlSize(.small)

                    Button {
                        hideUnavailable.toggle()
                    } label: {
                        Label("仅显示可用", systemImage: "line.3.horizontal.decrease.circle")
                    }
                    .buttonStyle(.bordered)
                    .tint(hideUnavailable ? .accentColor : nil)
                    .controlSize(.small)

                    Spacer(minLength: 0)

                    if isSmart {
                        Button {
                            resetSmartStats()
                        } label: {
                            Label(resettingSmart ? "重置中…" : "重置智能统计",
                                  systemImage: "arrow.counterclockwise")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(resettingSmart)
                    }
                }
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)

            Divider()

            // 不要在这里套 GeometryReader：它会撑满可用空间且不按内容定高，
            // ScrollView 因此拿不到内容总高度，表现就是「滚不动」。
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    let resolvedAutoBest = autoBest
                    var leafMap: [String: String?] = [:]
                    var latencyMap: [String: Int] = [:]
                    let _ = {
                        leafMap.reserveCapacity(group.proxies.count)
                        latencyMap.reserveCapacity(group.proxies.count)
                        for m in group.proxies {
                            let leaf = memberLeaf(m)
                            leafMap[m] = leaf
                            if let leaf, let ms = cache.latencies[leaf] {
                                latencyMap[m] = ms
                            } else if let ms = cache.latencies[m] {
                                latencyMap[m] = ms
                            }
                        }
                    }()
                    let visibleMembers: [String] = {
                        var list = group.proxies
                        if hideUnavailable {
                            list = list.filter { member in
                                if isCurrent(member, resolvedAutoBest: resolvedAutoBest) { return true }
                                if RejectPolicy.isBuiltinPolicy(member) { return true }
                                if let ms = latencyMap[member] { return ms >= 0 }
                                return false
                            }
                        }
                        if sortByLatency {
                            list.sort { a, b in
                                let msA = latencyMap[a]
                                let msB = latencyMap[b]
                                let rankA = msA.map { $0 >= 0 ? $0 : Int.max } ?? (Int.max - 1)
                                let rankB = msB.map { $0 >= 0 ? $0 : Int.max } ?? (Int.max - 1)
                                return rankA < rankB
                            }
                        }
                        return list
                    }()
                    LazyVGrid(
                        columns: Array(repeating: GridItem(.flexible(), spacing: 8), count: 3),
                        spacing: 8
                    ) {
                        ForEach(visibleMembers, id: \.self) { member in
                            memberCard(
                                member,
                                resolvedAutoBest: resolvedAutoBest,
                                leaf: leafMap[member] ?? nil,
                                latency: latencyMap[member]
                            )
                        }
                    }

                    Text(isGlobalGroup
                         ? "点一个策略组或节点设为全局出口；右键可恢复自动选择。"
                         : (isSelect
                            ? "点一个成员把它设为该组当前出口；右键可强制或取消强制。"
                            : "\(groupTypeChinese)组默认自动选择出口；右键可强制指定某个节点。"))
                        .font(.footnote)
                        .foregroundColor(.secondary)
                }
                .padding(.vertical, 16)
                .padding(.horizontal, 16)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        }
        .sheetChrome(confirmTitle: probing ? "测速中…" : "测速",
                     onCancel: onClose,
                     cancelTitle: "关闭",
                     onConfirm: { probe() })
        .onAppear {
            loadCached()
        }
        .onDisappear {
            pollTimer?.invalidate()
            pollTimer = nil
        }
        .frame(width: 480, height: 460)
    }

    private var groupTypeChinese: String {
        switch group.type.lowercased() {
        case "select": return "手动选择"
        case "url-test": return "自动测速"
        case "fallback": return "故障转移"
        case "smart": return "智能选优"
        case "load-balance": return "负载均衡"
        default: return group.type.uppercased()
        }
    }
}

private struct ProbingDotsText: View {
    var compact: Bool = false
    var adaptive: Bool = false

    var body: some View {
        TimelineView(.periodic(from: .now, by: 0.35)) { context in
            let step = Int(context.date.timeIntervalSinceReferenceDate / 0.35) % 3 + 1
            let text = String(repeating: ".", count: step)
            if compact {
                Text(text)
                    .font(.system(size: 10, weight: .medium))
                    .foregroundStyle(adaptive ? Color.secondary : Color.white.opacity(0.9))
                    .lineLimit(1)
            } else {
                MetricTileUnitText(text: text)
            }
        }
    }
}
