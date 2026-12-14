import SwiftUI
import AppKit
import Combine

/// 抓包页顶部工具栏 Tab。
enum CaptureHubTab: String, CaseIterable, Identifiable {
    case traffic = "流量"
    case packet = "数据包"

    var id: String { rawValue }
}

/// 流量抓包状态码筛选档位（工具栏筛选菜单与 `CapturePane` 共用）。
enum CaptureStatusFilter: String, CaseIterable, Identifiable {
    case all = "全部状态"
    case s2xx = "2xx"
    case s3xx = "3xx"
    case s4xx = "4xx"
    case s5xx = "5xx"
    case error = "错误"

    var id: String { rawValue }
}

/// 抓包页顶部 Tab 状态：抽成独立模型，避免切 Tab 触发外壳 `.toolbar` / `.navigationTitle` 重估，
/// 保持 macOS 26 工具栏 `NSSegmentedControl` 的液态玻璃滑块动画流畅（与请求页一致）。
@MainActor
final class CaptureHubTabModel: ObservableObject {
    @Published var tab: CaptureHubTab = .traffic
}

/// 抓包页工具栏共享搜索与筛选状态（供顶部工具栏 `.searchable` / 筛选菜单与「流量」「数据包」子页共用）。
@MainActor
final class CaptureToolbarFilterModel: ObservableObject {
    static let methodOptions = ["全部方法", "GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]

    @Published var searchText: String = ""
    @Published var fullTextSearch: Bool = false
    @Published var methodFilter: String = "全部方法"
    @Published var statusFilter: CaptureStatusFilter = .all
    @Published var appFilter: String = "全部应用"
    /// 共享的保存过滤器列表（CapturePane 保存时回填）与当前应用项。
    @Published var savedFilters: [SavedCaptureFilter] = []
    @Published var appliedSavedFilter: SavedCaptureFilter?
    /// 由 CapturePane 按当前会话记录回填，供筛选菜单列出可选应用。
    @Published var availableApps: [String] = []

    /// 顶部工具栏「刷新」按钮点击事件，携带目标 Tab，仅当前页响应。
    let refreshRequested = PassthroughSubject<CaptureHubTab, Never>()

    func triggerRefresh(for tab: CaptureHubTab) {
        refreshRequested.send(tab)
    }

    var hasActiveTrafficFilter: Bool {
        methodFilter != "全部方法" || statusFilter != .all || fullTextSearch
            || appFilter != "全部应用" || appliedSavedFilter != nil
    }

    func clearTrafficFilters() {
        methodFilter = "全部方法"
        statusFilter = .all
        fullTextSearch = false
        appFilter = "全部应用"
        appliedSavedFilter = nil
    }
}

/// 抓包主页面外壳：承载「流量」（L7 HTTP/HTTPS MITM 抓包）与「数据包」（L3 原始 IP `.pcap` 抓包）双 Tab，
/// 并将搜索栏与筛选菜单统一托管到系统顶部工具栏（与请求页样式一致）。
struct CaptureHubPane: View {
    @State private var tabModel = CaptureHubTabModel()
    @State private var filterModel = CaptureToolbarFilterModel()
    @State private var searchText = ""
    @State private var searchOpen = false

    var body: some View {
        CaptureHubContentLeaf(tabModel: tabModel, filterModel: filterModel)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .clipped()
            .navigationTitle("抓包")
            .searchable(
                text: $searchText,
                isPresented: $searchOpen,
                placement: .toolbar,
                prompt: "搜索 URL / 方法 / 状态 / 文件名"
            )
            .toolbar {
                ToolbarItem(placement: .principal) {
                    CaptureHubSegmentedControl(model: tabModel)
                }
                if #available(macOS 26.0, *) {
                    ToolbarSpacer(.flexible)
                }
                ToolbarItem(placement: .primaryAction) {
                    CaptureRefreshToolbarLeaf(tabModel: tabModel, filterModel: filterModel)
                }
                ToolbarItem(placement: .primaryAction) {
                    CaptureFilterToolbarLeaf(tabModel: tabModel, filterModel: filterModel)
                }
            }
            .modifier(BreakpointToolbarModifier())
            .onChange(of: searchText) { _, newValue in
                filterModel.searchText = newValue
            }
            .onChange(of: searchOpen) { _, open in
                if !open {
                    searchText = ""
                    filterModel.searchText = ""
                }
            }
            .onDisappear {
                searchText = ""
                searchOpen = false
                filterModel.searchText = ""
            }
            .onAppear {
                filterModel.savedFilters = MITMSettings.savedCaptureFilters
            }
    }
}

private struct CaptureHubContentLeaf: View {
    @ObservedObject var tabModel: CaptureHubTabModel
    let filterModel: CaptureToolbarFilterModel

    var body: some View {
        Group {
            switch tabModel.tab {
            case .traffic:
                CapturePane(embeddedInHub: true, toolbarFilter: filterModel)
            case .packet:
                PacketCapturePane(toolbarFilter: filterModel)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

/// 顶部工具栏刷新按钮：按当前所在 Tab（「流量」或「数据包」）触发对应页面刷新。
private struct CaptureRefreshToolbarLeaf: View {
    @ObservedObject var tabModel: CaptureHubTabModel
    let filterModel: CaptureToolbarFilterModel

    var body: some View {
        Button {
            filterModel.triggerRefresh(for: tabModel.tab)
        } label: {
            Label("刷新", systemImage: "arrow.clockwise")
        }
        .help(tabModel.tab == .traffic ? "刷新流量会话与抓包状态" : "刷新数据包列表与录制状态")
    }
}

/// 顶部工具栏筛选菜单按钮（与 `RequestsFilterToolbarLeaf` 视觉口径一致）。
private struct CaptureFilterToolbarLeaf: View {
    @ObservedObject var tabModel: CaptureHubTabModel
    @ObservedObject var filterModel: CaptureToolbarFilterModel

    private var helpText: String {
        var parts: [String] = []
        if filterModel.methodFilter != "全部方法" {
            parts.append("方法：\(filterModel.methodFilter)")
        }
        if filterModel.statusFilter != .all {
            parts.append("状态：\(filterModel.statusFilter.rawValue)")
        }
        if filterModel.fullTextSearch {
            parts.append("全文检索正文")
        }
        if filterModel.appFilter != "全部应用" {
            parts.append("应用：\(filterModel.appFilter)")
        }
        return parts.isEmpty ? "按方法、状态码或正文筛选抓包记录" : "当前筛选：\(parts.joined(separator: " · "))"
    }

    var body: some View {
        if tabModel.tab == .traffic {
            Menu {
                if filterModel.hasActiveTrafficFilter {
                    Button {
                        filterModel.clearTrafficFilters()
                    } label: {
                        Label("清除筛选", systemImage: "xmark.circle")
                    }
                    Divider()
                }

                Toggle(isOn: $filterModel.fullTextSearch) {
                    Label("全文搜索（含请求/响应头与正文）", systemImage: "doc.text.magnifyingglass")
                }

                Divider()

                Section("HTTP 方法") {
                    ForEach(CaptureToolbarFilterModel.methodOptions, id: \.self) { method in
                        Button {
                            filterModel.methodFilter = method
                        } label: {
                            if filterModel.methodFilter == method {
                                Label(method, systemImage: "checkmark")
                            } else {
                                Text(method)
                            }
                        }
                    }
                }

                Divider()

                Section("状态码") {
                    ForEach(CaptureStatusFilter.allCases) { status in
                        Button {
                            filterModel.statusFilter = status
                        } label: {
                            if filterModel.statusFilter == status {
                                Label(status.rawValue, systemImage: "checkmark")
                            } else {
                                Text(status.rawValue)
                            }
                        }
                    }
                }

                Divider()

                Section("应用来源") {
                    Button {
                        filterModel.appFilter = "全部应用"
                    } label: {
                        if filterModel.appFilter == "全部应用" {
                            Label("全部应用", systemImage: "checkmark")
                        } else {
                            Text("全部应用")
                        }
                    }
                    ForEach(filterModel.availableApps, id: \.self) { app in
                        Button {
                            filterModel.appFilter = app
                        } label: {
                            if filterModel.appFilter == app {
                                Label(app, systemImage: "checkmark")
                            } else {
                                Text(app)
                            }
                        }
                    }
                }

                Divider()

                Section("保存的过滤器") {
                    if filterModel.savedFilters.isEmpty {
                        Text("暂无保存的过滤器（在抓包筛选栏保存）")
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(filterModel.savedFilters) { saved in
                            Button {
                                filterModel.appliedSavedFilter = saved
                            } label: {
                                if filterModel.appliedSavedFilter?.id == saved.id {
                                    Label(saved.name, systemImage: "checkmark")
                                } else {
                                    Text(saved.name)
                                }
                            }
                        }
                        if filterModel.appliedSavedFilter != nil {
                            Button {
                                filterModel.appliedSavedFilter = nil
                            } label: {
                                Text("清除已应用过滤器")
                            }
                        }
                    }
                }
            } label: {
                Label(
                    "筛选",
                    systemImage: filterModel.hasActiveTrafficFilter
                        ? "line.3.horizontal.decrease.circle.fill"
                        : "line.3.horizontal.decrease.circle"
                )
                .foregroundStyle(filterModel.hasActiveTrafficFilter ? Color.accentColor : Color.primary)
            }
            .menuIndicator(.hidden)
            .help(helpText)
            .transaction { $0.animation = nil }
        }
    }
}

/// 顶部工具栏双 Tab 控件（与 `RequestsScopeSegmentedControl` 保持一致的原生 AppKit 外观与动画）。
private struct CaptureHubSegmentedControl: NSViewRepresentable {
    let model: CaptureHubTabModel

    func makeCoordinator() -> Coordinator {
        Coordinator(model: model)
    }

    func makeNSView(context: Context) -> NSSegmentedControl {
        let labels = CaptureHubTab.allCases.map(\.rawValue)
        let control = NSSegmentedControl(
            labels: labels,
            trackingMode: .selectOne,
            target: context.coordinator,
            action: #selector(Coordinator.changed(_:))
        )
        control.segmentStyle = .automatic
        control.selectedSegment = CaptureHubTab.allCases.firstIndex(of: model.tab) ?? 0
        control.setContentHuggingPriority(.required, for: .horizontal)
        control.setContentCompressionResistancePriority(.required, for: .horizontal)
        context.coordinator.bind(control: control, model: model)
        return control
    }

    func updateNSView(_ nsView: NSSegmentedControl, context: Context) {
        context.coordinator.bind(control: nsView, model: model)
    }

    @MainActor
    final class Coordinator: NSObject {
        var model: CaptureHubTabModel
        private weak var control: NSSegmentedControl?
        private var cancellable: AnyCancellable?

        init(model: CaptureHubTabModel) {
            self.model = model
        }

        func bind(control: NSSegmentedControl, model: CaptureHubTabModel) {
            let modelChanged = (self.model !== model)
            let controlChanged = (self.control !== control)
            self.control = control
            guard modelChanged || controlChanged || cancellable == nil else { return }
            self.model = model
            cancellable = model.$tab
                .receive(on: DispatchQueue.main)
                .sink { [weak control] tab in
                    guard let control else { return }
                    let idx = CaptureHubTab.allCases.firstIndex(of: tab) ?? 0
                    if control.selectedSegment != idx {
                        control.selectedSegment = idx
                    }
                }
        }

        @objc func changed(_ sender: NSSegmentedControl) {
            let idx = sender.selectedSegment
            guard idx >= 0, idx < CaptureHubTab.allCases.count else { return }
            let next = CaptureHubTab.allCases[idx]
            guard model.tab != next else { return }
            // 推迟到下一轮 RunLoop 再切换内容区，让 NSSegmentedControl 的液态玻璃滑块动画先起步。
            DispatchQueue.main.async { [weak model] in
                guard let model, model.tab != next else { return }
                model.tab = next
            }
        }
    }
}
