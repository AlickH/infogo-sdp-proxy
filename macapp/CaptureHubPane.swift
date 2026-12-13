import SwiftUI
import AppKit
import Combine

/// 抓包页顶部工具栏 Tab。
enum CaptureHubTab: String, CaseIterable, Identifiable {
    case traffic = "流量"
    case packet = "数据包"

    var id: String { rawValue }
}

/// 抓包页顶部 Tab 状态：抽成独立模型，避免切 Tab 触发外壳 `.toolbar` / `.navigationTitle` 重估，
/// 保持 macOS 26 工具栏 `NSSegmentedControl` 的液态玻璃滑块动画流畅（与请求页一致）。
@MainActor
final class CaptureHubTabModel: ObservableObject {
    @Published var tab: CaptureHubTab = .traffic
}

/// 抓包主页面外壳：承载「流量」（L7 HTTP/HTTPS MITM 抓包）与「数据包」（L3 原始 IP `.pcap` 抓包）双 Tab。
struct CaptureHubPane: View {
    @State private var tabModel = CaptureHubTabModel()

    var body: some View {
        CaptureHubContentLeaf(tabModel: tabModel)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .navigationTitle("抓包")
            .toolbar {
                ToolbarItem(placement: .principal) {
                    CaptureHubSegmentedControl(model: tabModel)
                }
            }
    }
}

private struct CaptureHubContentLeaf: View {
    @ObservedObject var tabModel: CaptureHubTabModel

    var body: some View {
        Group {
            switch tabModel.tab {
            case .traffic:
                CapturePane(embeddedInHub: true)
            case .packet:
                PacketCapturePane()
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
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
