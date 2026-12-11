import SwiftUI

// MARK: - 首页延迟 / 可用性详情（照搬 Mipa 的 Connectivity sheet）
//
// 详情页不是一个「一行一个目标」的列表，而是每个目标一张可选卡片：卡片上
// 直接画采样柱与 min/avg/max（延迟）或状态、地区、耗时（可用性），右上角
// 开关决定它是否出现在首页卡片上，排序由详情页工具栏里的排序页完成。
// 结构与 Mipa 的 OverviewLatencySheet / OverviewAvailabilitySheet 一致。

private let overviewConnectivityMinCardWidth: CGFloat = 200
private let overviewConnectivityCardSpacing: CGFloat = 12
private let overviewConnectivityCoordinateSpace = "overviewConnectivitySheet"
// sheet 固定 480pt、左右各 16pt 内边距、2 列 12pt 间距 → 卡片宽 218pt。
// 高度取宽度的黄金分割（1/1.618 ≈ 0.618），避免卡片看起来偏高。
private let overviewConnectivityCardWidth: CGFloat = (480 - 32 - overviewConnectivityCardSpacing) / 2
private let overviewConnectivityCardHeight: CGFloat = (overviewConnectivityCardWidth / 1.618).rounded()
private let overviewConnectivityColumns = [
    GridItem(.adaptive(minimum: overviewConnectivityMinCardWidth),
             spacing: overviewConnectivityCardSpacing,
             alignment: .top),
]

func overviewRegionFlag(_ regionCode: String?) -> String {
    guard let regionCode else { return "🏳️" }
    let letters = regionCode.uppercased().unicodeScalars
    guard letters.count == 2,
          let first = letters.first,
          let last = letters.last,
          (65...90).contains(first.value),
          (65...90).contains(last.value),
          let firstFlag = UnicodeScalar(0x1F1E6 + first.value - 65),
          let lastFlag = UnicodeScalar(0x1F1E6 + last.value - 65) else {
        return "🏳️"
    }
    return String(firstFlag) + String(lastFlag)
}

func overviewAvailabilitySymbol(_ status: OverviewProbeStore.AvailabilityItem.Status) -> String {
    switch status {
    case .available: return "checkmark.seal.fill"
    case .unavailable: return "xmark.seal.fill"
    case .coming: return "clock.badge.exclamationmark.fill"
    case .timeout: return "hourglass.circle.fill"
    case .error: return "exclamationmark.triangle.fill"
    }
}

func overviewAvailabilityLabel(_ status: OverviewProbeStore.AvailabilityItem.Status) -> String {
    switch status {
    case .available: return "可用"
    case .unavailable: return "不可用"
    case .coming: return "即将支持"
    case .timeout: return "超时"
    case .error: return "错误"
    }
}

/// 测试中：与 Mipa 一致，文字后的省略号循环增长。
struct OverviewAvailabilityTestingText: View {
    let font: Font
    let color: Color
    @State private var dotCount = 0

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 0) {
            Text("测试中")
            Text(String(repeating: ".", count: dotCount))
                .frame(width: 18, alignment: .leading)
        }
        .font(font)
        .foregroundStyle(color)
        .lineLimit(1)
        .animation(.smooth(duration: 0.2), value: dotCount)
        .task {
            while !Task.isCancelled {
                try? await Task.sleep(for: .milliseconds(420))
                guard !Task.isCancelled else { return }
                dotCount = (dotCount + 1) % 4
            }
        }
    }
}

private func overviewLatencySampleColor(_ millis: Int) -> Color {
    if millis == 0 || millis >= 800 {
        return Color(red: 1.00, green: 0.62, blue: 0.62)
    }
    if millis >= 400 {
        return Color(red: 1.00, green: 0.85, blue: 0.42)
    }
    return Color(red: 0.62, green: 0.96, blue: 0.72)
}

/// 首页可用性卡片上的状态色（浅色，叠在渐变玻璃上）。
func overviewAvailabilityCardTint(_ status: OverviewProbeStore.AvailabilityItem.Status) -> Color {
    switch status {
    case .available: return Color(red: 0.76, green: 1.0, blue: 0.80)
    case .coming: return Color(red: 1.0, green: 0.88, blue: 0.45)
    case .unavailable, .timeout: return Color.white.opacity(0.70)
    case .error: return Color(red: 1.0, green: 0.62, blue: 0.62)
    }
}

struct OverviewServiceAssetIcon: View {
    let assetName: String
    var size: CGFloat = 16

    var body: some View {
        Image(assetName)
            .resizable()
            .renderingMode(.template)
            .scaledToFit()
            .foregroundStyle(.primary)
            .frame(width: size, height: size)
    }
}

private struct OverviewConnectivityGrid<Content: View>: View {
    @ViewBuilder let content: () -> Content

    var body: some View {
        LazyVGrid(
            columns: [GridItem(.adaptive(minimum: overviewConnectivityMinCardWidth),
                               spacing: overviewConnectivityCardSpacing,
                               alignment: .top)],
            spacing: overviewConnectivityCardSpacing
        ) {
            content()
        }
    }
}

// MARK: 延迟

struct OverviewLatencyDetailSheet: View {
    let probes: OverviewProbeStore
    @Environment(\.dismiss) private var dismiss
    @State private var barTip: OverviewLatencyBarTip?
    @State private var dropTargetID: String?

    var body: some View {
        NavigationStack {
            ScrollView {
                if #available(macOS 27.0, *) {
                    reorderableGrid
                } else {
                    legacyGrid
                }
            }
            .coordinateSpace(name: overviewConnectivityCoordinateSpace)
            .overlay(alignment: .topLeading) {
                if let barTip {
                    OverviewLatencyTooltipView(value: barTip.value)
                        .fixedSize()
                        .position(barTip.position)
                        .allowsHitTesting(false)
                }
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("关闭") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("刷新") { probes.refreshLatencies() }
                }
            }
        }
        .frame(width: 480, height: 460)
        .onExitCommand { dismiss() }
        .onAppear { probes.refreshLatencies() }
    }

    @available(macOS 27.0, *)
    @ViewBuilder
    private var reorderableGrid: some View {
        LazyVGrid(columns: overviewConnectivityColumns,
                  spacing: overviewConnectivityCardSpacing) {
            ForEach(probes.latencyItems) { item in
                card(item)
            }
            .reorderable()
        }
        .reorderContainer(for: OverviewProbeStore.LatencyItem.self) { difference in
            let beforeID: String?
            switch difference.destination.position {
            case .before(let id): beforeID = id
            case .end: beforeID = nil
            }
            probes.reorderLatencies(sources: difference.sources, before: beforeID)
        }
        .padding(16)
    }

    @ViewBuilder
    private var legacyGrid: some View {
        OverviewConnectivityGrid {
            ForEach(probes.latencyItems) { item in
                card(item)
                    .overlay {
                        if dropTargetID == item.id {
                            RoundedRectangle(cornerRadius: OverviewCardStyle.cornerRadius,
                                             style: .continuous)
                                .strokeBorder(Color.accentColor, lineWidth: 3)
                        }
                    }
                    .draggable(item.id)
                    .dropDestination(for: String.self) { ids, _ in
                        defer { dropTargetID = nil }
                        guard let dragged = ids.first else { return false }
                        probes.moveLatency(dragged, before: item.id)
                        return true
                    } isTargeted: { targeted in
                        if targeted {
                            dropTargetID = item.id
                        } else if dropTargetID == item.id {
                            dropTargetID = nil
                        }
                    }
            }
        }
        .padding(16)
    }

    private func card(_ item: OverviewProbeStore.LatencyItem) -> some View {
        OverviewLatencyTargetCard(
            item: item,
            isSelected: probes.selectedLatencyIDs.contains(item.id),
            onToggle: { probes.setLatencySelected(item.id, selected: $0) },
            onHoverBar: { barIndex, value, frame in
                let tipID = "\(item.id)-\(barIndex)"
                withAnimation(.easeInOut(duration: 0.12)) {
                    if let value, let frame {
                        barTip = OverviewLatencyBarTip(
                            id: tipID,
                            value: value,
                            position: CGPoint(x: frame.midX, y: max(20, frame.minY - 12))
                        )
                    } else if barTip?.id == tipID {
                        barTip = nil
                    }
                }
            }
        )
    }
}

private struct OverviewLatencyBarTip {
    let id: String
    let value: Int
    let position: CGPoint
}

private struct OverviewLatencyTargetCard: View {
    let item: OverviewProbeStore.LatencyItem
    let isSelected: Bool
    let onToggle: (Bool) -> Void
    let onHoverBar: (Int, Int?, CGRect?) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .center, spacing: 6) {
                OverviewServiceAssetIcon(assetName: item.assetName, size: 22)
                Text(item.name)
                    .font(.title3.weight(.semibold))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .minimumScaleFactor(0.8)
                Spacer(minLength: 0)
            }
            .padding(.top, 12)
            .padding(.horizontal, 12)
            .padding(.trailing, 44)

            Rectangle()
                .fill(Color.white.opacity(0.20))
                .frame(height: 0.5)
                .padding(.top, 6)

            VStack(alignment: .leading, spacing: 4) {
                OverviewLatencySampleBars(values: item.samples, onHoverBar: onHoverBar)
                    .frame(height: 48)

                HStack(spacing: 0) {
                    OverviewLatencyStat(label: "最低", value: item.statistics?.min)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    OverviewLatencyStat(label: "平均", value: item.statistics?.avg)
                        .frame(maxWidth: .infinity, alignment: .center)
                    OverviewLatencyStat(label: "最高", value: item.statistics?.max)
                        .frame(maxWidth: .infinity, alignment: .trailing)
                    OverviewLatencyStat(label: "成功", value: nil,
                                        valueText: "\(item.samples.filter { $0 > 0 }.count)/\(item.samples.count)")
                        .frame(maxWidth: .infinity, alignment: .trailing)
                }
                .frame(height: 18)
                .monospacedDigit()
            }
            .padding(.top, 10)
            .padding(.horizontal, 12)
            .padding(.bottom, 10)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .bottomLeading)
        }
        .foregroundStyle(.white)
        .environment(\.colorScheme, .dark)
        .frame(maxWidth: .infinity, minHeight: overviewConnectivityCardHeight,
               maxHeight: overviewConnectivityCardHeight, alignment: .topLeading)
        .background {
            OverviewGradientGlassSurface(gradient: .teal)
        }
        .overlay(alignment: .topTrailing) {
            Toggle("", isOn: Binding(get: { isSelected }, set: { onToggle($0) }))
                .labelsHidden()
                .toggleStyle(.switch)
                .controlSize(.mini)
                .padding(.trailing, 10)
                .padding(.top, 10)
        }
        .contentShape(RoundedRectangle(cornerRadius: OverviewCardStyle.cornerRadius,
                                       style: .continuous))
    }
}

private struct OverviewLatencySampleBars: View {
    let values: [Int]
    let onHoverBar: (Int, Int?, CGRect?) -> Void
    private let rounds = 10
    private let barSpacing: CGFloat = 4

    var body: some View {
        let maxValue = max(values.lazy.filter { $0 > 0 }.max() ?? 1, 1)
        HStack(alignment: .bottom, spacing: barSpacing) {
            ForEach(0..<rounds, id: \.self) { index in
                GeometryReader { proxy in
                    let value = value(at: index)
                    let height = barHeight(value, maxValue: maxValue, available: proxy.size.height)
                    RoundedRectangle(cornerRadius: 2, style: .continuous)
                        .fill(barColor(value))
                        .frame(height: height)
                        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .bottom)
                        .contentShape(Rectangle())
                        .onHover { hovering in
                            if hovering, let value {
                                onHoverBar(index, value, proxy.frame(in: .named(overviewConnectivityCoordinateSpace)))
                            } else {
                                onHoverBar(index, nil, nil)
                            }
                        }
                }
            }
        }
        .animation(.easeInOut(duration: 0.25), value: values)
    }

    private func value(at index: Int) -> Int? {
        index < values.count ? values[index] : nil
    }

    private func barHeight(_ value: Int?, maxValue: Int, available: CGFloat) -> CGFloat {
        guard let value else { return 6 }
        guard value > 0 else { return available }
        return max(6, CGFloat(value) / CGFloat(maxValue) * available)
    }

    private func barColor(_ value: Int?) -> Color {
        guard let value else { return .secondary.opacity(0.16) }
        if value == 0 { return overviewLatencySampleColor(value).opacity(0.45) }
        return overviewLatencySampleColor(value)
    }
}

private struct OverviewLatencyStat: View {
    let label: String
    let value: Int?
    var valueText: String? = nil

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 2) {
            Text(label)
                .font(.caption2.weight(.light))
                .foregroundStyle(.white.opacity(0.70))
            if let valueText {
                Text(valueText)
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(.white)
            } else if let value {
                Text("\(value)")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(.white)
                Text("ms")
                    .font(.caption2.weight(.light))
                    .foregroundStyle(.white.opacity(0.70))
            } else {
                Text("--")
                    .font(.footnote.weight(.semibold))
                    .foregroundStyle(.white.opacity(0.55))
            }
        }
    }
}

// MARK: 可用性

struct OverviewAvailabilityDetailSheet: View {
    let probes: OverviewProbeStore
    @Environment(\.dismiss) private var dismiss
    @State private var dropTargetID: String?

    var body: some View {
        NavigationStack {
            ScrollView {
                if #available(macOS 27.0, *) {
                    reorderableGrid
                } else {
                    legacyGrid
                }
            }
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("关闭") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    Button("刷新") { probes.refreshAvailabilities() }
                }
            }
        }
        .frame(width: 480, height: 460)
        .onExitCommand { dismiss() }
        .onAppear { probes.refreshAvailabilities() }
    }

    @available(macOS 27.0, *)
    @ViewBuilder
    private var reorderableGrid: some View {
        LazyVGrid(columns: overviewConnectivityColumns,
                  spacing: overviewConnectivityCardSpacing) {
            ForEach(probes.availabilityItems) { item in
                card(item)
            }
            .reorderable()
        }
        .reorderContainer(for: OverviewProbeStore.AvailabilityItem.self) { difference in
            let beforeID: String?
            switch difference.destination.position {
            case .before(let id): beforeID = id
            case .end: beforeID = nil
            }
            probes.reorderAvailabilities(sources: difference.sources, before: beforeID)
        }
        .padding(16)
    }

    @ViewBuilder
    private var legacyGrid: some View {
        OverviewConnectivityGrid {
            ForEach(probes.availabilityItems) { item in
                card(item)
                    .overlay {
                        if dropTargetID == item.id {
                            RoundedRectangle(cornerRadius: OverviewCardStyle.cornerRadius,
                                             style: .continuous)
                                .strokeBorder(Color.accentColor, lineWidth: 3)
                        }
                    }
                    .draggable(item.id)
                    .dropDestination(for: String.self) { ids, _ in
                        defer { dropTargetID = nil }
                        guard let dragged = ids.first else { return false }
                        probes.moveAvailability(dragged, before: item.id)
                        return true
                    } isTargeted: { targeted in
                        if targeted {
                            dropTargetID = item.id
                        } else if dropTargetID == item.id {
                            dropTargetID = nil
                        }
                    }
            }
        }
        .padding(16)
    }

    private func card(_ item: OverviewProbeStore.AvailabilityItem) -> some View {
        OverviewAvailabilityTargetCard(
            item: item,
            isSelected: probes.selectedAvailabilityIDs.contains(item.id),
            onToggle: { probes.setAvailabilitySelected(item.id, selected: $0) }
        )
    }
}

private struct OverviewAvailabilityTargetCard: View {
    let item: OverviewProbeStore.AvailabilityItem
    let isSelected: Bool
    let onToggle: (Bool) -> Void

    private var tint: Color { overviewAvailabilityCardTint(item.status) }
    private var hasDetail: Bool { item.regionCode != nil || item.ms != nil }

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .center, spacing: 6) {
                OverviewServiceAssetIcon(assetName: item.assetName, size: 22)
                Text(item.name)
                    .font(.title3.weight(.semibold))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                    .minimumScaleFactor(0.8)
                Spacer(minLength: 0)
            }
            .padding(.top, 12)
            .padding(.horizontal, 12)
            .padding(.trailing, 44)

            Rectangle()
                .fill(Color.white.opacity(0.20))
                .frame(height: 0.5)
                .padding(.top, 6)

            ZStack(alignment: .bottomTrailing) {
                HStack(spacing: 8) {
                    Image(systemName: overviewAvailabilitySymbol(item.status))
                        .font(.system(size: 26, weight: .bold))
                        .foregroundStyle(tint)
                    if item.testing {
                        OverviewAvailabilityTestingText(font: .title2.weight(.bold), color: tint)
                    } else {
                        Text(overviewAvailabilityLabel(item.status))
                            .font(.title2.weight(.bold))
                            .foregroundStyle(tint)
                            .lineLimit(1)
                            .minimumScaleFactor(0.65)
                    }
                    Spacer(minLength: 0)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .center)
                .padding(.horizontal, 12)
                .padding(.bottom, hasDetail ? 24 : 12)

                if hasDetail {
                    HStack(alignment: .firstTextBaseline, spacing: 4) {
                        Text(overviewRegionFlag(item.regionCode))
                        if item.ms != nil {
                            Text("·")
                            if let ms = item.ms {
                                Text("\(ms) ms")
                            }
                        }
                    }
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.white.opacity(0.76))
                    .padding(.trailing, 12)
                    .padding(.bottom, 12)
                }
            }
            .padding(.top, 12)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        }
        .foregroundStyle(.white)
        .environment(\.colorScheme, .dark)
        .frame(maxWidth: .infinity, minHeight: overviewConnectivityCardHeight,
               maxHeight: overviewConnectivityCardHeight, alignment: .topLeading)
        .background {
            OverviewGradientGlassSurface(gradient: .rose)
        }
        .overlay(alignment: .topTrailing) {
            Toggle("", isOn: Binding(get: { isSelected }, set: { onToggle($0) }))
                .labelsHidden()
                .toggleStyle(.switch)
                .controlSize(.mini)
                .padding(.trailing, 10)
                .padding(.top, 10)
        }
        .contentShape(RoundedRectangle(cornerRadius: OverviewCardStyle.cornerRadius,
                                       style: .continuous))
    }
}

