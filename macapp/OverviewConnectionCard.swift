import SwiftUI
import FlameShared

// MARK: - 0. 连接控制（固定首卡，不参与排序与显隐）

struct OverviewConnectionCard: View {
    @ObservedObject var model: AppModel
    @State private var showingProfileEditor = false

    private static let activeTimerCyan = Color(red: 0.35, green: 0.94, blue: 1.0)
    private static let cardGradient = LinearGradient(
        colors: [
            Color(red: 0.11, green: 0.13, blue: 0.17).opacity(0.90),
            Color(red: 0.02, green: 0.02, blue: 0.03).opacity(0.95),
        ],
        startPoint: .top,
        endPoint: .bottom
    )

    var body: some View {
        VStack(spacing: 0) {
            HStack(alignment: .center, spacing: 8) {
                Button {
                    model.setVPNWanted(!model.vpnOn)
                } label: {
                    HStack(alignment: .center, spacing: 8) {
                        OverviewFlamePulseIcon(isActive: model.vpnOn)
                            .equatable()
                            .background(
                                Circle()
                                    .fill(Color.white.opacity(0.14))
                            )
                            .overlay(
                                Circle()
                                    .strokeBorder(Color.white.opacity(0.12), lineWidth: 0.5)
                            )

                        Text(model.vpnOn ? "已启动" : "点击启动")
                            .font(.headline.weight(.bold))
                            .foregroundStyle(.white)
                            .lineLimit(1)
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)

                Spacer(minLength: 4)

                OverviewConnectionDurationLeaf(
                    vpnOn: model.vpnOn,
                    fallbackConnectedDate: model.vpnConnectedDate,
                    color: Self.activeTimerCyan
                )
            }
            .frame(maxWidth: .infinity, minHeight: OverviewCardStyle.headerMinHeight, alignment: .leading)
            .padding(.leading, OverviewCardStyle.headerLeadingPadding)
            .padding(.trailing, OverviewCardStyle.headerTrailingPadding)
            .padding(.top, OverviewCardStyle.headerTopPadding)
            .padding(.bottom, OverviewCardStyle.headerBottomPadding)

            Rectangle()
                .fill(Color.white.opacity(0.20))
                .frame(height: 0.5)

            OverviewRoutingArcSwitcher(
                mode: model.routingMode,
                onSelect: { newMode in
                    withAnimation(.spring(response: 0.38, dampingFraction: 0.78)) {
                        model.setRoutingMode(newMode)
                    }
                }
            )
            .padding(.horizontal, OverviewCardStyle.contentHorizontalPadding)
            .padding(.vertical, 10)

            Rectangle()
                .fill(Color.white.opacity(0.20))
                .frame(height: 0.5)

            HStack(alignment: .center, spacing: 8) {
                OverviewConnectionProfileMenuLeaf(
                    model: model,
                    onEditProfile: { showingProfileEditor = true }
                )

                Spacer(minLength: 8)

                HStack(spacing: 6) {
                    Text("按需连接")
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(.white.opacity(0.82))
                        .lineLimit(1)
                    Toggle("", isOn: Binding(
                        get: { model.vpnOnDemand },
                        set: { model.setVPNonDemand($0) }
                    ))
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .controlSize(.small)
                }
            }
            .frame(minHeight: 20)
            .padding(.horizontal, OverviewCardStyle.contentHorizontalPadding)
            .padding(.top, 12)
            .padding(.bottom, OverviewCardStyle.contentBottomPadding)
        }
        .foregroundStyle(.white)
        .environment(\.colorScheme, .dark)
        .frame(maxWidth: .infinity, alignment: .topLeading)
        .clipShape(RoundedRectangle(cornerRadius: OverviewCardStyle.cornerRadius, style: .continuous))
        .background {
            let shape = RoundedRectangle(cornerRadius: OverviewCardStyle.cornerRadius, style: .continuous)
            shape
                .fill(Self.cardGradient)
                .glassEffect(.clear, in: shape)
                .allowsHitTesting(false)
        }
        .sheet(isPresented: $showingProfileEditor) {
            ProfileEditorSheet(entryID: ProfileStore.shared.activeID, model: model)
        }
    }
}

/// 独立的配置菜单叶：单独观察 ProfileStore，避免配置列表变动牵连顶栏与圆弧重算。
private struct OverviewConnectionProfileMenuLeaf: View {
    @ObservedObject var model: AppModel
    @ObservedObject private var profileStore = ProfileStore.shared
    var onEditProfile: () -> Void

    var body: some View {
        Menu {
            ForEach(profileStore.entries) { entry in
                Button {
                    if ProfileStore.shared.switchTo(entry.id) {
                        model.applyProfileChange()
                    }
                } label: {
                    if entry.id == profileStore.activeID {
                        Label(entry.name, systemImage: "checkmark")
                            .labelStyle(.titleAndIcon)
                    } else {
                        Label {
                            Text(entry.name)
                        } icon: {
                            MenuBlankIcon.image
                        }
                        .labelStyle(.titleAndIcon)
                    }
                }
                .labelStyle(.titleAndIcon)
            }

            if model.routingMode == .global && !model.globalProxyChoices.isEmpty {
                Divider()
                Menu {
                    Picker("全局出口", selection: globalProxyBinding) {
                        Text("自动（\(model.defaultGlobalProxyTarget ?? "无")）")
                            .tag("")
                        ForEach(model.globalProxyChoices, id: \.self) { name in
                            Text(name).tag(name)
                        }
                    }
                    .pickerStyle(.inline)
                } label: {
                    Label("全局出口：\(currentGlobalProxyLabel)", systemImage: "point.3.connected.trianglepath.dotted")
                        .labelStyle(.titleAndIcon)
                }
                .labelStyle(.titleAndIcon)
            }

            Divider()
            Button {
                onEditProfile()
            } label: {
                Label("编辑配置", systemImage: "square.and.pencil")
                    .labelStyle(.titleAndIcon)
            }
            .labelStyle(.titleAndIcon)
        } label: {
            HStack(spacing: 8) {
                Image(systemName: "doc.text")
                    .font(.system(size: 16, weight: .bold))
                    .foregroundStyle(.white)
                HStack(spacing: 4) {
                    Text(activeProfileName)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.white)
                        .lineLimit(1)
                        .truncationMode(.tail)
                    Image(systemName: "chevron.down")
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(.white.opacity(0.72))
                }
            }
            .contentShape(Rectangle())
        }
        .menuStyle(.button)
        .buttonStyle(.plain)
        .menuIndicator(.hidden)
    }

    private var activeProfileName: String {
        profileStore.entries.first { $0.id == profileStore.activeID }?.name ?? "默认配置"
    }

    private var currentGlobalProxyLabel: String {
        let current = globalProxyBinding.wrappedValue
        if current.isEmpty {
            return "自动（\(model.defaultGlobalProxyTarget ?? "无")）"
        }
        return current
    }

    private var globalProxyBinding: Binding<String> {
        let choices = model.globalProxyChoices
        return Binding(
            get: {
                let current = model.globalProxy
                if current.isEmpty { return "" }
                return choices.first { $0.caseInsensitiveCompare(current) == .orderedSame } ?? ""
            },
            set: { model.setGlobalProxy($0) }
        )
    }
}

private struct OverviewRoutingArcSwitcher: View {
    let mode: RoutingMode
    var onSelect: (RoutingMode) -> Void

    private static let modes: [RoutingMode] = [.direct, .rule, .global]

    private var selectedIndex: Int {
        Self.modes.firstIndex(of: mode) ?? 1
    }

    private func color(for mode: RoutingMode) -> Color {
        switch mode {
        case .direct: return .green
        case .rule: return Color(red: 0.32, green: 0.88, blue: 1.0)
        case .global: return .orange
        }
    }

    var body: some View {
        let activeColor = color(for: mode)

        GeometryReader { geo in
            let width = geo.size.width
            let height = max(geo.size.height, 1)
            let trackLineWidth: CGFloat = 12
            let activeLineWidth: CGFloat = 12.5
            let horizontalInset: CGFloat = 14
            let halfChord = max(width / 2 - horizontalInset, 24)
            let arcTopY: CGFloat = 26
            let maxSagitta = max(height - arcTopY - 10, 26)
            let sagitta = min(max(halfChord * 0.36, 30), maxSagitta)
            let radius = (halfChord * halfChord + sagitta * sagitta) / (2 * sagitta)
            let halfAngleDeg = asin(min(max(Double(halfChord / radius), 0), 1)) * 180.0 / .pi
            let trackStartDeg = -90.0 - halfAngleDeg
            let trackEndDeg = -90.0 + halfAngleDeg
            let segmentSpanDeg = (trackEndDeg - trackStartDeg) / 3.0
            let activeStartDeg = trackStartDeg + Double(selectedIndex) * segmentSpanDeg
            let activeEndDeg = activeStartDeg + segmentSpanDeg
            let center = CGPoint(x: width / 2, y: arcTopY + radius)
            let arcBottomY = arcTopY + sagitta

            ZStack {
                OverviewRoutingArcSectorShape(
                    center: center,
                    radius: radius,
                    capRadius: activeLineWidth / 2,
                    apexY: arcBottomY,
                    startDeg: activeStartDeg,
                    endDeg: activeEndDeg
                )
                .fill(
                    LinearGradient(
                        colors: [
                            activeColor.opacity(0.42),
                            activeColor.opacity(0.18),
                            activeColor.opacity(0.04),
                        ],
                        startPoint: UnitPoint(x: 0.5, y: arcTopY / height),
                        endPoint: UnitPoint(x: 0.5, y: arcBottomY / height)
                    )
                )

                OverviewRoutingArcStrokeShape(
                    center: center,
                    radius: radius,
                    startDeg: trackStartDeg,
                    endDeg: trackEndDeg
                )
                .stroke(
                    Color(red: 0.24, green: 0.31, blue: 0.43).opacity(0.85),
                    style: StrokeStyle(lineWidth: trackLineWidth, lineCap: .round)
                )

                OverviewRoutingArcStrokeShape(
                    center: center,
                    radius: radius,
                    startDeg: activeStartDeg,
                    endDeg: activeEndDeg
                )
                .stroke(
                    activeColor,
                    style: StrokeStyle(lineWidth: activeLineWidth, lineCap: .round)
                )
                .shadow(color: activeColor.opacity(0.55), radius: 6, x: 0, y: 0)

                ForEach(Array(Self.modes.enumerated()), id: \.element.id) { index, item in
                    let midDeg = trackStartDeg + (Double(index) + 0.5) * segmentSpanDeg
                    let rad = midDeg * .pi / 180.0
                    let labelRadius = radius + 18
                    let ix = center.x + CGFloat(cos(rad)) * labelRadius
                    let iy = center.y + CGFloat(sin(rad)) * labelRadius
                    let isSelected = item == mode

                    HStack(spacing: 3) {
                        Image(systemName: item.symbol)
                            .font(.system(size: 13.5, weight: .bold))
                        Text(item.title)
                            .font(.system(size: 11.5, weight: isSelected ? .bold : .semibold))
                    }
                    .foregroundStyle(isSelected ? color(for: item) : Color.white.opacity(0.62))
                    .rotationEffect(.degrees(midDeg + 90))
                    .position(x: ix, y: iy)
                    .allowsHitTesting(false)
                }

                HStack(spacing: 0) {
                    ForEach(Self.modes) { item in
                        Button {
                            onSelect(item)
                        } label: {
                            Color.clear
                                .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
            .animation(.spring(response: 0.38, dampingFraction: 0.78), value: mode)
        }
        .frame(height: 90)
    }
}

private struct OverviewRoutingArcSectorShape: Shape {
    let center: CGPoint
    let radius: CGFloat
    let capRadius: CGFloat
    let apexY: CGFloat
    var startDeg: Double
    var endDeg: Double

    var animatableData: AnimatablePair<Double, Double> {
        get { AnimatablePair(startDeg, endDeg) }
        set {
            startDeg = newValue.first
            endDeg = newValue.second
        }
    }

    func path(in rect: CGRect) -> Path {
        var path = Path()
        let apex = CGPoint(x: center.x, y: apexY)
        let startRad = startDeg * .pi / 180.0
        let endRad = endDeg * .pi / 180.0
        let leftCapCenter = CGPoint(
            x: center.x + CGFloat(cos(startRad)) * radius,
            y: center.y + CGFloat(sin(startRad)) * radius
        )
        let rightCapCenter = CGPoint(
            x: center.x + CGFloat(cos(endRad)) * radius,
            y: center.y + CGFloat(sin(endRad)) * radius
        )

        // 从底部顶点 apex 分别求到左右两个圆头圆的外切点（屏幕坐标 +y 向下：左切点逆时针偏移 -α，右切点顺时针偏移 +α）
        let leftTangent = outerTangentPoint(from: apex, toCircleAt: leftCapCenter, radius: capRadius, sign: -1)
        let rightTangent = outerTangentPoint(from: apex, toCircleAt: rightCapCenter, radius: capRadius, sign: 1)

        path.move(to: apex)
        path.addLine(to: leftTangent)
        path.addLine(to: leftCapCenter)
        path.addArc(
            center: center,
            radius: radius,
            startAngle: .degrees(startDeg),
            endAngle: .degrees(endDeg),
            clockwise: false
        )
        path.addLine(to: rightTangent)
        path.closeSubpath()
        return path
    }

    private func outerTangentPoint(
        from apex: CGPoint,
        toCircleAt capCenter: CGPoint,
        radius r: CGFloat,
        sign: Double
    ) -> CGPoint {
        let dx = Double(capCenter.x - apex.x)
        let dy = Double(capCenter.y - apex.y)
        let dist = hypot(dx, dy)
        guard dist > Double(r) + 1e-4, r > 0 else { return capCenter }
        let baseAngle = atan2(dy, dx)
        let offset = asin(min(max(Double(r) / dist, 0), 1))
        let tangentAngle = baseAngle + sign * offset
        let tangentLen = sqrt(max(0, dist * dist - Double(r * r)))
        return CGPoint(
            x: apex.x + CGFloat(cos(tangentAngle) * tangentLen),
            y: apex.y + CGFloat(sin(tangentAngle) * tangentLen)
        )
    }
}

private struct OverviewRoutingArcStrokeShape: Shape {
    let center: CGPoint
    let radius: CGFloat
    var startDeg: Double
    var endDeg: Double

    var animatableData: AnimatablePair<Double, Double> {
        get { AnimatablePair(startDeg, endDeg) }
        set {
            startDeg = newValue.first
            endDeg = newValue.second
        }
    }

    func path(in rect: CGRect) -> Path {
        var path = Path()
        path.addArc(
            center: center,
            radius: radius,
            startAngle: .degrees(startDeg),
            endAngle: .degrees(endDeg),
            clockwise: false
        )
        return path
    }
}

/// 独立的连接时长叶：优先使用 NE 的 `tunnelStartedAt`（与「实时统计」同源），仅在首帧未就绪时回退系统 `connectedDate`。
private struct OverviewConnectionDurationLeaf: View {
    let vpnOn: Bool
    let fallbackConnectedDate: Date?
    let color: Color
    private let traffic = OverviewTrafficStore.shared

    var body: some View {
        if vpnOn, let startDate = traffic.tunnelStartedAt ?? fallbackConnectedDate {
            OverviewDurationText(connectedDate: startDate, color: color)
        } else {
            Text("00:00:00")
                .font(.system(size: 16, weight: .bold))
                .monospacedDigit()
                .foregroundStyle(Color.white.opacity(0.42))
                .lineLimit(1)
        }
    }
}

/// 独立的连接时长叶：用 OverviewNumericText + 1s 定时器，不牵连卡片其他区域重算。
private struct OverviewDurationText: View {
    let connectedDate: Date
    let color: Color
    private let windowVisibility = AppWindowVisibility.shared
    @State private var durationText: String = "00:00:00"

    private struct TaskKey: Equatable {
        let connectedDate: Date
        let isVisible: Bool
    }

    var body: some View {
        OverviewNumericText(
            text: durationText,
            font: .system(size: 16, weight: .bold),
            color: color
        )
        .equatable()
        .onAppear {
            durationText = Self.formattedDuration(from: connectedDate, to: Date())
        }
        .task(id: TaskKey(connectedDate: connectedDate, isVisible: windowVisibility.isVisible)) {
            guard windowVisibility.isVisible else { return }
            while !Task.isCancelled {
                let next = Self.formattedDuration(from: connectedDate, to: Date())
                if next != durationText { durationText = next }
                try? await Task.sleep(for: .seconds(1))
            }
        }
    }

    private static func formattedDuration(from start: Date, to now: Date) -> String {
        let total = max(0, Int(now.timeIntervalSince(start)))
        let hours = total / 3600
        let minutes = (total % 3600) / 60
        let seconds = total % 60
        return String(format: "%02d:%02d:%02d", hours, minutes, seconds)
    }
}

