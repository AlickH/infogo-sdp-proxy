import SwiftUI
import AppKit
import QuartzCore
import Observation
import GlyphixTextFx

// MARK: - 设计令牌
//
// 下面这些**照搬 Mipa**（AppCornerRadius / GlassCardTintPalette / appSolidTag
// / appGlassCardEffect / glassSurfaceCard / OverviewCardSeparator /
// ProxyMetadataTag / ProxyCardGrid）。
//
// 不再是「参照风格自己写一套近似实现」：之前那版按观感估了圆角、间距和颜色，
// 结果每一样都差一点，叠起来就是完全不同的两套视觉。要一致就取同一份数值。

/// 圆角。
///
/// 不用 Mipa 的 28：那是 iOS 上的卡片比例，搬到桌面上、又放在一个 760pt
/// 宽的窗口里，弧度会大得和系统控件对不上。这里取 10 / 8，与 macOS 分组
/// 列表保持一致。
enum AppCornerRadius {
    static let card: CGFloat = 10
    static let nestedCard: CGFloat = 8
    /// 代理 / 策略页的渐变卡片：Shortcuts 那种圆角方块。
    static let tile: CGFloat = 20
}

/// 表格列顺序与显隐的持久化存储（落盘 UserDefaults，避免 `@SceneStorage` 关窗或重启后丢失）。
enum TableCustomizationStorage {
    static func load<Row>(_ type: Row.Type = Row.self, key: String) -> TableColumnCustomization<Row> {
        guard let data = UserDefaults.standard.data(forKey: key),
              let decoded = try? JSONDecoder().decode(TableColumnCustomization<Row>.self, from: data) else {
            return TableColumnCustomization<Row>()
        }
        return decoded
    }

    static func save<Row>(_ customization: TableColumnCustomization<Row>, key: String) {
        guard let data = try? JSONEncoder().encode(customization) else { return }
        UserDefaults.standard.set(data, forKey: key)
    }
}

// MARK: - 分组列表卡片

extension View {
    /// `List` 里的分组卡：同一组的第一行给上圆角、最后一行给下圆角，
    /// 拼起来是一张卡。macOS 没有 grouped 列表样式（`ListStyle.grouped`
    /// 不可用），所以底色、圆角、行内边距自己画。
    func listCard(isFirst: Bool = true, isLast: Bool = true) -> some View {
        self
            .padding(.horizontal, 14)
            .padding(.vertical, 6)
            .background {
                UnevenRoundedRectangle(
                    topLeadingRadius: isFirst ? AppCornerRadius.card : 0,
                    bottomLeadingRadius: isLast ? AppCornerRadius.card : 0,
                    bottomTrailingRadius: isLast ? AppCornerRadius.card : 0,
                    topTrailingRadius: isFirst ? AppCornerRadius.card : 0
                )
                .fill(Color(nsColor: .underPageBackgroundColor))
            }
            .listRowInsets(EdgeInsets(top: 0, leading: 20, bottom: 0, trailing: 20))
            .listRowSeparator(.hidden)
    }
}

/// 卡片强调色。数值与 Mipa 完全一致，别在这里调近似色。
enum GlassCardTintPalette {
    static let networkActivityBlue = color(56.0 / 255.0, 189.0 / 255.0, 248.0 / 255.0)
    static let connectionGreen = color(145.0 / 255.0, 204.0 / 255.0, 117.0 / 255.0)
    static let proxyTrafficOrange = color(255.0 / 255.0, 152.0 / 255.0, 0.0 / 255.0)
    static let networkActivityPink = color(244.0 / 255.0, 114.0 / 255.0, 182.0 / 255.0)
    static let topologySource = color(0x6A / 255.0, 0x6F / 255.0, 0xC5 / 255.0)
    static let topologyRule = color(0xA8 / 255.0, 0xD4 / 255.0, 0xA0 / 255.0)
    static let topologyChain = color(0xFD / 255.0, 0xDB / 255.0, 0x8A / 255.0)
    static let topologyExit = color(0xF2 / 255.0, 0xA0 / 255.0, 0xA0 / 255.0)
    static let blue = color(0.53, 0.72, 0.98)
    static let green = color(0.49, 0.81, 0.58)
    static let orange = color(0.93, 0.74, 0.46)
    static let purple = color(0.98, 0.62, 0.82)
    static let teal = color(0.50, 0.79, 0.86)
    static let indigo = color(0.94, 0.58, 0.75)
    static let pink = color(1.00, 0.63, 0.79)
    static let red = color(1.00, 0.63, 0.63)
    static let gray = color(0.70, 0.72, 0.76)
}

private func color(_ red: Double, _ green: Double, _ blue: Double) -> Color {
    Color(red: red, green: green, blue: blue)
}

// MARK: - 图标色块

/// 仿系统设置的圆角色块图标，侧边栏与规则表共用同一种样式。
///
/// 亮色是基色的轻微渐变块 + 白符号；暗色是系统暗色图标的近黑渐变块
/// （中性灰，不带走色）+ 彩色符号。块的立体感只靠一条顶部亮边和一点投影，
/// 再重就会盖过图标本身。
struct IconTile: View {
    let symbol: String
    let swatch: (hue: Double, saturation: Double, brightness: Double)
    /// 选中行的底色是强调色，暗色样式的深色块和彩色符号在那儿都读不出来，
    /// 所以选中时一律用亮色样式。
    var isSelected = false

    @Environment(\.colorScheme) private var colorScheme

    private static let size: CGFloat = 20
    private static let cornerRadius: CGFloat = 6

    var body: some View {
        Image(systemName: symbol)
            .font(.system(size: 11, weight: .semibold))
            .foregroundStyle(glyph)
            .frame(width: Self.size, height: Self.size)
            .background {
                let shape = RoundedRectangle(cornerRadius: Self.cornerRadius,
                                             style: .continuous)
                shape
                    .fill(LinearGradient(colors: base, startPoint: .top, endPoint: .bottom))
                    .overlay {
                        shape.fill(LinearGradient(
                            colors: [.white.opacity(glossOpacity), .clear],
                            startPoint: .top,
                            endPoint: .bottom
                        ))
                    }
                    .overlay {
                        shape.strokeBorder(
                            LinearGradient(
                                colors: [.white.opacity(rimTop), .white.opacity(rimBottom)],
                                startPoint: .top,
                                endPoint: .bottom
                            ),
                            lineWidth: 0.5
                        )
                    }
                    .shadow(color: .black.opacity(usesDarkStyle ? 0.30 : 0.12),
                            radius: 1, y: 0.6)
            }
    }

    private var usesDarkStyle: Bool {
        colorScheme == .dark && !isSelected
    }

    private var glyph: Color {
        if usesDarkStyle {
            return shade(saturation: swatch.saturation,
                         brightness: min(1, swatch.brightness * 1.10))
        }
        return .white
    }

    /// 亮色是这块基色的轻微渐变；暗色按系统暗色图标用中性近黑渐变。
    private var base: [Color] {
        if usesDarkStyle {
            return [Color(white: 0.13), Color(white: 0.06)]
        }
        return [
            shade(saturation: swatch.saturation * 0.94,
                  brightness: min(1, swatch.brightness * 1.06)),
            shade(saturation: swatch.saturation,
                  brightness: swatch.brightness * 0.92),
        ]
    }

    private var glossOpacity: Double {
        usesDarkStyle ? 0.06 : 0.10
    }

    private var rimTop: Double {
        usesDarkStyle ? 0.16 : 0.32
    }

    private var rimBottom: Double {
        usesDarkStyle ? 0.02 : 0.04
    }

    private func shade(saturation: Double, brightness: Double) -> Color {
        Color(hue: swatch.hue, saturation: saturation, brightness: brightness)
    }
}

// MARK: - 玻璃材质

struct BackgroundAwareGlassTextModifier: ViewModifier {
    @Environment(\.colorScheme) private var colorScheme

    func body(content: Content) -> some View {
        content.environment(\.colorScheme, colorScheme)
    }
}

extension View {
    /// 实心标签：底色是强调色本身，字是白色。
    func appSolidTag(
        tint: Color,
        font: Font = .caption2.weight(.semibold),
        cornerRadius: CGFloat = 6,
        horizontalPadding: CGFloat = 6,
        verticalPadding: CGFloat = 2
    ) -> some View {
        self
            .font(font)
            .foregroundStyle(.white)
            .padding(.horizontal, horizontalPadding)
            .padding(.vertical, verticalPadding)
            .background(tint, in: RoundedRectangle(cornerRadius: cornerRadius, style: .continuous))
    }


    /// 卡片：直接对内容本身调用 `.glassEffect()`。
    ///
    /// 关键在**把玻璃加在内容视图上**，而不是先放一个 `Color.clear` 再给
    /// 它加玻璃当背景。后者玻璃只覆盖那个空视图、不带内容的尺寸与内边距，
    /// 材质的光学层（折射、边缘高光、阴影）拿不到正确的形状与位置，出来
    /// 就是一片平的泛白。
    ///
    /// 描边、高光、阴影都交给材质，这里不再自绘：
    /// - 不画 strokeBorder：玻璃自带边缘高光与描边
    /// - 不画 shadow：WWDC25 说明材质的层会自行改变色调与阴影，且
    ///   `Glass` 没有阴影参数，说明阴影是内部渲染的
    func glassSurfaceCard(cornerRadius: CGFloat = AppCornerRadius.card) -> some View {
        self.glassEffect(.regular, in: .rect(cornerRadius: cornerRadius))
    }
}

// MARK: - 指标卡（代理 / 策略页）

/// 卡片配色：Shortcuts 首页那种整块渐变，上浅下深，白图标白字。
///
/// 只保留有语义的几档。紫、灰不用：紫在这一屏里和蓝分不开，灰看起来像
/// 「不可用」，而这里的颜色只表达分类、不表达状态。
enum MetricTileGradient {
    static let blue = pair(0.16, 0.62, 1.00, 0.04, 0.45, 0.95)
    static let teal = pair(0.16, 0.72, 0.72, 0.05, 0.57, 0.60)
    static let green = pair(0.30, 0.78, 0.42, 0.18, 0.66, 0.30)
    static let orange = pair(1.00, 0.64, 0.22, 0.94, 0.44, 0.08)
    static let coral = pair(0.98, 0.42, 0.42, 0.94, 0.28, 0.33)

    private static func pair(_ r1: Double, _ g1: Double, _ b1: Double,
                             _ r2: Double, _ g2: Double, _ b2: Double) -> LinearGradient {
        LinearGradient(colors: [Color(red: r1, green: g1, blue: b1),
                                Color(red: r2, green: g2, blue: b2)],
                       startPoint: .top, endPoint: .bottom)
    }
}

/// 代理协议分档：Surge 代理类型面板那套「标准 / 社区 / VPN」三分法。
///
/// 同一档的卡片用同一个图标和同一个颜色，所以「代理」区块按这三档拆成
/// 三个子区块——扫一眼就能分出哪些是系统里直接能用的标准代理、哪些是
/// 需要额外协议支持的社区协议、哪些是整机隧道。
enum ProxyFamily: String, CaseIterable, Identifiable {
    case standard
    case community
    case vpn
    case other

    var id: String { rawValue }

    var title: String {
        switch self {
        case .standard: return "标准代理"
        case .community: return "社区代理"
        case .vpn: return "VPN"
        case .other: return "其他"
        }
    }

    var icon: String {
        switch self {
        case .standard: return "globe"
        case .community: return "shield.lefthalf.filled"
        case .vpn: return "lock.shield.fill"
        case .other: return "questionmark.circle"
        }
    }

    var gradient: LinearGradient {
        switch self {
        case .standard: return MetricTileGradient.blue
        case .community: return MetricTileGradient.teal
        case .vpn: return MetricTileGradient.green
        case .other: return MetricTileGradient.orange
        }
    }

    /// Clash 类型名 → 档。订阅里可能出现本机还没实现的类型，落进 `other`
    /// 而不是被过滤掉：卡片照样显示，用户至少知道有这么个节点。
    static func of(_ type: String) -> ProxyFamily {
        switch type.lowercased() {
        case "http", "https", "socks5", "socks5-tls", "ssh", "masque":
            return .standard
        case "ss", "shadowsocks", "ssr", "shadowsocksr", "vmess", "vless", "trojan",
             "anytls", "tuic", "hysteria", "hysteria2", "snell", "sudoku", "mieru",
             "shadowquic", "trusttunnel":
            return .community
        case "wireguard", "wg", "openvpn", "tailscale", "ts", "zerotier", "easytier", "sdp":
            return .vpn
        default:
            return .other
        }
    }
}

/// 代理与策略页共用的小卡片：Shortcuts 风格的渐变色块。
///
/// 左上角白图标、右上角一行淡白小字，底部是白字主标题与说明行。卡片本身
/// 不带交互语义，点击与右键菜单由调用方挂在返回值上。
///
/// 三个槽位都是具名参数：Swift 的多尾随闭包只允许第一个不带标签，写出来
/// 会是「首参无标签、后两个有标签」的混搭，调用处读不出结构。
struct MetricTileCard<TopTrailing: View, BottomLeading: View, BottomTrailing: View>: View {
    let icon: String
    let gradient: LinearGradient
    /// 主标题：节点名 / 组名 / 当前出口。
    let title: String
    let compact: Bool
    let adaptive: Bool
    let isSelected: Bool
    let topTrailing: () -> TopTrailing
    let bottomLeading: () -> BottomLeading
    let bottomTrailing: () -> BottomTrailing

    @Environment(\.colorScheme) private var colorScheme

    init(icon: String,
         gradient: LinearGradient,
         title: String,
         compact: Bool = false,
         adaptive: Bool = false,
         isSelected: Bool = false,
         @ViewBuilder topTrailing: @escaping () -> TopTrailing,
         @ViewBuilder bottomLeading: @escaping () -> BottomLeading,
         @ViewBuilder bottomTrailing: @escaping () -> BottomTrailing) {
        self.icon = icon
        self.gradient = gradient
        self.title = title
        self.compact = compact
        self.adaptive = adaptive
        self.isSelected = isSelected
        self.topTrailing = topTrailing
        self.bottomLeading = bottomLeading
        self.bottomTrailing = bottomTrailing
    }

    var body: some View {
        let radius: CGFloat = compact ? 10 : AppCornerRadius.tile
        VStack(alignment: .leading, spacing: 0) {
            HStack(alignment: .top, spacing: compact ? 5 : 8) {
                Image(systemName: icon)
                    .font(.system(size: compact ? 14 : 20, weight: .semibold))
                    .foregroundStyle(adaptive ? (isSelected ? Color.accentColor : Color.secondary) : Color.white)
                    .frame(width: compact ? 16 : 22, height: compact ? 16 : 22)

                Spacer(minLength: 0)

                topTrailing()
            }
            .frame(height: compact ? 16 : 22)

            Spacer(minLength: compact ? 6 : 12)

            Text(title)
                .font(.system(size: compact ? 12.5 : 17, weight: .bold))
                .foregroundStyle(adaptive ? Color.primary : Color.white)
                .lineLimit(2)
                .truncationMode(.tail)
                .frame(maxWidth: .infinity, alignment: .leading)

            HStack(spacing: compact ? 4 : 6) {
                bottomLeading()
                    .frame(maxWidth: .infinity, alignment: .leading)
                bottomTrailing()
                    .fixedSize()
            }
            .frame(height: compact ? 13 : 16)
            .padding(.top, compact ? 3 : 4)
        }
        .padding(compact ? 9 : 14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background {
            if adaptive {
                let isDark = (colorScheme == .dark)
                let shape = RoundedRectangle(cornerRadius: radius, style: .continuous)
                let fillGradient: LinearGradient = {
                    if isSelected {
                        return LinearGradient(
                            colors: [
                                Color.accentColor.opacity(isDark ? 0.30 : 0.20),
                                Color.accentColor.opacity(isDark ? 0.14 : 0.09),
                            ],
                            startPoint: .top,
                            endPoint: .bottom
                        )
                    } else if isDark {
                        return LinearGradient(
                            colors: [Color(white: 0.23), Color(white: 0.165)],
                            startPoint: .top,
                            endPoint: .bottom
                        )
                    } else {
                        return LinearGradient(
                            colors: [
                                Color(red: 0.965, green: 0.970, blue: 0.980),
                                Color(red: 0.922, green: 0.932, blue: 0.952),
                            ],
                            startPoint: .top,
                            endPoint: .bottom
                        )
                    }
                }()
                let baseColor = isSelected ? (isDark ? Color(white: 0.17) : Color.white) : Color.clear
                let borderColor: Color = isSelected
                    ? Color.accentColor
                    : (isDark ? Color.white.opacity(0.12) : Color.black.opacity(0.08))
                let shadowColor: Color = isDark ? Color.black.opacity(0.22) : Color.black.opacity(0.05)

                shape
                    .fill(baseColor)
                    .overlay {
                        shape.fill(fillGradient)
                    }
                    .overlay {
                        shape.strokeBorder(borderColor, lineWidth: isSelected ? 1.5 : 0.75)
                    }
                    .shadow(color: shadowColor, radius: 2, y: 1)
            } else {
                RoundedRectangle(cornerRadius: radius, style: .continuous)
                    .fill(gradient)
            }
        }
    }
}

/// 右上角的一行小字：类型、成员数这类不抢主标题的信息。
struct MetricTileUnitText: View {
    let text: String

    var body: some View {
        Text(text)
            .font(.system(size: 12, weight: .medium))
            .foregroundStyle(.white.opacity(0.88))
            .lineLimit(1)
    }
}

/// 底部左侧的说明小字：地址、更新周期。
struct MetricTileCaptionText: View {
    let text: String

    var body: some View {
        Text(text)
            .font(.system(size: 12))
            .foregroundStyle(.white.opacity(0.82))
            .lineLimit(1)
            .truncationMode(.tail)
    }
}

/// 卡片里的来源标签：渐变底色上不能再用实心彩色标签，改成白色描边片。
struct TileCaptionTag: View {
    let text: String

    var body: some View {
        Text(text)
            .font(.system(size: 10, weight: .semibold))
            .foregroundStyle(.white)
            .padding(.horizontal, 5)
            .padding(.vertical, 1)
            .background(.white.opacity(0.22),
                        in: RoundedRectangle(cornerRadius: 4, style: .continuous))
            .lineLimit(1)
    }
}

/// 底部右侧的箭头：卡片可点开的提示，不承担点击。
struct TileDisclosureArrow: View {
    var body: some View {
        Image(systemName: "arrow.right.circle")
            .font(.system(size: 14, weight: .regular))
            .foregroundStyle(.white.opacity(0.75))
            .frame(width: 16, height: 16)
    }
}

/// 折叠 / 展开按钮：折叠后网格改成横向滚动，展开时回到页面内换行排布。
struct TileFoldButton: View {
    let folded: Bool
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Image(systemName: folded ? "rectangle.expand.vertical"
                                     : "rectangle.compress.vertical")
                .font(.system(size: 13, weight: .medium))
                .foregroundStyle(.secondary)
                .frame(width: 22, height: 22)
                .contentShape(Rectangle())
        }
        .buttonStyle(.borderless)
        .help(folded ? "展开：卡片回到页面内换行排布" : "折叠：卡片改为横向滚动")
    }
}

/// 区块标题行：左侧是区块名与条数，右侧挂折叠按钮。
struct TileSectionHeader<Accessory: View>: View {
    let title: String
    /// nil 表示这一类不该报数（例如「其他协议」只是一堆杂项）。
    let count: Int?
    @ViewBuilder let accessory: () -> Accessory

    var body: some View {
        HStack(spacing: 8) {
            Text(title)
                .font(.headline)
            if let count {
                Text("\(count)")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .monospacedDigit()
            }
            Spacer(minLength: 0)
            accessory()
        }
    }
}

/// 卡片排布：展开时按可用宽度换行的网格，折叠时单行横向滚动。
///
/// 两种形态用同一个 Layout：列数与卡片宽度都由它按拿到的宽度算，
/// 子视图不用自己量。
struct TileFlow<Content: View>: View {
    let minimumCardWidth: CGFloat
    let folded: Bool
    @ViewBuilder let content: () -> Content

    /// 折叠态在横向 ScrollView 里，拿不到「页面给多宽」的提案（横轴是无限），
    /// 只能自己量一次容器宽度，才能算出和展开态一样的卡片宽度。
    @State private var containerWidth: CGFloat = 0

    var body: some View {
        if folded {
            ScrollView(.horizontal) {
                TileGridLayout(minimumCardWidth: minimumCardWidth,
                               singleRow: true,
                               basisWidth: containerWidth) {
                    content()
                }
            }
            .scrollIndicators(.hidden)
            .scrollClipDisabled()
            .onGeometryChange(for: CGFloat.self) { $0.size.width } action: { width in
                containerWidth = width
            }
        } else {
            TileGridLayout(minimumCardWidth: minimumCardWidth, singleRow: false) {
                content()
            }
        }
    }
}

private struct TileGridLayout: Layout {
    let minimumCardWidth: CGFloat
    /// 折叠态：全部排成一行，超出容器宽度就横向滚动。
    let singleRow: Bool
    /// 折叠态下容器给不出宽度提案，用这个量到的宽度当基准。
    var basisWidth: CGFloat = 0
    var spacing: CGFloat = 12

    /// 一行放几列只由宽度决定，不按卡片数量收敛：一个区块只有一张卡时，
    /// 它应该和其它区块的卡一样宽，而不是拉满整行。
    private func fittingColumns(_ width: CGFloat) -> Int {
        guard width > 0 else { return 1 }
        return max(1, Int((width + spacing) / (minimumCardWidth + spacing)))
    }

    /// 卡片宽度取「展开态每列多宽」，折叠时也照用：卡片只是不再换行，
    /// 尺寸不变，横向滚过去看到的是同一张卡。
    private func cardWidth(_ width: CGFloat) -> CGFloat {
        guard width > 0 else { return minimumCardWidth }
        let columns = fittingColumns(width)
        return (width - CGFloat(columns - 1) * spacing) / CGFloat(columns)
    }

    private func rows(width: CGFloat, count: Int) -> [[Int]] {
        if singleRow { return count > 0 ? [Array(0..<count)] : [] }
        let columns = fittingColumns(width)
        return stride(from: 0, to: count, by: columns).map {
            Array($0..<min($0 + columns, count))
        }
    }

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        guard !subviews.isEmpty else { return .zero }
        let width = singleRow ? basisWidth : (proposal.width ?? 0)
        let cardWidth = cardWidth(width)
        var total: CGFloat = 0
        for (i, row) in rows(width: width, count: subviews.count).enumerated() {
            let height = row
                .map { subviews[$0].sizeThatFits(ProposedViewSize(width: cardWidth, height: nil)).height }
                .max() ?? 0
            total += height + (i == 0 ? 0 : spacing)
        }
        let rowWidth = singleRow
            ? CGFloat(subviews.count) * cardWidth + CGFloat(subviews.count - 1) * spacing
            : width
        return CGSize(width: rowWidth, height: total)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize,
                       subviews: Subviews, cache: inout ()) {
        guard !subviews.isEmpty else { return }
        let width = singleRow ? max(basisWidth, bounds.width) : bounds.width
        let cardWidth = cardWidth(width)
        var y = bounds.minY
        for row in rows(width: width, count: subviews.count) {
            // 同一行按最高的一张卡统一定高：标题折行的那张不会把旁边的
            // 拉成两种高度，卡片底部那行也就对齐了。
            let rowHeight = row
                .map { subviews[$0].sizeThatFits(ProposedViewSize(width: cardWidth, height: nil)).height }
                .max() ?? 0
            for (i, index) in row.enumerated() {
                subviews[index].place(
                    at: CGPoint(x: bounds.minX + CGFloat(i) * (cardWidth + spacing), y: y),
                    anchor: .topLeading,
                    proposal: ProposedViewSize(width: cardWidth, height: rowHeight)
                )
            }
            y += rowHeight + spacing
        }
    }
}

// MARK: - 卡片零件

/// 卡片内部分隔线：上暗下亮两条 hairline，做出刻线感。
struct OverviewCardSeparator: View {
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.displayScale) private var displayScale

    var body: some View {
        GeometryReader { proxy in
            ZStack(alignment: .top) {
                Color.black.opacity(colorScheme == .dark ? 0.34 : 0.18)
                    .frame(height: hairline)

                Color.white.opacity(0.30)
                    .frame(height: hairline)
                    .offset(y: hairline)
            }
            .offset(y: pixelAlignedOffset(for: proxy))
        }
        .frame(maxWidth: .infinity, minHeight: hairline * 2, maxHeight: hairline * 2)
        .allowsHitTesting(false)
    }

    private var hairline: CGFloat {
        1 / displayScale
    }

    private func pixelAlignedOffset(for proxy: GeometryProxy) -> CGFloat {
        let y = proxy.frame(in: .global).minY
        return (y * displayScale).rounded() / displayScale - y
    }
}

/// 元数据小标签：实心底色 + 白字。
struct ProxyMetadataTag: View {
    let text: String
    var backgroundColor = Color.secondary
    var monospacedDigits = false

    var body: some View {
        Group {
            if monospacedDigits {
                Text(text)
                    .monospacedDigit()
            } else {
                Text(text)
            }
        }
        .lineLimit(1)
        .appSolidTag(
            tint: backgroundColor,
            cornerRadius: 6,
            horizontalPadding: 6,
            verticalPadding: 2
        )
    }
}

/// 自适应卡片网格。列数按可用宽度算，间距 16，页面内边距由调用方给。
struct ProxyCardGrid<Content: View>: View {
    let availableWidth: CGFloat
    let minimumCardWidth: CGFloat
    let itemCount: Int
    let contentHorizontalPadding: CGFloat
    @ViewBuilder let content: () -> Content

    private let spacing: CGFloat = 16

    private var columnCount: Int {
        guard availableWidth > 0, itemCount > 0 else {
            return 1
        }

        let fittingColumnCount = Int((availableWidth + spacing) / (minimumCardWidth + spacing))
        return max(1, min(itemCount, fittingColumnCount))
    }

    private var columns: [GridItem] {
        Array(repeating: GridItem(.flexible(), spacing: spacing, alignment: .top), count: columnCount)
    }

    var body: some View {
        LazyVGrid(columns: columns, spacing: spacing) {
            content()
        }
        .padding(.vertical, 16)
        .padding(.horizontal, contentHorizontalPadding)
    }
}

/// 页面级内边距。与 Mipa 的 `contentHorizontalPadding` 一致。
enum AppPageLayout {
    static let horizontalPadding: CGFloat = 16
    /// 单列列表（规则）的宽度上限：规则按顺序读，行太长要转头。
    static let maxSingleColumnWidth: CGFloat = 980
}

// MARK: - 首页 Mipa 风格卡片组件

enum OverviewCardStyle {
    static let cornerRadius: CGFloat = 24
    static let headerLeadingPadding: CGFloat = 14
    static let headerTrailingPadding: CGFloat = 14
    static let headerTopPadding: CGFloat = 14
    static let headerBottomPadding: CGFloat = 10
    static let headerMinHeight: CGFloat = 28
    static let headerContentSpacing: CGFloat = 12
    static let contentHorizontalPadding: CGFloat = 14
    static let contentBottomPadding: CGFloat = 14
}

struct OverviewCardGradient {
    let top: Color
    let bottom: Color

    var linearGradient: LinearGradient {
        LinearGradient(colors: [top, bottom], startPoint: .top, endPoint: .bottom)
    }

    static let green = OverviewCardGradient(
        top: Color(red: 0.22, green: 0.80, blue: 0.43),
        bottom: Color(red: 0.13, green: 0.66, blue: 0.33)
    )
    static let slate = OverviewCardGradient(
        top: Color(red: 0.31, green: 0.37, blue: 0.48),
        bottom: Color(red: 0.20, green: 0.25, blue: 0.35)
    )
    static let blue = OverviewCardGradient(
        top: Color(red: 0.16, green: 0.63, blue: 1.00),
        bottom: Color(red: 0.04, green: 0.45, blue: 0.96)
    )
    static let teal = OverviewCardGradient(
        top: Color(red: 0.08, green: 0.78, blue: 0.72),
        bottom: Color(red: 0.02, green: 0.60, blue: 0.58)
    )
    static let orange = OverviewCardGradient(
        top: Color(red: 1.00, green: 0.62, blue: 0.16),
        bottom: Color(red: 0.94, green: 0.44, blue: 0.08)
    )
    static let purple = OverviewCardGradient(
        top: Color(red: 0.61, green: 0.38, blue: 0.92),
        bottom: Color(red: 0.45, green: 0.24, blue: 0.78)
    )
    static let sand = OverviewCardGradient(
        top: Color(red: 0.84, green: 0.71, blue: 0.55),
        bottom: Color(red: 0.70, green: 0.56, blue: 0.41)
    )
    static let rose = OverviewCardGradient(
        top: Color(red: 0.98, green: 0.36, blue: 0.44),
        bottom: Color(red: 0.86, green: 0.20, blue: 0.32)
    )
    static let indigo = OverviewCardGradient(
        top: Color(red: 0.36, green: 0.44, blue: 0.96),
        bottom: Color(red: 0.24, green: 0.30, blue: 0.82)
    )
}

struct OverviewHeaderIconBadge: View {
    let systemImage: String

    var body: some View {
        Circle()
            .fill(Color.white.opacity(0.22))
            .frame(width: 28, height: 28)
            .overlay {
                Image(systemName: systemImage)
                    .font(.system(size: 14, weight: .bold))
                    .foregroundStyle(.white)
            }
    }
}

struct OverviewGlassCapsuleButton: View {
    let title: String
    var systemImage: String? = "arrow.up.right"
    var height: CGFloat = 24
    var tint: Color? = nil
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            HStack(spacing: 3) {
                Text(title)
                    .font(.caption.weight(.semibold))
                    .lineLimit(1)
                if let systemImage {
                    Image(systemName: systemImage)
                        .font(.caption2.weight(.bold))
                }
            }
            .fixedSize(horizontal: true, vertical: false)
            .foregroundStyle(.white)
            .padding(.horizontal, 9)
            .frame(height: height)
            .background(Color.white.opacity(0.22), in: Capsule())
            .overlay {
                Capsule()
                    .stroke(Color.white.opacity(0.28), lineWidth: 0.8)
            }
        }
        .buttonStyle(.plain)
        .fixedSize(horizontal: true, vertical: false)
    }
}

struct OverviewCardHeader<Accessory: View>: View {
    let title: String
    let systemImage: String
    @ViewBuilder let accessory: () -> Accessory

    var body: some View {
        HStack(alignment: .center, spacing: 8) {
            OverviewHeaderIconBadge(systemImage: systemImage)
            Text(title)
                .font(.headline.weight(.bold))
                .foregroundStyle(.white)
                .lineLimit(1)
            Spacer(minLength: 4)
            accessory()
                .layoutPriority(1)
        }
        .frame(maxWidth: .infinity, minHeight: OverviewCardStyle.headerMinHeight, alignment: .leading)
        .padding(.leading, OverviewCardStyle.headerLeadingPadding)
        .padding(.trailing, OverviewCardStyle.headerTrailingPadding)
        .padding(.top, OverviewCardStyle.headerTopPadding)
        .padding(.bottom, OverviewCardStyle.headerBottomPadding)
    }
}

struct OverviewGradientGlassSurface: View {
    let gradient: OverviewCardGradient
    var cornerRadius: CGFloat = OverviewCardStyle.cornerRadius

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
        shape
            .fill(gradient.linearGradient.opacity(0.76))
            .glassEffect(.clear, in: shape)
            .allowsHitTesting(false)
    }
}

struct OverviewGlassCard<Accessory: View, Content: View>: View {
    let title: String
    let systemImage: String
    let gradient: OverviewCardGradient
    var contentHorizontalPadding: CGFloat = OverviewCardStyle.contentHorizontalPadding
    var contentTopPadding: CGFloat = OverviewCardStyle.headerContentSpacing
    var contentBottomPadding: CGFloat = OverviewCardStyle.contentBottomPadding
    var clipsContent: Bool = true
    @ViewBuilder let accessory: () -> Accessory
    @ViewBuilder let content: () -> Content

    var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            OverviewCardHeader(title: title, systemImage: systemImage, accessory: accessory)
            Rectangle()
                .fill(Color.white.opacity(0.20))
                .frame(height: 0.5)
            content()
                .padding(.top, contentTopPadding)
                .padding(.horizontal, contentHorizontalPadding)
                .padding(.bottom, contentBottomPadding)
                .frame(maxWidth: .infinity, alignment: .topLeading)
        }
        .foregroundStyle(.white)
        .environment(\.colorScheme, .dark)
        .frame(maxWidth: .infinity, alignment: .topLeading)
        .overviewClip(
            clipsContent,
            in: RoundedRectangle(cornerRadius: OverviewCardStyle.cornerRadius, style: .continuous)
        )
        .background {
            OverviewGradientGlassSurface(gradient: gradient)
        }
    }
}

private extension View {
    @ViewBuilder
    func overviewClip<S: Shape>(_ shouldClip: Bool, in shape: S) -> some View {
        if shouldClip {
            self.clipShape(shape)
        } else {
            self
        }
    }
}

extension OverviewGlassCard where Accessory == EmptyView {
    init(
        title: String,
        systemImage: String,
        gradient: OverviewCardGradient,
        contentHorizontalPadding: CGFloat = OverviewCardStyle.contentHorizontalPadding,
        contentTopPadding: CGFloat = OverviewCardStyle.headerContentSpacing,
        contentBottomPadding: CGFloat = OverviewCardStyle.contentBottomPadding,
        clipsContent: Bool = true,
        @ViewBuilder content: @escaping () -> Content
    ) {
        self.init(
            title: title,
            systemImage: systemImage,
            gradient: gradient,
            contentHorizontalPadding: contentHorizontalPadding,
            contentTopPadding: contentTopPadding,
            contentBottomPadding: contentBottomPadding,
            clipsContent: clipsContent,
            accessory: { EmptyView() },
            content: content
        )
    }
}

/// 瀑布流布局：与 Mipa 的 `OverviewMasonryLayout` 一致，按最短列依次放置卡片。
struct OverviewMasonryLayout: Layout {
    let columnCount: Int
    var spacing: CGFloat = 16

    struct Cache {
        var width: CGFloat = -1
        var columnCount: Int = 0
        var subviewCount: Int = 0
        var result: (columnWidth: CGFloat, height: CGFloat, items: [(index: Int, origin: CGPoint)])?
    }

    func makeCache(subviews: Subviews) -> Cache {
        Cache()
    }

    func updateCache(_ cache: inout Cache, subviews: Subviews) {
        cache.result = nil
    }

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout Cache) -> CGSize {
        let width = proposal.width ?? 0
        guard width > 0, !subviews.isEmpty else { return .zero }
        let layout = cachedLayout(width: width, subviews: subviews, cache: &cache)
        return CGSize(width: width, height: layout.height)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout Cache) {
        guard bounds.width > 0, !subviews.isEmpty else { return }
        let layout = cachedLayout(width: bounds.width, subviews: subviews, cache: &cache)
        for item in layout.items {
            subviews[item.index].place(
                at: CGPoint(x: bounds.minX + item.origin.x, y: bounds.minY + item.origin.y),
                anchor: .topLeading,
                proposal: ProposedViewSize(width: layout.columnWidth, height: nil)
            )
        }
    }

    private func cachedLayout(width: CGFloat, subviews: Subviews, cache: inout Cache) -> (columnWidth: CGFloat, height: CGFloat, items: [(index: Int, origin: CGPoint)]) {
        if let result = cache.result,
           abs(cache.width - width) < 0.5,
           cache.columnCount == columnCount,
           cache.subviewCount == subviews.count {
            return result
        }
        let result = resolveLayout(width: width, subviews: subviews)
        cache.width = width
        cache.columnCount = columnCount
        cache.subviewCount = subviews.count
        cache.result = result
        return result
    }

    private func resolveLayout(width: CGFloat, subviews: Subviews) -> (columnWidth: CGFloat, height: CGFloat, items: [(index: Int, origin: CGPoint)]) {
        let cols = max(min(columnCount, max(subviews.count, 1)), 1)
        let colWidth = (width - CGFloat(cols - 1) * spacing) / CGFloat(cols)
        var heights = Array(repeating: CGFloat.zero, count: cols)
        var items: [(index: Int, origin: CGPoint)] = []
        items.reserveCapacity(subviews.count)
        for index in subviews.indices {
            let col = heights.enumerated().min { $0.element < $1.element }?.offset ?? 0
            let y = heights[col] == 0 ? 0 : heights[col] + spacing
            let size = subviews[index].sizeThatFits(ProposedViewSize(width: colWidth, height: nil))
            items.append((index: index, origin: CGPoint(x: CGFloat(col) * (colWidth + spacing), y: y)))
            heights[col] = y + size.height
        }
        return (colWidth, heights.max() ?? 0, items)
    }
}

struct OverviewMiniStatCard: View {
    let title: String
    let systemImage: String
    let accentColor: Color
    let value: String
    var unit: String = ""

    var body: some View {
        HStack(spacing: 10) {
            Circle()
                .fill(Color.white.opacity(0.20))
                .frame(width: 40, height: 40)
                .overlay {
                    Image(systemName: systemImage)
                        .font(.system(size: 16, weight: .semibold))
                        .foregroundStyle(.white)
                }

            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.footnote.weight(.medium))
                    .foregroundStyle(.white.opacity(0.84))
                    .lineLimit(1)
                    .truncationMode(.tail)

                HStack(alignment: .firstTextBaseline, spacing: 2) {
                    Text(value)
                        .font(.title3.weight(.bold))
                        .foregroundStyle(.white)
                        .monospacedDigit()
                        .lineLimit(1)
                        .minimumScaleFactor(0.75)
                    if !unit.isEmpty {
                        Text(unit)
                            .font(.caption.weight(.light))
                            .foregroundStyle(.white.opacity(0.80))
                            .lineLimit(1)
                    }
                }
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }
}


/// 使用 GlyphixTextFx (AppKit/CALayer 逐字形动画) 替代 SwiftUI `.contentTransition(.numericText())`，
/// 外层用隐藏 Text 锁定精确尺寸与基线对齐，彻底绕开 SwiftUI 帧动画与 RenderBox/CGDrawingLayer 整窗唤醒。
struct OverviewNumericText: View, Equatable {
    let text: String
    let font: Font
    let color: Color

    @Environment(\.fontResolutionContext) private var fontResolutionContext
    @Environment(\.self) private var colorEnv

    nonisolated static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.text == rhs.text && lhs.font == rhs.font && lhs.color == rhs.color
    }

    var body: some View {
        let resolvedFont = font.monospacedDigit().resolve(in: fontResolutionContext).ctFont as NSFont
        let resolvedColor = color.resolve(in: colorEnv)
        let nsColor = NSColor(
            srgbRed: CGFloat(resolvedColor.red),
            green: CGFloat(resolvedColor.green),
            blue: CGFloat(resolvedColor.blue),
            alpha: 1.0
        )
        Text(text)
            .font(font)
            .monospacedDigit()
            .hidden()
            .overlay(alignment: .leading) {
                GlyphixNumericLabelRepresentable(
                    text: text,
                    nsFont: resolvedFont,
                    nsColor: nsColor
                )
                .opacity(Double(resolvedColor.opacity))
                .allowsHitTesting(false)
            }
    }
}

/// 透明占位菜单图标：用于 macOS `Menu` 中无图标的普通项，使其标题与带图标项（如勾选、操作图标）严格对齐同一列。
enum MenuBlankIcon {
    static let image: Image = {
        let img = NSImage(size: NSSize(width: 14, height: 14))
        img.isTemplate = true
        return Image(nsImage: img)
    }()
}

/// Core Animation 火焰呼吸图标叶：用 CALayer + CAAnimationGroup 在渲染服务侧执行呼吸动画，
/// 彻底替代 SwiftUI `.symbolEffect(.pulse)`，避免每帧唤醒主线程 SwiftUI 视图树。
struct OverviewFlamePulseIcon: View, Equatable {
    let isActive: Bool

    var body: some View {
        OverviewFlamePulseRepresentable(isActive: isActive)
            .frame(width: 28, height: 28)
            .allowsHitTesting(false)
    }
}

private struct OverviewFlamePulseRepresentable: NSViewRepresentable {
    let isActive: Bool

    func makeNSView(context: Context) -> OverviewFlamePulseNSView {
        let view = OverviewFlamePulseNSView()
        view.apply(isActive: isActive)
        return view
    }

    func updateNSView(_ nsView: OverviewFlamePulseNSView, context: Context) {
        nsView.apply(isActive: isActive)
    }
}

private final class OverviewFlamePulseNSView: NSView {
    private let iconLayer = CALayer()
    private var currentActive: Bool?
    private var lastScale: CGFloat = 0

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        setup()
    }

    required init?(coder: NSCoder) {
        super.init(coder: coder)
        setup()
    }

    private func setup() {
        wantsLayer = true
        layer?.masksToBounds = false
        iconLayer.contentsGravity = .center
        iconLayer.anchorPoint = CGPoint(x: 0.5, y: 0.5)
        layer?.addSublayer(iconLayer)
    }

    override func layout() {
        super.layout()
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        iconLayer.bounds = bounds
        iconLayer.position = CGPoint(x: bounds.midX, y: bounds.midY)
        CATransaction.commit()
    }

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        if window == nil {
            iconLayer.removeAnimation(forKey: "flamePulse")
        } else if let active = currentActive {
            let scale = window?.backingScaleFactor ?? NSScreen.main?.backingScaleFactor ?? 2.0
            if scale != lastScale {
                renderSymbol(isActive: active, scale: scale)
            }
            updateAnimation(isActive: active)
        }
    }

    func apply(isActive: Bool) {
        let scale = window?.backingScaleFactor ?? NSScreen.main?.backingScaleFactor ?? 2.0
        if currentActive != isActive || scale != lastScale {
            currentActive = isActive
            renderSymbol(isActive: isActive, scale: scale)
        }
        updateAnimation(isActive: isActive)
    }

    private func renderSymbol(isActive: Bool, scale: CGFloat) {
        lastScale = scale
        let symbolName = isActive ? "flame.fill" : "flame"
        let tint: NSColor = isActive
            ? NSColor(srgbRed: 1.0, green: 0.34, blue: 0.34, alpha: 1.0)
            : NSColor.white.withAlphaComponent(0.55)
        let config = NSImage.SymbolConfiguration(pointSize: 14, weight: .semibold)
            .applying(.init(paletteColors: [tint]))
        guard let symbolImage = NSImage(systemSymbolName: symbolName, accessibilityDescription: nil)?
            .withSymbolConfiguration(config) else {
            return
        }
        let imgSize = symbolImage.size
        let pixelW = max(1, Int(ceil(imgSize.width * scale)))
        let pixelH = max(1, Int(ceil(imgSize.height * scale)))
        guard let rep = NSBitmapImageRep(
            bitmapDataPlanes: nil,
            pixelsWide: pixelW,
            pixelsHigh: pixelH,
            bitsPerSample: 8,
            samplesPerPixel: 4,
            hasAlpha: true,
            isPlanar: false,
            colorSpaceName: .deviceRGB,
            bytesPerRow: 0,
            bitsPerPixel: 0
        ) else {
            return
        }
        rep.size = imgSize
        NSGraphicsContext.saveGraphicsState()
        if let ctx = NSGraphicsContext(bitmapImageRep: rep) {
            NSGraphicsContext.current = ctx
            symbolImage.draw(
                in: NSRect(origin: .zero, size: imgSize),
                from: .zero,
                operation: .sourceOver,
                fraction: 1.0
            )
        }
        NSGraphicsContext.restoreGraphicsState()

        CATransaction.begin()
        CATransaction.setDisableActions(true)
        iconLayer.contentsScale = scale
        iconLayer.contents = rep.cgImage
        CATransaction.commit()
    }

    private func updateAnimation(isActive: Bool) {
        guard isActive, window != nil else {
            iconLayer.removeAnimation(forKey: "flamePulse")
            return
        }
        guard iconLayer.animation(forKey: "flamePulse") == nil else { return }

        let opacityAnim = CABasicAnimation(keyPath: "opacity")
        opacityAnim.fromValue = 1.0
        opacityAnim.toValue = 0.36

        let scaleAnim = CABasicAnimation(keyPath: "transform.scale")
        scaleAnim.fromValue = 1.0
        scaleAnim.toValue = 1.08

        let group = CAAnimationGroup()
        group.animations = [opacityAnim, scaleAnim]
        group.duration = 1.15
        group.autoreverses = true
        group.repeatCount = .infinity
        group.timingFunction = CAMediaTimingFunction(name: .easeInEaseOut)
        iconLayer.add(group, forKey: "flamePulse")
    }
}

struct GlyphixNumericLabelRepresentable: NSViewRepresentable {
    let text: String
    let nsFont: NSFont
    let nsColor: NSColor

    func makeNSView(context: Context) -> GlyphixTextLabel {
        let label = GlyphixTextLabel()
        label.numberOfLines = 1
        label.isBlurEffectEnabled = false
        label.font = nsFont
        label.textColor = nsColor
        label.disablesAnimations = true
        label.text = text
        label.disablesAnimations = false
        return label
    }

    func updateNSView(_ nsView: GlyphixTextLabel, context: Context) {
        if nsView.font != nsFont { nsView.font = nsFont }
        if nsView.textColor != nsColor { nsView.textColor = nsColor }
        if nsView.text != text { nsView.text = text }
    }
}

enum OverviewFormat {
    static func splitBytes(_ bytes: UInt64) -> (value: String, unit: String) {
        fixedByteText(Double(bytes), units: ["B", "K", "M", "G", "T", "P"])
    }

    static func splitRate(_ bytesPerSec: Double) -> (value: String, unit: String) {
        fixedByteText(max(0, bytesPerSec), units: ["B/s", "K/s", "M/s", "G/s", "T/s", "P/s"])
    }

    private static func fixedByteText(_ rawValue: Double, units: [String]) -> (value: String, unit: String) {
        let base = 1024.0
        var amount = rawValue
        var unitIndex = 0
        while amount >= 1000, unitIndex < units.count - 1 {
            amount /= base
            unitIndex += 1
        }

        var rounded = roundedAmount(amount, unitIndex: unitIndex)
        if rounded.amount >= 1000, unitIndex < units.count - 1 {
            amount = rounded.amount / base
            unitIndex += 1
            rounded = roundedAmount(amount, unitIndex: unitIndex)
        }

        if unitIndex == 0, rawValue == 0 {
            return ("0.00", units[0])
        }

        let formatted = rounded.fractionDigits == 0
            ? "\(String(format: "%.0f", rounded.amount))."
            : String(format: "%.\(rounded.fractionDigits)f", rounded.amount)
        return (formatted, units[unitIndex])
    }

    private static func roundedAmount(_ amount: Double, unitIndex: Int) -> (amount: Double, fractionDigits: Int) {
        let minimumFractionDigits = unitIndex >= 3 ? 1 : 0
        var fractionDigits: Int
        if amount >= 100 {
            fractionDigits = minimumFractionDigits
        } else if amount >= 10 {
            fractionDigits = max(1, minimumFractionDigits)
        } else {
            fractionDigits = max(2, minimumFractionDigits)
        }

        var rounded = round(amount, fractionDigits: fractionDigits)
        if rounded >= 100, rounded < 1000, fractionDigits > 0 {
            fractionDigits = 0
            rounded = round(amount, fractionDigits: fractionDigits)
        }
        return (rounded, fractionDigits)
    }

    private static func round(_ amount: Double, fractionDigits: Int) -> Double {
        let multiplier = pow(10.0, Double(fractionDigits))
        return (amount * multiplier).rounded() / multiplier
    }
}

// MARK: - Mipa Surge 复用组件（描边标签 / 点阵流量格 / 延迟区间条 / 桑基流向图）

extension View {
    func overviewOutlinedCapsuleTag(
        tint: Color,
        horizontalPadding: CGFloat = 10,
        verticalPadding: CGFloat = 0
    ) -> some View {
        self
            .padding(.horizontal, horizontalPadding)
            .padding(.vertical, verticalPadding)
            .background { Capsule().fill(tint.opacity(0.16)) }
            .overlay { Capsule().stroke(tint, lineWidth: 1) }
    }
}

struct OverviewPercentageUsageGridSegment: Identifiable, Equatable {
    let id: String
    let percentage: Double
    let tint: Color
}

struct OverviewPercentageUsageGrid: View, @MainActor Equatable {
    let segments: [OverviewPercentageUsageGridSegment]
    let unitPercentage: Double
    let rows: Int
    var fillsPartialCellsSolid: Bool = false
    @State private var displayedPercentages: [Double] = []
    private let columns = 20
    private let spacing: CGFloat = 4

    static func == (lhs: OverviewPercentageUsageGrid, rhs: OverviewPercentageUsageGrid) -> Bool {
        lhs.segments == rhs.segments
            && lhs.unitPercentage == rhs.unitPercentage
            && lhs.rows == rhs.rows
            && lhs.fillsPartialCellsSolid == rhs.fillsPartialCellsSolid
    }

    init(
        percentage: Double,
        unitPercentage: Double,
        rows: Int,
        usedTint: Color,
        fillsPartialCellsSolid: Bool = false
    ) {
        self.init(
            segments: [
                OverviewPercentageUsageGridSegment(id: "usage", percentage: percentage, tint: usedTint)
            ],
            unitPercentage: unitPercentage,
            rows: rows,
            fillsPartialCellsSolid: fillsPartialCellsSolid
        )
    }

    init(
        segments: [OverviewPercentageUsageGridSegment],
        unitPercentage: Double,
        rows: Int,
        fillsPartialCellsSolid: Bool = false
    ) {
        self.segments = segments
        self.unitPercentage = unitPercentage
        self.rows = rows
        self.fillsPartialCellsSolid = fillsPartialCellsSolid
    }

    var body: some View {
        LazyVGrid(columns: gridColumns, spacing: spacing) {
            ForEach(0..<(columns * rows), id: \.self) { index in
                usageCell(at: index)
            }
        }
        .onAppear {
            withAnimation(.smooth(duration: 0.5)) {
                displayedPercentages = segments.map(\.percentage)
            }
        }
        .onChange(of: segments.map(\.percentage)) { _, newValue in
            withAnimation(.smooth(duration: 0.5)) {
                displayedPercentages = newValue
            }
        }
        .animation(.smooth(duration: 0.5), value: displayedPercentages)
    }

    private var gridColumns: [GridItem] {
        Array(repeating: GridItem(.flexible(minimum: 0), spacing: spacing), count: columns)
    }

    private func usageCell(at index: Int) -> some View {
        let shape = RoundedRectangle(cornerRadius: 3, style: .continuous)
        return shape
            .fill(Color.white.opacity(0.16))
            .overlay {
                if let fill = cellFill(at: index) {
                    shape.fill(fill.tint.opacity(fill.opacity))
                }
            }
            .aspectRatio(1, contentMode: .fit)
            .accessibilityHidden(true)
    }

    private func cellFill(at index: Int) -> (tint: Color, opacity: Double)? {
        var occupiedUnits = 0.0
        for (segment, displayedPercentage) in zip(segments, displayedPercentages) {
            let unitCount = max(displayedPercentage, 0) / unitPercentage
            let leadingUnit = occupiedUnits
            let trailingUnit = leadingUnit + unitCount
            let cellStart = Double(index)
            let cellEnd = cellStart + 1
            guard cellStart < trailingUnit else {
                occupiedUnits = trailingUnit
                continue
            }
            let opacity = min(cellEnd, trailingUnit) - max(cellStart, leadingUnit)
            return (segment.tint, fillsPartialCellsSolid ? 1 : opacity)
        }
        return nil
    }
}

