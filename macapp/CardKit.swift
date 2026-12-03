import SwiftUI
import AppKit
import QuartzCore
import Charts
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

enum OverviewSparklineScaleStyle {
    case byteRate
    case count
}

struct OverviewSparklineChart: View, Equatable {
    let primarySamples: [Double]
    var secondarySamples: [Double] = []
    let primaryTint: Color
    var secondaryTint: Color = .clear
    var pulseTint: Color? = nil
    var gridColor: Color = Color.white.opacity(0.16)
    var scaleStyle: OverviewSparklineScaleStyle = .byteRate
    var minimumScale: Double = 1024
    var height: CGFloat = 76
    var frameID: Date = Date()
    var sampleInterval: TimeInterval = 1.0
    var isPaused: Bool = false

    private var computedMaxVal: Double {
        max(
            minimumScale,
            primarySamples.max() ?? 0,
            secondarySamples.max() ?? 0
        )
    }

    var body: some View {
        OverviewSparklineRepresentable(
            samples: primarySamples,
            tint: primaryTint,
            pulseTint: pulseTint ?? primaryTint,
            gridColor: gridColor,
            scaleStyle: scaleStyle,
            maxScale: computedMaxVal,
            minimumScale: minimumScale,
            frameID: frameID,
            sampleInterval: sampleInterval,
            isPaused: isPaused
        )
        .frame(maxWidth: .infinity)
        .frame(height: height)
        .allowsHitTesting(false)
    }
}

private struct OverviewSparklineRepresentable: NSViewRepresentable {
    let samples: [Double]
    let tint: Color
    let pulseTint: Color
    let gridColor: Color
    let scaleStyle: OverviewSparklineScaleStyle
    let maxScale: Double
    let minimumScale: Double
    let frameID: Date
    let sampleInterval: TimeInterval
    let isPaused: Bool

    func makeNSView(context: Context) -> OverviewSparklineNSView {
        let view = OverviewSparklineNSView()
        view.sparklineColor = NSColor(tint)
        view.pulseColor = NSColor(pulseTint)
        view.gridStrokeColor = NSColor(gridColor)
        view.scaleStyle = scaleStyle
        return view
    }

    func updateNSView(_ nsView: OverviewSparklineNSView, context: Context) {
        nsView.sparklineColor = NSColor(tint)
        nsView.pulseColor = NSColor(pulseTint)
        nsView.gridStrokeColor = NSColor(gridColor)
        nsView.scaleStyle = scaleStyle
        nsView.maxScale = maxScale
        nsView.minimumScale = minimumScale
        nsView.sampleInterval = sampleInterval
        nsView.frameID = frameID
        nsView.setPaused(isPaused)
        nsView.cachedData = samples
        if nsView.bounds.width > 4 {
            if nsView.needsUpdate(for: samples) {
                nsView.updateData(samples)
            }
        } else {
            nsView.needsLayout = true
        }
    }
}

private final class OverviewSparklineNSView: NSView {
    var sparklineColor: NSColor = .white {
        didSet { updateColors() }
    }
    var pulseColor: NSColor = .white {
        didSet { updateColors() }
    }
    var gridStrokeColor: NSColor = NSColor.white.withAlphaComponent(0.16) {
        didSet { updateGridColors() }
    }
    var scaleStyle: OverviewSparklineScaleStyle = .byteRate
    var maxScale: Double = 1
    var minimumScale: Double = 1
    var frameID: Date = Date()
    var sampleInterval: TimeInterval = 1.0
    var cachedData: [Double] = []
    private(set) var isPaused = false

    override var isFlipped: Bool { true }

    private let rootLayer = CALayer()
    private let maskedContainer = CALayer()
    private let viewportMask = CAShapeLayer()
    private let gridLineLayer = CALayer()
    private let gridLabelLayer = CALayer()
    private var gridLineLayers: [Double: CAShapeLayer] = [:]
    private var gridLabelLayers: [Double: CATextLayer] = [:]
    private let scrollLayer = CALayer()
    private let lineLayer = CAShapeLayer()
    private let fillLayer = CAShapeLayer()
    private let gradientLayer = CAGradientLayer()
    private let pulseContainer = CALayer()
    private let haloLayer = CAShapeLayer()
    private let dotLayer = CALayer()

    private let strokeWidth: CGFloat = 2.25
    private let gridLabelHeight: CGFloat = 10
    private let gridLabelLineGap: CGFloat = 1
    private var chartContentTop: CGFloat { gridLabelHeight + gridLabelLineGap }
    private let gridLabelLeading: CGFloat = 6

    private var previousSnapshot: [Double] = []
    private var leftBufferValue: Double?
    private var leftBufferValue2: Double?
    private var previousRenderScale: Double?
    private var lastLaidOutSize: CGSize = .zero
    private var lastRenderedData: [Double] = []
    private var lastRenderedFrameID: Date?
    private var lastRenderedMaxScale: Double?
    private var lastRenderedPaused: Bool?
    private var lastRenderedGridScale: Double?
    private var lastRenderedGridSize: CGSize?
    private var lastRenderedGridStyle: OverviewSparklineScaleStyle?
    private var hasPlayedInitialReveal = false
    /// 描线动画只在本次 App 运行里播放一次。
    ///
    /// 切到别的页面会销毁概览页，回来时 SwiftUI 重建 NSView，
    /// `hasPlayedInitialReveal` 也跟着回到 false；不额外记一笔的话，
    /// 每次回首页都会把整条折线重新描一遍。
    private static var hasPlayedSessionReveal = false
    private var isDisplayingShiftedPath = false

    private var scaleDisplayLink: CADisplayLink?
    private var isScaleAnimating = false
    private var currentRenderedScale: Double = 0
    private var scaleAnimationStartTime: CFTimeInterval = 0
    private var scaleAnimationDuration: CFTimeInterval = 0
    private var scaleAnimationFrom: Double = 1
    private var scaleAnimationTo: Double = 1
    private var activeData: [Double] = []
    private var activeStepX: CGFloat = 0
    private var activeDrawShift: CGFloat = 0

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        setup()
    }

    required init?(coder: NSCoder) {
        super.init(coder: coder)
        setup()
    }

    isolated deinit {
        scaleDisplayLink?.invalidate()
    }

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        if window == nil {
            stopScaleDisplayLink()
        } else if !isPaused, isScaleAnimating, activeData.count > 1 {
            startScaleDisplayLinkIfNeeded()
        }
    }

    private func setup() {
        wantsLayer = true
        layer?.masksToBounds = false
        guard let hostLayer = layer else { return }

        rootLayer.masksToBounds = false
        hostLayer.addSublayer(rootLayer)

        maskedContainer.mask = viewportMask
        rootLayer.addSublayer(maskedContainer)
        maskedContainer.addSublayer(gridLineLayer)
        maskedContainer.addSublayer(scrollLayer)

        gridLabelLayer.zPosition = 20
        rootLayer.addSublayer(gridLabelLayer)

        gradientLayer.startPoint = CGPoint(x: 0.5, y: 0.0)
        gradientLayer.endPoint = CGPoint(x: 0.5, y: 1.0)
        gradientLayer.mask = fillLayer
        scrollLayer.addSublayer(gradientLayer)

        lineLayer.fillColor = nil
        lineLayer.lineWidth = strokeWidth
        lineLayer.lineCap = .round
        lineLayer.lineJoin = .round
        lineLayer.strokeEnd = 1
        lineLayer.zPosition = 10
        scrollLayer.addSublayer(lineLayer)

        pulseContainer.zPosition = 10_000
        pulseContainer.isHidden = true
        rootLayer.addSublayer(pulseContainer)

        haloLayer.fillColor = nil
        haloLayer.lineWidth = 1.6
        let haloSize: CGFloat = 14
        haloLayer.bounds = CGRect(x: 0, y: 0, width: haloSize, height: haloSize)
        haloLayer.path = CGPath(ellipseIn: haloLayer.bounds, transform: nil)
        haloLayer.position = .zero
        haloLayer.zPosition = 10_000
        pulseContainer.addSublayer(haloLayer)

        dotLayer.bounds = CGRect(x: 0, y: 0, width: 12, height: 12)
        dotLayer.cornerRadius = 6
        dotLayer.borderWidth = 2
        dotLayer.borderColor = NSColor.white.cgColor
        dotLayer.position = .zero
        dotLayer.zPosition = 10_001
        pulseContainer.addSublayer(dotLayer)

        updateColors()
        updateGridColors()
    }

    override func layout() {
        super.layout()
        let sizeChanged = bounds.size != lastLaidOutSize
        guard sizeChanged || lastLaidOutSize == .zero else { return }
        lastLaidOutSize = bounds.size
        guard bounds.width > 4, bounds.height > 8 else { return }

        let stepX = bounds.width / CGFloat(max(max(20, cachedData.count) - 1, 1))
        let drawingSize = CGSize(width: bounds.width + stepX, height: bounds.height)
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        rootLayer.frame = bounds
        maskedContainer.frame = bounds
        gridLineLayer.frame = bounds
        gridLabelLayer.frame = bounds
        viewportMask.path = CGPath(rect: bounds, transform: nil)
        scrollLayer.bounds = CGRect(origin: .zero, size: drawingSize)
        scrollLayer.position = CGPoint(x: drawingSize.width / 2, y: drawingSize.height / 2)
        lineLayer.frame = CGRect(origin: .zero, size: drawingSize)
        gradientLayer.frame = CGRect(x: -stepX, y: 0, width: bounds.width + stepX * 2, height: bounds.height)
        fillLayer.frame = CGRect(x: stepX, y: 0, width: drawingSize.width, height: drawingSize.height)
        CATransaction.commit()

        if sizeChanged, cachedData.count > 1 {
            updateData(cachedData, isLayoutPass: true)
        }
    }

    private func updateColors() {
        let srgb = (sparklineColor.usingColorSpace(.sRGB) ?? sparklineColor)
        let pulseSRGB = (pulseColor.usingColorSpace(.sRGB) ?? pulseColor)
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        lineLayer.strokeColor = srgb.cgColor
        gradientLayer.colors = [
            srgb.withAlphaComponent(0.36).cgColor,
            srgb.withAlphaComponent(0.03).cgColor,
        ]
        haloLayer.strokeColor = pulseSRGB.withAlphaComponent(0.85).cgColor
        dotLayer.backgroundColor = pulseSRGB.cgColor
        CATransaction.commit()
    }

    private func updateGridColors() {
        let srgb = (gridStrokeColor.usingColorSpace(.sRGB) ?? gridStrokeColor)
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        gridLineLayers.values.forEach { $0.strokeColor = srgb.cgColor }
        gridLabelLayers.values.forEach { $0.foregroundColor = NSColor.white.withAlphaComponent(0.64).cgColor }
        CATransaction.commit()
    }

    func setPaused(_ paused: Bool) {
        guard isPaused != paused else { return }
        isPaused = paused
        if paused {
            isScaleAnimating = false
            stopScaleDisplayLink()
            haloLayer.removeAnimation(forKey: "pulse")
            scrollLayer.removeAnimation(forKey: "scroll")
            pulseContainer.removeAnimation(forKey: "pulseY")
        } else if cachedData.count > 1, bounds.width > 4 {
            startHaloPulseIfNeeded()
            updateData(cachedData)
        }
    }

    func needsUpdate(for newData: [Double]) -> Bool {
        lastRenderedData != newData ||
        lastRenderedFrameID != frameID ||
        lastRenderedMaxScale != maxScale ||
        lastRenderedPaused != isPaused
    }

    private func startHaloPulseIfNeeded() {
        guard !isPaused, haloLayer.animation(forKey: "pulse") == nil else { return }
        let scaleAnim = CABasicAnimation(keyPath: "transform.scale")
        scaleAnim.fromValue = 1.0
        scaleAnim.toValue = 15.0 / 7.0

        let opacityAnim = CABasicAnimation(keyPath: "opacity")
        opacityAnim.fromValue = 0.85
        opacityAnim.toValue = 0.0

        let group = CAAnimationGroup()
        group.animations = [scaleAnim, opacityAnim]
        group.duration = 1.0
        group.repeatCount = .infinity
        group.timingFunction = CAMediaTimingFunction(name: .easeOut)
        haloLayer.add(group, forKey: "pulse")
    }

    func updateData(_ newData: [Double], isLayoutPass: Bool = false) {
        guard newData.count > 1, bounds.width > 4, bounds.height > 8 else { return }
        let renderScale = max(maxScale, minimumScale, 1)
        let oldRenderScale = previousRenderScale ?? renderScale
        let scaleChanged = abs(oldRenderScale - renderScale) > 0.000_001
        let width = bounds.width
        let height = bounds.height
        let stepX = width / CGFloat(max(max(20, newData.count) - 1, 1))

        updateScaleGrid(scale: renderScale, width: width, height: height, animated: scaleChanged && !isLayoutPass)

        if !previousSnapshot.isEmpty, !isLayoutPass {
            leftBufferValue2 = leftBufferValue ?? previousSnapshot.first
            leftBufferValue = previousSnapshot.first
        }
        if !isLayoutPass {
            previousSnapshot = newData
        }

        if !hasPlayedInitialReveal || isLayoutPass || isPaused {
            isScaleAnimating = false
            stopScaleDisplayLink()
            currentRenderedScale = renderScale
            let curvePoints = makeCurvePoints(data: newData, stepX: stepX, drawShift: 0, height: height, scale: renderScale)
            let paths = makePaths(curvePoints: curvePoints, height: height)
            let pulsePosition = CGPoint(x: width, y: curvePoints.last?.y ?? height)
            CATransaction.begin()
            CATransaction.setDisableActions(true)
            scrollLayer.removeAnimation(forKey: "scroll")
            pulseContainer.removeAnimation(forKey: "pulseY")
            lineLayer.path = paths.line
            lineLayer.strokeEnd = 1
            fillLayer.path = paths.fill
            fillLayer.opacity = 1
            scrollLayer.transform = CATransform3DIdentity
            pulseContainer.position = pulsePosition
            pulseContainer.opacity = 1
            pulseContainer.isHidden = false
            CATransaction.commit()

            if !hasPlayedInitialReveal && window != nil {
                if !Self.hasPlayedSessionReveal {
                    let timing = CAMediaTimingFunction(name: .easeOut)
                    let reveal = CABasicAnimation(keyPath: "strokeEnd")
                    reveal.fromValue = 0
                    reveal.toValue = 1
                    reveal.duration = 0.45
                    reveal.timingFunction = timing
                    lineLayer.add(reveal, forKey: "initialReveal")
                    Self.hasPlayedSessionReveal = true
                }
                hasPlayedInitialReveal = true
            }
            if !isPaused { startHaloPulseIfNeeded() }
            isDisplayingShiftedPath = false
            previousRenderScale = renderScale
            recordRendered(newData: newData)
            return
        }

        let drawShift = stepX
        let prevTx = scrollLayer.presentation()?.transform.m41 ?? scrollLayer.transform.m41
        let scrollStart: CGFloat = isDisplayingShiftedPath ? min(max(prevTx + stepX, -stepX), stepX) : 0
        let effectiveDuration = max(0.18, sampleInterval)

        let startScale = scaleChanged
            ? max(currentRenderedScale > 0 ? currentRenderedScale : oldRenderScale, 1)
            : renderScale
        let willAnimateScale = scaleChanged && abs(startScale - renderScale) > 0.000_001
        let scaleDuration = min(0.28, effectiveDuration)
        let startCurvePoints = makeCurvePoints(data: newData, stepX: stepX, drawShift: drawShift, height: height, scale: startScale)
        let paths = makePaths(curvePoints: startCurvePoints, height: height)

        activeData = newData
        activeStepX = stepX
        activeDrawShift = drawShift
        currentRenderedScale = startScale

        let keyframeSteps = 24
        var pulseYValues: [CGFloat] = []
        pulseYValues.reserveCapacity(keyframeSteps + 1)
        for step in 0...keyframeSteps {
            let u = Double(step) / Double(keyframeSteps)
            let tx = scrollStart + (-stepX - scrollStart) * CGFloat(u)
            let curveAtT: [CGPoint]
            if willAnimateScale {
                let t = u * effectiveDuration
                let scaleProgress = min(max(t / max(scaleDuration, 0.001), 0), 1)
                let eased = 0.5 - cos(scaleProgress * .pi) * 0.5
                let scaleAtT = max(startScale + (renderScale - startScale) * eased, 1)
                curveAtT = makeCurvePoints(data: newData, stepX: stepX, drawShift: drawShift, height: height, scale: scaleAtT)
            } else {
                curveAtT = startCurvePoints
            }
            pulseYValues.append(evaluateCurveY(points: curveAtT, atX: width - tx))
        }

        let scrollAnim = CABasicAnimation(keyPath: "transform.translation.x")
        scrollAnim.fromValue = scrollStart
        scrollAnim.toValue = -stepX
        scrollAnim.duration = effectiveDuration
        scrollAnim.timingFunction = CAMediaTimingFunction(name: .linear)
        scrollAnim.fillMode = .backwards

        let pulseYAnim = CAKeyframeAnimation(keyPath: "position.y")
        pulseYAnim.values = pulseYValues
        pulseYAnim.duration = effectiveDuration
        pulseYAnim.calculationMode = .linear
        pulseYAnim.fillMode = .backwards

        if willAnimateScale {
            isScaleAnimating = true
            scaleAnimationStartTime = CACurrentMediaTime()
            scaleAnimationDuration = scaleDuration
            scaleAnimationFrom = startScale
            scaleAnimationTo = renderScale
        } else {
            isScaleAnimating = false
            stopScaleDisplayLink()
            currentRenderedScale = renderScale
        }

        CATransaction.begin()
        CATransaction.setDisableActions(true)
        scrollLayer.removeAnimation(forKey: "scroll")
        pulseContainer.removeAnimation(forKey: "pulseY")
        lineLayer.path = paths.line
        lineLayer.strokeEnd = 1
        fillLayer.path = paths.fill
        fillLayer.opacity = 1
        scrollLayer.transform = CATransform3DMakeTranslation(-stepX, 0, 0)
        scrollLayer.add(scrollAnim, forKey: "scroll")
        pulseContainer.position = CGPoint(x: width, y: pulseYValues.last ?? height)
        pulseContainer.opacity = 1
        pulseContainer.isHidden = false
        pulseContainer.add(pulseYAnim, forKey: "pulseY")
        CATransaction.commit()

        if willAnimateScale {
            startScaleDisplayLinkIfNeeded()
        }
        startHaloPulseIfNeeded()
        isDisplayingShiftedPath = true
        previousRenderScale = renderScale
        recordRendered(newData: newData)
    }

    private func recordRendered(newData: [Double]) {
        lastRenderedData = newData
        lastRenderedFrameID = frameID
        lastRenderedMaxScale = maxScale
        lastRenderedPaused = isPaused
    }

    // MARK: - CADisplayLink 仅在标尺变化时平滑变形

    private func startScaleDisplayLinkIfNeeded() {
        guard !isPaused, window != nil, scaleDisplayLink == nil else { return }
        let link = self.displayLink(target: self, selector: #selector(handleScaleDisplayLinkFrame))
        link.add(to: .main, forMode: .common)
        scaleDisplayLink = link
    }

    private func stopScaleDisplayLink() {
        scaleDisplayLink?.invalidate()
        scaleDisplayLink = nil
    }

    @objc private func handleScaleDisplayLinkFrame() {
        guard !isPaused, isScaleAnimating, bounds.width > 4, bounds.height > 8, activeData.count > 1 else {
            isScaleAnimating = false
            stopScaleDisplayLink()
            return
        }

        let elapsed = CACurrentMediaTime() - scaleAnimationStartTime
        let progress = min(max(elapsed / max(scaleAnimationDuration, 0.001), 0), 1)
        let easedProgress = 0.5 - cos(progress * .pi) * 0.5
        let scale = scaleAnimationFrom + (scaleAnimationTo - scaleAnimationFrom) * easedProgress
        let nextScale = max(scale, 1)
        currentRenderedScale = nextScale

        let curvePoints = makeCurvePoints(
            data: activeData,
            stepX: activeStepX,
            drawShift: activeDrawShift,
            height: bounds.height,
            scale: nextScale
        )
        let paths = makePaths(curvePoints: curvePoints, height: bounds.height)

        CATransaction.begin()
        CATransaction.setDisableActions(true)
        lineLayer.path = paths.line
        fillLayer.path = paths.fill
        CATransaction.commit()

        if progress >= 1 {
            isScaleAnimating = false
            currentRenderedScale = max(scaleAnimationTo, 1)
            stopScaleDisplayLink()
        }
    }

    // MARK: - 动态网格与 Y 轴刻度平滑动画

    private func updateScaleGrid(scale: Double, width: CGFloat, height: CGFloat, animated: Bool) {
        guard width > 0, height > 0 else { return }
        let size = CGSize(width: width, height: height)
        guard lastRenderedGridScale != scale || lastRenderedGridSize != size || lastRenderedGridStyle != scaleStyle else {
            return
        }
        lastRenderedGridScale = scale
        lastRenderedGridSize = size
        lastRenderedGridStyle = scaleStyle

        CATransaction.begin()
        CATransaction.setDisableActions(true)
        gridLineLayer.frame = CGRect(x: 0, y: 0, width: width, height: height)
        gridLabelLayer.frame = CGRect(x: 0, y: 0, width: width, height: height)

        let tickValues = niceGridTickValues(for: scale, splitNumber: 4)
        let labelValues = filteredLabelValues(tickValues: tickValues, scale: scale, height: height)
        let tickSet = Set(tickValues.map(gridKey))
        let labelSet = Set(labelValues.map(gridKey))

        for key in gridLineLayers.keys where !tickSet.contains(key) {
            if let layer = gridLineLayers.removeValue(forKey: key) {
                fadeOutAndRemove(layer, duration: animated ? 0.2 : 0)
            }
        }
        for key in gridLabelLayers.keys where !labelSet.contains(key) {
            if let layer = gridLabelLayers.removeValue(forKey: key) {
                fadeOutAndRemove(layer, duration: animated ? 0.2 : 0)
            }
        }

        let lineColor = (gridStrokeColor.usingColorSpace(.sRGB) ?? gridStrokeColor).cgColor
        let labelColor = NSColor.white.withAlphaComponent(0.64).cgColor
        let backingScale = window?.backingScaleFactor ?? NSScreen.main?.backingScaleFactor ?? 2.0

        for value in tickValues {
            let y = calculateY(value: value, height: height, scale: scale)
            let linePath = CGMutablePath()
            linePath.move(to: CGPoint(x: 0, y: y))
            linePath.addLine(to: CGPoint(x: width, y: y))

            let key = gridKey(value)
            let line = gridLineLayers[key] ?? CAShapeLayer()
            let oldPath = line.presentation()?.path ?? line.path
            line.path = linePath
            line.strokeColor = lineColor
            line.lineWidth = 0.75
            line.lineDashPattern = [3, 3]
            line.fillColor = nil
            if line.superlayer == nil {
                line.opacity = animated ? 0 : 1
                gridLineLayer.addSublayer(line)
                gridLineLayers[key] = line
                if animated { animateOpacity(layer: line, from: 0, to: 1, duration: 0.2) }
            } else if animated, let oldPath {
                animatePath(layer: line, from: oldPath, to: linePath, duration: 0.28)
            }

            guard labelValues.contains(where: { abs($0 - value) < 0.000_001 }) else { continue }

            let label = gridLabelLayers[key] ?? CATextLayer()
            label.contentsScale = backingScale
            label.string = formatTick(value)
            label.font = NSFont.monospacedDigitSystemFont(ofSize: 8.5, weight: .medium)
            label.fontSize = 8.5
            label.foregroundColor = labelColor
            label.alignmentMode = .left
            label.truncationMode = .end
            let rawLabelY = y - gridLabelHeight - gridLabelLineGap
            let labelY = min(max(0, rawLabelY), max(0, height - gridLabelHeight))
            let newFrame = CGRect(
                x: gridLabelLeading,
                y: labelY,
                width: min(70, max(width - gridLabelLeading, 0)),
                height: gridLabelHeight
            )
            let oldFrame = label.presentation()?.frame ?? label.frame
            label.frame = newFrame
            if label.superlayer == nil {
                label.opacity = animated ? 0 : 1
                gridLabelLayer.addSublayer(label)
                gridLabelLayers[key] = label
                if animated { animateOpacity(layer: label, from: 0, to: 1, duration: 0.2) }
            } else if animated, oldFrame != .zero {
                animateFrame(layer: label, from: oldFrame, to: newFrame, duration: 0.28)
            }
        }
        CATransaction.commit()
    }

    private func animatePath(layer: CAShapeLayer, from: CGPath, to: CGPath, duration: CFTimeInterval) {
        let anim = CABasicAnimation(keyPath: "path")
        anim.fromValue = from
        anim.toValue = to
        anim.duration = duration
        anim.timingFunction = CAMediaTimingFunction(name: .easeInEaseOut)
        layer.add(anim, forKey: "pathMove")
    }

    private func animateFrame(layer: CALayer, from: CGRect, to: CGRect, duration: CFTimeInterval) {
        let boundsAnim = CABasicAnimation(keyPath: "bounds")
        boundsAnim.fromValue = CGRect(origin: .zero, size: from.size)
        boundsAnim.toValue = CGRect(origin: .zero, size: to.size)
        boundsAnim.duration = duration
        boundsAnim.timingFunction = CAMediaTimingFunction(name: .easeInEaseOut)
        layer.add(boundsAnim, forKey: "boundsMove")

        let posAnim = CABasicAnimation(keyPath: "position")
        posAnim.fromValue = CGPoint(x: from.midX, y: from.midY)
        posAnim.toValue = CGPoint(x: to.midX, y: to.midY)
        posAnim.duration = duration
        posAnim.timingFunction = CAMediaTimingFunction(name: .easeInEaseOut)
        layer.add(posAnim, forKey: "positionMove")
    }

    private func animateOpacity(layer: CALayer, from: Float, to: Float, duration: CFTimeInterval) {
        let anim = CABasicAnimation(keyPath: "opacity")
        anim.fromValue = from
        anim.toValue = to
        anim.duration = duration
        anim.timingFunction = CAMediaTimingFunction(name: .easeInEaseOut)
        layer.opacity = to
        layer.add(anim, forKey: "opacity")
    }

    private func fadeOutAndRemove(_ layer: CALayer, duration: CFTimeInterval) {
        guard duration > 0 else {
            layer.removeFromSuperlayer()
            return
        }
        CATransaction.begin()
        CATransaction.setCompletionBlock {
            layer.removeFromSuperlayer()
        }
        animateOpacity(layer: layer, from: layer.presentation()?.opacity ?? layer.opacity, to: 0, duration: duration)
        CATransaction.commit()
    }

    private func niceGridTickValues(for scale: Double, splitNumber: Int) -> [Double] {
        let topValue = max(scale, 1)
        let rawStep = topValue / Double(max(splitNumber, 1))
        let exponent = floor(log10(rawStep))
        let magnitude = pow(10, exponent)
        let normalized = rawStep / magnitude
        let niceNormalized: Double = normalized < 1.5 ? 1 : (normalized < 2.5 ? 2 : (normalized < 4 ? 3 : (normalized < 7 ? 5 : 10)))
        let interval = niceNormalized * magnitude
        let precision = max(0, -Int(floor(log10(interval)))) + 2
        let multiplier = pow(10, Double(precision))
        let roundVal: (Double) -> Double = { ($0 * multiplier).rounded() / multiplier }

        let niceMax = roundVal(floor(topValue / interval) * interval)
        var values: [Double] = []
        var tick = 0.0
        while tick <= niceMax {
            values.append(tick)
            tick = roundVal(tick + interval)
        }
        if topValue > (values.last ?? niceMax) {
            values.append(topValue)
        }
        return values.sorted(by: >)
    }

    private func filteredLabelValues(tickValues: [Double], scale: Double, height: CGFloat) -> [Double] {
        guard tickValues.count > 1,
              let topTick = tickValues.first,
              abs(topTick - max(scale, 1)) < 0.000_001 else {
            return tickValues
        }
        let nextTick = tickValues[1]
        let topY = calculateY(value: topTick, height: height, scale: scale)
        let nextY = calculateY(value: nextTick, height: height, scale: scale)
        if abs(nextY - topY) < gridLabelHeight {
            return tickValues.filter { abs($0 - nextTick) >= 0.000_001 }
        }
        return tickValues
    }

    private func gridKey(_ value: Double) -> Double {
        (value * 1_000).rounded() / 1_000
    }

    private func formatTick(_ value: Double) -> String {
        switch scaleStyle {
        case .count:
            return "\(Int(value.rounded()))"
        case .byteRate:
            if value < 1024 { return "\(Int(value.rounded())) B" }
            let kb = value / 1024
            if kb < 1024 { return String(format: kb >= 100 ? "%.0f K" : "%.1f K", kb) }
            let mb = kb / 1024
            return String(format: mb >= 100 ? "%.0f M" : "%.2f M", mb)
        }
    }

    // MARK: - 路径与平滑曲线

    private func calculateY(value: Double, height: CGFloat, scale: Double) -> CGFloat {
        let minY = chartContentTop
        let maxY = height - strokeWidth / 2
        let availableHeight = max(maxY - minY, 1)
        let ratio = max(0, min(1, value / max(scale, 1)))
        return maxY - availableHeight * CGFloat(ratio)
    }

    private func makeCurvePoints(
        data: [Double],
        stepX: CGFloat,
        drawShift: CGFloat,
        height: CGFloat,
        scale: Double
    ) -> [CGPoint] {
        let points = data.enumerated().map { idx, v in
            CGPoint(x: CGFloat(idx) * stepX, y: calculateY(value: v, height: height, scale: scale))
        }
        if drawShift > 0 {
            let bufferValue = leftBufferValue ?? data.first ?? 0
            let bufferValue2 = leftBufferValue2 ?? bufferValue
            let bufferPoint2 = CGPoint(x: -stepX, y: calculateY(value: bufferValue2, height: height, scale: scale))
            let bufferPoint = CGPoint(x: 0, y: calculateY(value: bufferValue, height: height, scale: scale))
            return [bufferPoint2, bufferPoint] + points.map { CGPoint(x: $0.x + drawShift, y: $0.y) }
        }
        return points
    }

    private func makePaths(
        curvePoints: [CGPoint],
        height: CGFloat
    ) -> (line: CGPath, fill: CGPath) {
        let linePath = CGMutablePath()
        let fillPath = CGMutablePath()
        guard let first = curvePoints.first, let last = curvePoints.last else {
            return (linePath, fillPath)
        }
        linePath.move(to: first)
        fillPath.move(to: first)
        appendSmoothCurve(to: linePath, points: curvePoints)
        appendSmoothCurve(to: fillPath, points: curvePoints)

        fillPath.addLine(to: CGPoint(x: last.x, y: height))
        fillPath.addLine(to: CGPoint(x: first.x, y: height))
        fillPath.closeSubpath()
        return (linePath, fillPath)
    }

    private func makePaths(
        data: [Double],
        stepX: CGFloat,
        drawShift: CGFloat,
        height: CGFloat,
        scale: Double
    ) -> (line: CGPath, fill: CGPath) {
        let curvePoints = makeCurvePoints(data: data, stepX: stepX, drawShift: drawShift, height: height, scale: scale)
        return makePaths(curvePoints: curvePoints, height: height)
    }

    private func curveControlPoints(for points: [CGPoint], at index: Int) -> (c1: CGPoint, c2: CGPoint) {
        let tension: CGFloat = 1.0
        let previous = index > 0 ? points[index - 1] : points[index]
        let start = points[index]
        let end = points[index + 1]
        let next = index + 2 < points.count ? points[index + 2] : end
        let minY = min(start.y, end.y)
        let maxY = max(start.y, end.y)
        let c1 = CGPoint(
            x: start.x + (end.x - previous.x) * tension / 6,
            y: min(max(start.y + (end.y - previous.y) * tension / 6, minY), maxY)
        )
        let c2 = CGPoint(
            x: end.x - (next.x - start.x) * tension / 6,
            y: min(max(end.y - (next.y - start.y) * tension / 6, minY), maxY)
        )
        return (c1, c2)
    }

    private func appendSmoothCurve(to path: CGMutablePath, points: [CGPoint]) {
        guard points.count > 1 else { return }
        for index in 0..<(points.count - 1) {
            let (c1, c2) = curveControlPoints(for: points, at: index)
            path.addCurve(to: points[index + 1], control1: c1, control2: c2)
        }
    }

    private func evaluateCurveY(points: [CGPoint], atX targetX: CGFloat) -> CGFloat {
        guard let first = points.first else { return 0 }
        guard points.count > 1, let last = points.last else { return first.y }
        if targetX <= first.x { return first.y }
        if targetX >= last.x { return last.y }

        for index in 0..<(points.count - 1) {
            let p0 = points[index]
            let p3 = points[index + 1]
            if targetX >= p0.x && targetX <= p3.x {
                let (p1, p2) = curveControlPoints(for: points, at: index)
                var lo: CGFloat = 0
                var hi: CGFloat = 1
                for _ in 0..<10 {
                    let u = (lo + hi) * 0.5
                    let m = 1 - u
                    let x = m * m * m * p0.x + 3 * m * m * u * p1.x + 3 * m * u * u * p2.x + u * u * u * p3.x
                    if x < targetX {
                        lo = u
                    } else {
                        hi = u
                    }
                }
                let u = (lo + hi) * 0.5
                let m = 1 - u
                return m * m * m * p0.y + 3 * m * m * u * p1.y + 3 * m * u * u * p2.y + u * u * u * p3.y
            }
        }
        return last.y
    }
}

struct OverviewTrafficSample: Equatable {
    let upRate: Double
    let downRate: Double
}

struct OverviewTrafficDumbbellChart: View, Equatable {
    let samples: [OverviewTrafficSample]
    let isActive: Bool
    let uploadTint: Color
    let downloadTint: Color
    var minimumScale: Double = 1024
    var height: CGFloat = 84

    var body: some View {
        OverviewTrafficDumbbellRepresentable(
            samples: samples,
            isActive: isActive,
            uploadTint: uploadTint,
            downloadTint: downloadTint,
            minimumScale: minimumScale
        )
        .frame(maxWidth: .infinity)
        .frame(height: height)
        .allowsHitTesting(false)
    }
}

private struct OverviewTrafficDumbbellRepresentable: NSViewRepresentable {
    let samples: [OverviewTrafficSample]
    let isActive: Bool
    let uploadTint: Color
    let downloadTint: Color
    let minimumScale: Double

    func makeNSView(context: Context) -> OverviewTrafficDumbbellNSView {
        let view = OverviewTrafficDumbbellNSView()
        view.uploadNSColor = NSColor(uploadTint)
        view.downloadNSColor = NSColor(downloadTint)
        view.minimumScale = minimumScale
        return view
    }

    func updateNSView(_ nsView: OverviewTrafficDumbbellNSView, context: Context) {
        nsView.uploadNSColor = NSColor(uploadTint)
        nsView.downloadNSColor = NSColor(downloadTint)
        nsView.minimumScale = minimumScale
        nsView.apply(samples: samples, isActive: isActive)
    }
}

/// Core Animation 胶囊流量图：用 30 组复用 CALayer + CASpringAnimation 在渲染服务侧执行弹簧动画，
/// 完整保留弹性起伏效果，同时彻底消除 90 个 SwiftUI 动画视图与 `.drawingGroup()` 离屏光栅化开销。
private final class OverviewTrafficDumbbellNSView: NSView {
    var uploadNSColor: NSColor = .white
    var downloadNSColor: NSColor = NSColor(red: 1.0, green: 0.88, blue: 0.45, alpha: 1.0)
    var minimumScale: Double = 1024

    override var isFlipped: Bool { true }

    private let slotCount = 30
    private let midLineLayer = CAShapeLayer()
    private var slots: [SlotLayers] = []
    private var lastLaidOutSize: CGSize = .zero
    private var lastSamples: [OverviewTrafficSample] = []
    private var lastIsActive: Bool = false
    private var hasRenderedInitial = false

    private struct SlotLayers {
        let capsule: CAGradientLayer
        let topDot: CALayer
        let bottomDot: CALayer
    }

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
        guard let hostLayer = layer else { return }

        midLineLayer.fillColor = nil
        midLineLayer.strokeColor = NSColor.white.withAlphaComponent(0.22).cgColor
        midLineLayer.lineWidth = 0.5
        midLineLayer.lineDashPattern = [3, 3]
        hostLayer.addSublayer(midLineLayer)

        slots.reserveCapacity(slotCount)
        for _ in 0..<slotCount {
            let capsule = CAGradientLayer()
            capsule.startPoint = CGPoint(x: 0.5, y: 0.0)
            capsule.endPoint = CGPoint(x: 0.5, y: 1.0)
            capsule.masksToBounds = true
            hostLayer.addSublayer(capsule)

            let topDot = CALayer()
            topDot.masksToBounds = true
            hostLayer.addSublayer(topDot)

            let bottomDot = CALayer()
            bottomDot.masksToBounds = true
            hostLayer.addSublayer(bottomDot)

            slots.append(SlotLayers(capsule: capsule, topDot: topDot, bottomDot: bottomDot))
        }
    }

    override func layout() {
        super.layout()
        guard bounds.width > 4, bounds.height > 8 else { return }
        let sizeChanged = bounds.size != lastLaidOutSize
        guard sizeChanged || !hasRenderedInitial else { return }
        lastLaidOutSize = bounds.size
        updateMidLine()
        renderSlots(samples: lastSamples, isActive: lastIsActive, animated: false)
        hasRenderedInitial = true
    }

    func apply(samples: [OverviewTrafficSample], isActive: Bool) {
        let changed = samples != lastSamples || isActive != lastIsActive
        lastSamples = samples
        lastIsActive = isActive
        guard bounds.width > 4, bounds.height > 8 else {
            needsLayout = true
            return
        }
        if !hasRenderedInitial {
            lastLaidOutSize = bounds.size
            updateMidLine()
            renderSlots(samples: samples, isActive: isActive, animated: false)
            hasRenderedInitial = true
            return
        }
        guard changed else { return }
        renderSlots(samples: samples, isActive: isActive, animated: true)
    }

    private func updateMidLine() {
        let midY = bounds.height / 2
        let path = CGMutablePath()
        path.move(to: CGPoint(x: 0, y: midY))
        path.addLine(to: CGPoint(x: bounds.width, y: midY))
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        midLineLayer.frame = bounds
        midLineLayer.path = path
        CATransaction.commit()
    }

    private func extent(for rate: Double, scaleMax: Double, maxHalfSpan: CGFloat) -> CGFloat {
        guard rate > 0, scaleMax > 0 else { return 0 }
        let ratio = min(1, max(0, rate / scaleMax))
        let curved = pow(ratio, 0.52)
        return max(maxHalfSpan * 0.16, CGFloat(curved) * maxHalfSpan)
    }

    private func makeSpring(keyPath: String, from: Any, to: Any) -> CASpringAnimation {
        // 对齐 SwiftUI .spring(response: 0.42, dampingFraction: 0.78)
        let anim = CASpringAnimation(keyPath: keyPath)
        anim.mass = 1.0
        anim.stiffness = 223.8
        anim.damping = 23.34
        anim.fromValue = from
        anim.toValue = to
        anim.duration = anim.settlingDuration
        return anim
    }

    private func renderSlots(samples: [OverviewTrafficSample], isActive: Bool, animated: Bool) {
        let midY = bounds.height / 2
        let pad: CGFloat = 6
        let horizontalPad: CGFloat = 14
        let usableW = max(1, bounds.width - horizontalPad * 2)
        let dotSize = min(7.0, max(4.5, (usableW / CGFloat(slotCount)) * 0.52))
        let halfDot = dotSize / 2
        let maxHalfSpan = max(4, midY - pad - halfDot)
        let stepX = slotCount > 1 ? (usableW - dotSize) / CGFloat(slotCount - 1) : 0
        let activeCount = isActive ? min(samples.count, slotCount) : 0

        let scaleMax = max(
            minimumScale,
            samples.map(\.upRate).max() ?? 0,
            samples.map(\.downRate).max() ?? 0
        ) * 1.15

        let upSRGB = uploadNSColor.usingColorSpace(.sRGB) ?? uploadNSColor
        let downSRGB = downloadNSColor.usingColorSpace(.sRGB) ?? downloadNSColor
        let whiteSRGB = NSColor.white.usingColorSpace(.sRGB) ?? .white
        let clearCG = NSColor.clear.cgColor

        let bothColors: [CGColor] = [
            upSRGB.withAlphaComponent(0.36).cgColor,
            downSRGB.withAlphaComponent(0.36).cgColor,
        ]
        let upOnlyColors: [CGColor] = [
            upSRGB.withAlphaComponent(0.38).cgColor,
            upSRGB.withAlphaComponent(0.24).cgColor,
        ]
        let downOnlyColors: [CGColor] = [
            downSRGB.withAlphaComponent(0.24).cgColor,
            downSRGB.withAlphaComponent(0.38).cgColor,
        ]
        let idleSampleColors: [CGColor] = [
            whiteSRGB.withAlphaComponent(0.48).cgColor,
            whiteSRGB.withAlphaComponent(0.48).cgColor,
        ]
        let emptySlotColors: [CGColor] = [
            whiteSRGB.withAlphaComponent(0.30).cgColor,
            whiteSRGB.withAlphaComponent(0.30).cgColor,
        ]
        let upDotCG = upSRGB.cgColor
        let downDotCG = downSRGB.cgColor
        let neutralDotCG = whiteSRGB.withAlphaComponent(0.50).cgColor

        let dotBounds = CGRect(x: 0, y: 0, width: dotSize, height: dotSize)

        CATransaction.begin()
        CATransaction.setDisableActions(true)

        for slotIndex in 0..<slotCount {
            let slot = slots[slotIndex]
            let sampleIndex = slotIndex - (slotCount - activeCount)
            let sample: OverviewTrafficSample? = (sampleIndex >= 0 && sampleIndex < activeCount)
                ? samples[samples.count - activeCount + sampleIndex]
                : nil

            let x = horizontalPad + halfDot + CGFloat(slotIndex) * stepX
            let upExtent = sample.map { extent(for: $0.upRate, scaleMax: scaleMax, maxHalfSpan: maxHalfSpan) } ?? 0
            let downExtent = sample.map { extent(for: $0.downRate, scaleMax: scaleMax, maxHalfSpan: maxHalfSpan) } ?? 0
            let topY = midY - upExtent
            let bottomY = midY + downExtent
            let barHeight = max(dotSize, (bottomY - topY) + dotSize)
            let barCenterY = (topY + bottomY) / 2
            let hasUp = upExtent > 0
            let hasDown = downExtent > 0

            let targetCapsuleBounds = CGRect(x: 0, y: 0, width: dotSize, height: barHeight)
            let targetCapsulePos = CGPoint(x: x, y: barCenterY)
            let targetTopPos = CGPoint(x: x, y: topY)
            let targetBottomPos = CGPoint(x: x, y: bottomY)

            let capsuleColors: [CGColor] = {
                if hasUp && hasDown { return bothColors }
                if hasUp { return upOnlyColors }
                if hasDown { return downOnlyColors }
                return sample == nil ? emptySlotColors : idleSampleColors
            }()

            let topColor: CGColor = hasUp ? upDotCG : (hasDown ? neutralDotCG : clearCG)
            let bottomColor: CGColor = hasDown ? downDotCG : (hasUp ? neutralDotCG : clearCG)
            let topOpacity: Float = (hasUp || hasDown) ? 1.0 : 0.0
            let bottomOpacity: Float = (hasUp || hasDown) ? 1.0 : 0.0

            if animated {
                let prevCapBounds = slot.capsule.presentation()?.bounds ?? slot.capsule.bounds
                let prevCapPos = slot.capsule.presentation()?.position ?? slot.capsule.position
                let prevTopPos = slot.topDot.presentation()?.position ?? slot.topDot.position
                let prevBotPos = slot.bottomDot.presentation()?.position ?? slot.bottomDot.position

                if abs(prevCapBounds.height - barHeight) > 0.25 {
                    slot.capsule.add(makeSpring(keyPath: "bounds.size.height", from: prevCapBounds.height, to: barHeight), forKey: "springHeight")
                }
                if abs(prevCapPos.y - barCenterY) > 0.25 {
                    slot.capsule.add(makeSpring(keyPath: "position.y", from: prevCapPos.y, to: barCenterY), forKey: "springY")
                }
                if abs(prevTopPos.y - topY) > 0.25 {
                    slot.topDot.add(makeSpring(keyPath: "position.y", from: prevTopPos.y, to: topY), forKey: "springY")
                }
                if abs(prevBotPos.y - bottomY) > 0.25 {
                    slot.bottomDot.add(makeSpring(keyPath: "position.y", from: prevBotPos.y, to: bottomY), forKey: "springY")
                }

                let prevTopOpacity = slot.topDot.presentation()?.opacity ?? slot.topDot.opacity
                if abs(prevTopOpacity - topOpacity) > 0.01 {
                    let fade = CABasicAnimation(keyPath: "opacity")
                    fade.fromValue = prevTopOpacity
                    fade.toValue = topOpacity
                    fade.duration = 0.25
                    fade.timingFunction = CAMediaTimingFunction(name: .easeInEaseOut)
                    slot.topDot.add(fade, forKey: "fadeOpacity")
                }
                let prevBotOpacity = slot.bottomDot.presentation()?.opacity ?? slot.bottomDot.opacity
                if abs(prevBotOpacity - bottomOpacity) > 0.01 {
                    let fade = CABasicAnimation(keyPath: "opacity")
                    fade.fromValue = prevBotOpacity
                    fade.toValue = bottomOpacity
                    fade.duration = 0.25
                    fade.timingFunction = CAMediaTimingFunction(name: .easeInEaseOut)
                    slot.bottomDot.add(fade, forKey: "fadeOpacity")
                }
            } else {
                slot.capsule.removeAllAnimations()
                slot.topDot.removeAllAnimations()
                slot.bottomDot.removeAllAnimations()
            }

            slot.capsule.cornerRadius = halfDot
            slot.capsule.bounds = targetCapsuleBounds
            slot.capsule.position = targetCapsulePos
            slot.capsule.colors = capsuleColors

            slot.topDot.cornerRadius = halfDot
            slot.topDot.bounds = dotBounds
            slot.topDot.position = targetTopPos
            slot.topDot.backgroundColor = topColor
            slot.topDot.opacity = topOpacity

            slot.bottomDot.cornerRadius = halfDot
            slot.bottomDot.bounds = dotBounds
            slot.bottomDot.position = targetBottomPos
            slot.bottomDot.backgroundColor = bottomColor
            slot.bottomDot.opacity = bottomOpacity
        }

        CATransaction.commit()
    }
}

private struct OverviewRatioRingSegment: Identifiable {
    let id: Int
    let value: Double
    let tint: Color

    var gradient: LinearGradient {
        LinearGradient(
            colors: [tint.opacity(0.68), tint],
            startPoint: .top,
            endPoint: .bottom
        )
    }
}

struct OverviewRatioRing: View, @MainActor Equatable {
    let segments: [(value: Double, color: Color)]
    var lineWidth: CGFloat = 11
    var size: CGFloat = 46
    var segmentGap: CGFloat = 3
    var endCornerRadius: CGFloat = 3

    static func == (lhs: OverviewRatioRing, rhs: OverviewRatioRing) -> Bool {
        guard lhs.segments.count == rhs.segments.count,
              lhs.lineWidth == rhs.lineWidth,
              lhs.size == rhs.size,
              lhs.segmentGap == rhs.segmentGap,
              lhs.endCornerRadius == rhs.endCornerRadius else { return false }
        for (a, b) in zip(lhs.segments, rhs.segments) {
            if a.value != b.value || a.color != b.color { return false }
        }
        return true
    }

    private var chartSegments: [OverviewRatioRingSegment] {
        let total = segments.reduce(0.0) { $0 + max(0, $1.value) }
        guard total > 0 else {
            return segments.enumerated().map { idx, item in
                OverviewRatioRingSegment(id: idx, value: 1, tint: item.color)
            }
        }
        return segments.enumerated().compactMap { idx, item in
            let v = max(0, item.value)
            guard v > 0 else { return nil }
            return OverviewRatioRingSegment(id: idx, value: v, tint: item.color)
        }
    }

    var body: some View {
        Chart(chartSegments) { segment in
            SectorMark(
                angle: .value("Total", segment.value),
                innerRadius: .fixed(max(1, (size - lineWidth * 2) / 2)),
                outerRadius: .fixed(size / 2),
                angularInset: segmentGap
            )
            .cornerRadius(endCornerRadius)
            .foregroundStyle(segment.gradient)
        }
        .frame(width: size, height: size)
        .chartLegend(.hidden)
        .chartBackground { _ in Color.clear }
        .accessibilityHidden(true)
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

struct OverviewLatencyStatistics: Equatable {
    let min: Int
    let avg: Int
    let max: Int
}

struct OverviewLatencyTooltipState: Equatable {
    let id: String
    let value: Int
    let position: CGPoint
}

struct OverviewLatencyTooltipView: View {
    let value: Int

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 2) {
            OverviewNumericText(
                text: "\(value)",
                font: .system(size: 11, weight: .semibold),
                color: .white
            )
            Text("ms")
                .font(.system(size: 10, weight: .medium))
                .foregroundStyle(.white.opacity(0.76))
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        // 交给系统液态玻璃：描边、高光、阴影都由材质自己渲染。
        // 原先的黑底 + stroke + shadow 是手绘的，和卡片自身的玻璃质感不一致，
        // 也给滚动时多加了一层离屏阴影。
        .glassEffect(.regular, in: .rect(cornerRadius: 10, style: .continuous))
    }
}

struct OverviewLatencyRangeBar: View {
    let statistics: OverviewLatencyStatistics?
    var itemID: String = ""
    var coordinateSpaceName: String = "overviewLatencyCard"
    var onHoverAverage: ((String, OverviewLatencyTooltipState?) -> Void)? = nil
    private let minimumSegmentWidth: CGFloat = 6
    private let rangeBoundaries = [0, 50, 100, 200, 500, 1_000, 1_500, 2_000]

    var body: some View {
        GeometryReader { proxy in
            let width = proxy.size.width
            let seg = segment(for: width)
            let avgPos = position(for: statistics?.avg, in: width)

            ZStack(alignment: .leading) {
                ZStack(alignment: .leading) {
                    Capsule()
                        .fill(Color.white.opacity(0.20))
                        .frame(height: 8)

                    if let statistics {
                        Capsule()
                            .fill(
                                LinearGradient(
                                    colors: [barColor(statistics.min), barColor(statistics.max)],
                                    startPoint: .leading,
                                    endPoint: .trailing
                                )
                            )
                            .frame(width: seg.width, height: 8)
                            .offset(x: seg.origin)
                            .animation(.smooth(duration: 0.35), value: statistics)

                        Circle()
                            .fill(.black)
                            .frame(width: 14, height: 14)
                            .blendMode(.destinationOut)
                            .position(x: avgPos, y: proxy.size.height / 2)
                            .animation(.smooth(duration: 0.35), value: statistics)
                    }
                }
                .compositingGroup()

                if let statistics {
                    Circle()
                        .fill(.white)
                        .frame(width: 10, height: 10)
                        .frame(width: 24, height: 24)
                        .contentShape(Circle())
                        .onHover { hovering in
                            if hovering {
                                let frame = proxy.frame(in: .named(coordinateSpaceName))
                                onHoverAverage?(
                                    itemID,
                                    OverviewLatencyTooltipState(
                                        id: itemID,
                                        value: statistics.avg,
                                        position: CGPoint(x: frame.minX + avgPos, y: frame.midY - 22)
                                    )
                                )
                            } else {
                                onHoverAverage?(itemID, nil)
                            }
                        }
                        .position(x: avgPos, y: proxy.size.height / 2)
                        .animation(.smooth(duration: 0.35), value: statistics)
                        .accessibilityLabel(Text("平均延迟"))
                        .accessibilityValue(Text("\(statistics.avg) ms"))
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
        }
        .frame(height: 22)
    }

    private func barColor(_ millis: Int) -> Color {
        if millis == 0 || millis >= 800 { return Color(red: 1.0, green: 0.62, blue: 0.62) }
        if millis >= 400 { return Color(red: 1.0, green: 0.85, blue: 0.42) }
        return Color(red: 0.62, green: 0.96, blue: 0.72)
    }

    private func segment(for width: CGFloat) -> (origin: CGFloat, width: CGFloat) {
        guard let statistics, width > 0 else { return (0, 0) }
        let lowerBound = position(for: statistics.min, in: width)
        let upperBound = position(for: statistics.max, in: width)
        let segmentWidth = min(max(upperBound - lowerBound, minimumSegmentWidth), width)
        return (min(lowerBound, max(width - segmentWidth, 0)), segmentWidth)
    }

    private func position(for millis: Int?, in width: CGFloat) -> CGFloat {
        guard let millis else { return 0 }
        let range = max(displayMaximumMillis - displayMinimumMillis, 1)
        let ratio = min(max(CGFloat(millis - displayMinimumMillis) / CGFloat(range), 0), 1)
        return ratio * width
    }

    private var displayMaximumMillis: Int {
        rangeBoundaries.first { $0 >= statistics?.max ?? 0 } ?? 2_000
    }

    private var displayMinimumMillis: Int {
        rangeBoundaries.last { $0 < statistics?.min ?? 0 } ?? 0
    }
}

struct OverviewRouteFlow: Identifiable, Equatable {
    let id: String
    let source: String
    let rule: String
    let chainEntry: String
    let chainExit: String
    let count: Int
}

struct OverviewTopologyChart: View, @MainActor Equatable {
    let flows: [OverviewRouteFlow]
    var exitLabelWidthRatio: CGFloat = 0.14
    var labelFontSize: CGFloat = 6.5
    var labelFontWeight: Font.Weight = .light
    var usePrimaryLabelColor: Bool = false
    @State private var selectedRouteID: String?
    @State private var hoveredSegmentID: String?
    @State private var hoverPoint: CGPoint?

    static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.flows == rhs.flows
            && lhs.exitLabelWidthRatio == rhs.exitLabelWidthRatio
            && lhs.labelFontSize == rhs.labelFontSize
            && lhs.labelFontWeight == rhs.labelFontWeight
            && lhs.usePrimaryLabelColor == rhs.usePrimaryLabelColor
    }

    var body: some View {
        GeometryReader { proxy in
            let layout = OverviewTopologyLayout(
                flows: flows,
                size: proxy.size,
                exitLabelWidthRatio: exitLabelWidthRatio
            )
            let highlightedNodeIDs = layout.highlightedNodeIDs(for: selectedRouteID)

            ZStack {
                Canvas { context, _ in
                    for segment in layout.segments {
                        let effectiveOpacity: Double
                        if let selectedRouteID {
                            effectiveOpacity = selectedRouteID == segment.routeID ? 0.85 : 0.15
                        } else {
                            effectiveOpacity = segment.opacity
                        }
                        context.fill(
                            segment.path,
                            with: .linearGradient(
                                Gradient(colors: [
                                    segment.startColor.opacity(effectiveOpacity),
                                    segment.endColor.opacity(effectiveOpacity),
                                ]),
                                startPoint: segment.startTop,
                                endPoint: segment.endTop
                            )
                        )
                    }
                }

                ForEach(layout.nodes) { node in
                    Rectangle()
                        .fill(node.color.gradient)
                        .frame(width: node.barRect.width, height: node.barRect.height)
                        .position(x: node.barRect.midX, y: node.barRect.midY)
                        .opacity(nodeOpacity(for: node.id, highlightedNodeIDs: highlightedNodeIDs))

                    Text(node.title)
                        .font(.system(size: labelFontSize, weight: labelFontWeight))
                        .lineLimit(1)
                        .truncationMode(.tail)
                        .multilineTextAlignment(.leading)
                        .foregroundStyle(usePrimaryLabelColor ? Color.primary : Color.white)
                        .frame(width: node.labelWidth, alignment: node.labelAlignment)
                        .position(x: node.labelRect.midX, y: node.labelRect.midY)
                        .opacity(nodeOpacity(for: node.id, highlightedNodeIDs: highlightedNodeIDs))
                }

                ForEach(layout.segments.reversed()) { segment in
                    segment.path
                        .fill(Color.white.opacity(0.001))
                        .contentShape(segment.path)
                        .onTapGesture {
                            if selectedRouteID == segment.routeID {
                                selectedRouteID = nil
                                hoveredSegmentID = nil
                            } else {
                                selectedRouteID = segment.routeID
                                hoveredSegmentID = segment.id
                            }
                        }
                }

                if let selectedRouteID,
                   let hoveredSegmentID,
                   let seg = layout.segments.first(where: { $0.id == hoveredSegmentID && $0.routeID == selectedRouteID }) {
                    let anchor = hoverPoint ?? seg.midPoint
                    let marginX = min(proxy.size.width * 0.25, 90)
                    let clampedX = min(max(anchor.x, marginX), max(proxy.size.width - marginX, marginX))
                    let clampedY = min(max(anchor.y - 24, 22), max(proxy.size.height - 22, 22))
                    let fullFlow = "\(seg.sourceTitle) → \(seg.targetTitle)"
                    let flowTitle = fullFlow.count > 36 ? String(fullFlow.prefix(35)) + "…" : fullFlow

                    VStack(alignment: .leading, spacing: 1.5) {
                        Text(flowTitle)
                            .font(.system(size: 10.5, weight: .medium))
                            .foregroundStyle(.primary)
                            .lineLimit(1)
                        Text("连接数: \(seg.count)")
                            .font(.system(size: 9.5, weight: .regular).monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                    .padding(.horizontal, 9)
                    .padding(.vertical, 6)
                    .fixedSize()
                    .glassEffect(.regular, in: .rect(cornerRadius: 10, style: .continuous))
                    .position(x: clampedX, y: clampedY)
                    .allowsHitTesting(false)
                    .transition(.opacity)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .clipped()
            .onContinuousHover(coordinateSpace: .local) { phase in
                switch phase {
                case .active(let location):
                    hoverPoint = location
                    if let selectedRouteID {
                        hoveredSegmentID = layout.segments
                            .first(where: { $0.routeID == selectedRouteID && $0.path.contains(location) })?.id
                    } else {
                        hoveredSegmentID = nil
                    }
                case .ended:
                    hoverPoint = nil
                    hoveredSegmentID = nil
                }
            }
        }
    }

    private func nodeOpacity(for nodeID: String, highlightedNodeIDs: Set<String>) -> Double {
        guard selectedRouteID != nil else { return 1 }
        return highlightedNodeIDs.contains(nodeID) ? 1 : 0.28
    }
}

private struct OverviewTopologyLayout {
    struct Node: Identifiable {
        let id: String
        let title: String
        let color: Color
        let barRect: CGRect
        let labelRect: CGRect
        let labelWidth: CGFloat
        let labelAlignment: Alignment
        let lineLimit: Int
    }

    struct Segment: Identifiable {
        let id: String
        let routeID: String
        let startTop: CGPoint
        let startBottom: CGPoint
        let endTop: CGPoint
        let endBottom: CGPoint
        let startColor: Color
        let endColor: Color
        let opacity: Double
        let controlOffset: CGFloat
        let sourceNodeID: String
        let targetNodeID: String
        let sourceTitle: String
        let targetTitle: String
        let count: Int

        var midPoint: CGPoint {
            CGPoint(
                x: (startTop.x + endTop.x) / 2,
                y: (startTop.y + startBottom.y + endTop.y + endBottom.y) / 4
            )
        }

        var path: Path {
            var path = Path()
            path.move(to: startTop)
            path.addCurve(
                to: endTop,
                control1: CGPoint(x: startTop.x + controlOffset, y: startTop.y),
                control2: CGPoint(x: endTop.x - controlOffset, y: endTop.y)
            )
            path.addLine(to: endBottom)
            path.addCurve(
                to: startBottom,
                control1: CGPoint(x: endBottom.x - controlOffset, y: endBottom.y),
                control2: CGPoint(x: startBottom.x + controlOffset, y: startBottom.y)
            )
            path.closeSubpath()
            return path
        }
    }

    private struct Edge {
        let id: String
        let routeID: String
        let sourceLayer: TopologyColumn
        let sourceKey: String
        let targetLayer: TopologyColumn
        let targetKey: String
        let scaledValue: Double
        let count: Int
    }

    private struct ColumnItem {
        let id: String
        let title: String
        let value: Double
        let color: Color
        let labelAlignment: Alignment
        let sortRank: Int
    }

    private struct EdgeLayout {
        let edge: Edge
        let sourceNodeID: String
        let targetNodeID: String
        let sourceColumn: Int
        let targetColumn: Int
        let thickness: CGFloat
        var sourceOffset: CGFloat
        var targetOffset: CGFloat
    }

    private enum TopologyColumn: String {
        case source, rule, chain, exit
    }

    private struct NodeFrame {
        let id: String
        let title: String
        let color: Color
        let labelAlignment: Alignment
        let value: Double
        var minY: CGFloat
        var height: CGFloat
        var midY: CGFloat { minY + height / 2 }
    }

    let nodes: [Node]
    let segments: [Segment]

    init(flows: [OverviewRouteFlow], size: CGSize, exitLabelWidthRatio: CGFloat = 0.14) {
        let barWidth: CGFloat = 12
        let availableHeight = max(size.height, 1)
        let exitLabelReserve = min(max(size.width * exitLabelWidthRatio, 52), 84)
        let contentRightX = max(size.width - exitLabelReserve - 8, 160)
        let chartWidth = max(contentRightX, barWidth)
        let laneGap: CGFloat = 4
        let breadthStep = max((chartWidth - barWidth) / 3, 1)
        let sourceX = barWidth / 2
        let ruleX = sourceX + breadthStep
        let chainX = sourceX + breadthStep * 2
        let exitX = sourceX + breadthStep * 3
        let colors: [TopologyColumn: Color] = [
            .source: GlassCardTintPalette.topologySource,
            .rule: GlassCardTintPalette.topologyRule,
            .chain: GlassCardTintPalette.topologyChain,
            .exit: GlassCardTintPalette.topologyExit,
        ]

        let edges = Self.makeEdges(from: flows)
        let sourceValues = Self.nodeValues(edges: edges, layer: .source)
        let ruleValues = Self.nodeValues(edges: edges, layer: .rule)
        let chainValues = Self.nodeValues(edges: edges, layer: .chain)
        let exitValues = Self.nodeValues(edges: edges, layer: .exit)
        let exitDepths = Self.exitDepths(edges: edges)
        let directExitValues = exitValues.filter { exitDepths[$0.key] == 2 }
        let leafExitValues = exitValues.filter { exitDepths[$0.key] == 3 }
        let sourceItems = sourceValues.map {
            ColumnItem(id: Self.nodeID(layer: .source, key: $0.key, exitDepth: nil), title: $0.key, value: $0.value, color: colors[.source]!, labelAlignment: .leading, sortRank: 0)
        }
        let ruleItems = ruleValues.map {
            ColumnItem(id: Self.nodeID(layer: .rule, key: $0.key, exitDepth: nil), title: $0.key, value: $0.value, color: colors[.rule]!, labelAlignment: .leading, sortRank: 0)
        }
        let chainItems = chainValues.map {
            ColumnItem(id: Self.nodeID(layer: .chain, key: $0.key, exitDepth: nil), title: $0.key, value: $0.value, color: colors[.chain]!, labelAlignment: .leading, sortRank: 0)
        }
        let directExitItems = directExitValues.map {
            ColumnItem(id: Self.nodeID(layer: .exit, key: $0.key, exitDepth: 2), title: $0.key, value: $0.value, color: colors[.exit]!, labelAlignment: .leading, sortRank: 1)
        }
        let leafExitItems = leafExitValues.map {
            ColumnItem(id: Self.nodeID(layer: .exit, key: $0.key, exitDepth: 3), title: $0.key, value: $0.value, color: colors[.exit]!, labelAlignment: .leading, sortRank: 0)
        }
        let midItems = (chainItems + directExitItems).sorted {
            $0.sortRank != $1.sortRank ? $0.sortRank < $1.sortRank : $0.title.localizedStandardCompare($1.title) == .orderedAscending
        }
        let maxNodesInColumn = max(sourceItems.count, ruleItems.count, midItems.count, leafExitItems.count)
        let effectiveLaneGap: CGFloat = maxNodesInColumn > 1
            ? min(laneGap, (availableHeight * 0.28) / CGFloat(maxNodesInColumn - 1))
            : laneGap
        let thicknessScale = Self.minimumScale(columns: [sourceItems, ruleItems, midItems, leafExitItems], availableHeight: availableHeight, laneGap: effectiveLaneGap)
        var columns = [
            Self.makeInitialFrames(items: sourceItems, scale: thicknessScale),
            Self.makeInitialFrames(items: ruleItems, scale: thicknessScale),
            Self.makeInitialFrames(items: midItems, scale: thicknessScale),
            Self.makeInitialFrames(items: leafExitItems, scale: thicknessScale),
        ]
        Self.resolveCollisions(columns: &columns, laneGap: effectiveLaneGap, availableHeight: availableHeight)
        let edgeLayouts = Self.makeEdgeLayouts(edges: edges, exitDepths: exitDepths, scale: thicknessScale)
        var alpha: CGFloat = 1
        for _ in 0..<32 {
            alpha *= 0.99
            Self.relaxRightToLeft(columns: &columns, edgeLayouts: edgeLayouts, alpha: alpha)
            Self.resolveCollisions(columns: &columns, laneGap: effectiveLaneGap, availableHeight: availableHeight)
            Self.relaxLeftToRight(columns: &columns, edgeLayouts: edgeLayouts, alpha: alpha)
            Self.resolveCollisions(columns: &columns, laneGap: effectiveLaneGap, availableHeight: availableHeight)
        }
        for columnIndex in columns.indices {
            Self.distributeColumnVertically(frames: &columns[columnIndex], availableHeight: availableHeight, laneGap: effectiveLaneGap)
        }

        let sourceFrames = columns[0]
        let ruleFrames = columns[1]
        let midFrames = columns[2]
        let exitFrames = columns[3]

        nodes = Self.makeNodes(frames: sourceFrames, x: sourceX, nextX: ruleX, barWidth: barWidth, availableWidth: size.width, availableHeight: availableHeight, externalExitLabels: false)
            + Self.makeNodes(frames: ruleFrames, x: ruleX, nextX: chainX, barWidth: barWidth, availableWidth: size.width, availableHeight: availableHeight, externalExitLabels: false)
            + Self.makeNodes(frames: midFrames, x: chainX, nextX: exitX, barWidth: barWidth, availableWidth: size.width, availableHeight: availableHeight, externalExitLabels: false)
            + Self.makeNodes(frames: exitFrames, x: exitX, nextX: size.width, barWidth: barWidth, availableWidth: size.width, availableHeight: availableHeight, externalExitLabels: true)

        let frameMaps: [TopologyColumn: [String: NodeFrame]] = [
            .source: Dictionary(uniqueKeysWithValues: sourceFrames.map { ($0.id, $0) }),
            .rule: Dictionary(uniqueKeysWithValues: ruleFrames.map { ($0.id, $0) }),
            .chain: Dictionary(uniqueKeysWithValues: midFrames.filter { $0.id.hasPrefix("chain|") }.map { ($0.id, $0) }),
            .exit: Dictionary(uniqueKeysWithValues: (midFrames.filter { $0.id.hasPrefix("exit-mid|") } + exitFrames).map { ($0.id, $0) }),
        ]
        let xMap: [String: CGFloat] = ["source": sourceX, "rule": ruleX, "mid": chainX, "exit": exitX]
        let resolvedEdgeLayouts = Self.resolveEdgeDepths(edgeLayouts, columns: columns)

        var builtSegments: [Segment] = []
        for edgeLayout in resolvedEdgeLayouts {
            guard
                let sourceFrame = frameMaps[edgeLayout.edge.sourceLayer]?[edgeLayout.sourceNodeID],
                let targetFrame = frameMaps[edgeLayout.edge.targetLayer]?[edgeLayout.targetNodeID],
                let sx = xMap[Self.columnXKey(edgeLayout.sourceColumn)],
                let tx = xMap[Self.columnXKey(edgeLayout.targetColumn)]
            else { continue }
            let sourceTopY = sourceFrame.minY + edgeLayout.sourceOffset
            let targetTopY = targetFrame.minY + edgeLayout.targetOffset
            let horizontalDistance = max(tx - sx - barWidth, 1)
            let controlOffset = min(horizontalDistance * 0.5, 52)
            builtSegments.append(
                Segment(
                    id: edgeLayout.edge.id,
                    routeID: edgeLayout.edge.routeID,
                    startTop: CGPoint(x: sx + barWidth / 2, y: sourceTopY),
                    startBottom: CGPoint(x: sx + barWidth / 2, y: sourceTopY + edgeLayout.thickness),
                    endTop: CGPoint(x: tx - barWidth / 2, y: targetTopY),
                    endBottom: CGPoint(x: tx - barWidth / 2, y: targetTopY + edgeLayout.thickness),
                    startColor: colors[edgeLayout.edge.sourceLayer]!,
                    endColor: colors[edgeLayout.edge.targetLayer]!,
                    opacity: 0.52,
                    controlOffset: controlOffset,
                    sourceNodeID: edgeLayout.sourceNodeID,
                    targetNodeID: edgeLayout.targetNodeID,
                    sourceTitle: edgeLayout.edge.sourceKey,
                    targetTitle: edgeLayout.edge.targetKey,
                    count: edgeLayout.edge.count
                )
            )
        }
        segments = builtSegments
    }

    func highlightedNodeIDs(for routeID: String?) -> Set<String> {
        guard let routeID else { return [] }
        return Set(segments.filter { $0.routeID == routeID }.flatMap { [$0.sourceNodeID, $0.targetNodeID] })
    }

    private static func makeEdges(from flows: [OverviewRouteFlow]) -> [Edge] {
        flows.flatMap { flow in
            let scaledValue = log10(Double(flow.count) + 1) * 10
            if flow.chainEntry.isEmpty {
                return [
                    Edge(id: "\(flow.id)-source-rule", routeID: flow.id, sourceLayer: .source, sourceKey: flow.source, targetLayer: .rule, targetKey: flow.rule, scaledValue: scaledValue, count: flow.count),
                    Edge(id: "\(flow.id)-rule-exit", routeID: flow.id, sourceLayer: .rule, sourceKey: flow.rule, targetLayer: .exit, targetKey: flow.chainExit, scaledValue: scaledValue, count: flow.count),
                ]
            }
            return [
                Edge(id: "\(flow.id)-source-rule", routeID: flow.id, sourceLayer: .source, sourceKey: flow.source, targetLayer: .rule, targetKey: flow.rule, scaledValue: scaledValue, count: flow.count),
                Edge(id: "\(flow.id)-rule-chain", routeID: flow.id, sourceLayer: .rule, sourceKey: flow.rule, targetLayer: .chain, targetKey: flow.chainEntry, scaledValue: scaledValue, count: flow.count),
                Edge(id: "\(flow.id)-chain-exit", routeID: flow.id, sourceLayer: .chain, sourceKey: flow.chainEntry, targetLayer: .exit, targetKey: flow.chainExit, scaledValue: scaledValue, count: flow.count),
            ]
        }
    }

    private static func nodeValues(edges: [Edge], layer: TopologyColumn) -> [(key: String, value: Double)] {
        var incoming = [String: Double]()
        var outgoing = [String: Double]()
        for edge in edges {
            if edge.sourceLayer == layer { outgoing[edge.sourceKey, default: 0] += edge.scaledValue }
            if edge.targetLayer == layer { incoming[edge.targetKey, default: 0] += edge.scaledValue }
        }
        let keys = Set(incoming.keys).union(outgoing.keys).filter { !$0.isEmpty }
        return keys.map { key in
            let val: Double
            switch layer {
            case .source: val = outgoing[key, default: 0]
            case .exit: val = incoming[key, default: 0]
            case .rule, .chain: val = max(incoming[key, default: 0], outgoing[key, default: 0])
            }
            return (key, val)
        }
        .filter { $0.value > 0 }
        .sorted { $0.key.localizedStandardCompare($1.key) == .orderedAscending }
    }

    private static func nodeID(layer: TopologyColumn, key: String, exitDepth: Int?) -> String {
        switch layer {
        case .source, .rule, .chain: "\(layer.rawValue)|\(key)"
        case .exit: exitDepth == 2 ? "exit-mid|\(key)" : "exit|\(key)"
        }
    }

    private static func exitDepths(edges: [Edge]) -> [String: Int] {
        var depths = [String: Int]()
        for edge in edges where edge.targetLayer == .exit {
            depths[edge.targetKey] = max(depths[edge.targetKey] ?? 0, edge.sourceLayer == .chain ? 3 : 2)
        }
        return depths
    }

    private static func minimumScale(columns: [[ColumnItem]], availableHeight: CGFloat, laneGap: CGFloat) -> CGFloat {
        let scales = columns.compactMap { items -> CGFloat? in
            guard !items.isEmpty else { return nil }
            let total = items.reduce(0.0) { $0 + $1.value }
            guard total > 0 else { return nil }
            let usable = max(availableHeight - CGFloat(max(items.count - 1, 0)) * laneGap, 1)
            return usable / CGFloat(total)
        }
        return max(scales.min() ?? 1, 0.01)
    }

    private static func makeInitialFrames(items: [ColumnItem], scale: CGFloat) -> [NodeFrame] {
        items.enumerated().map { index, item in
            NodeFrame(id: item.id, title: item.title, color: item.color, labelAlignment: item.labelAlignment,
                      value: item.value, minY: CGFloat(index), height: max(CGFloat(item.value) * scale, 1))
        }
    }

    private static func makeEdgeLayouts(edges: [Edge], exitDepths: [String: Int], scale: CGFloat) -> [EdgeLayout] {
        edges.map { edge in
            let sCol: Int = switch edge.sourceLayer {
            case .source: 0
            case .rule: 1
            case .chain: 2
            case .exit: exitDepths[edge.sourceKey] == 2 ? 2 : 3
            }
            let tCol: Int = switch edge.targetLayer {
            case .source: 0
            case .rule: 1
            case .chain: 2
            case .exit: exitDepths[edge.targetKey] == 2 ? 2 : 3
            }
            return EdgeLayout(
                edge: edge,
                sourceNodeID: nodeID(layer: edge.sourceLayer, key: edge.sourceKey, exitDepth: exitDepths[edge.sourceKey]),
                targetNodeID: nodeID(layer: edge.targetLayer, key: edge.targetKey, exitDepth: exitDepths[edge.targetKey]),
                sourceColumn: sCol,
                targetColumn: tCol,
                thickness: max(CGFloat(edge.scaledValue) * scale, 1),
                sourceOffset: 0,
                targetOffset: 0
            )
        }
    }

    private static func columnXKey(_ column: Int) -> String {
        switch column {
        case 0: "source"
        case 1: "rule"
        case 2: "mid"
        default: "exit"
        }
    }

    private static func resolveCollisions(columns: inout [[NodeFrame]], laneGap: CGFloat, availableHeight: CGFloat) {
        for columnIndex in columns.indices {
            columns[columnIndex].sort { $0.minY < $1.minY }
            var y0: CGFloat = 0
            for nodeIndex in columns[columnIndex].indices {
                let dy = y0 - columns[columnIndex][nodeIndex].minY
                if dy > 0 { columns[columnIndex][nodeIndex].minY += dy }
                y0 = columns[columnIndex][nodeIndex].minY + columns[columnIndex][nodeIndex].height + laneGap
            }
            let overflow = y0 - laneGap - availableHeight
            if overflow > 0, !columns[columnIndex].isEmpty {
                columns[columnIndex][columns[columnIndex].count - 1].minY -= overflow
                var currentY = columns[columnIndex][columns[columnIndex].count - 1].minY
                if columns[columnIndex].count > 1 {
                    for nodeIndex in stride(from: columns[columnIndex].count - 2, through: 0, by: -1) {
                        let dy = columns[columnIndex][nodeIndex].minY + columns[columnIndex][nodeIndex].height + laneGap - currentY
                        if dy > 0 { columns[columnIndex][nodeIndex].minY -= dy }
                        currentY = columns[columnIndex][nodeIndex].minY
                    }
                }
                if let firstMinY = columns[columnIndex].first?.minY, firstMinY < 0 {
                    let shift = -firstMinY
                    for nodeIndex in columns[columnIndex].indices {
                        columns[columnIndex][nodeIndex].minY += shift
                    }
                    let bottom = columns[columnIndex].last.map { $0.minY + $0.height } ?? availableHeight
                    if bottom > availableHeight, bottom > 0 {
                        let ratio = availableHeight / bottom
                        for nodeIndex in columns[columnIndex].indices {
                            columns[columnIndex][nodeIndex].minY *= ratio
                            columns[columnIndex][nodeIndex].height = max(columns[columnIndex][nodeIndex].height * ratio, 1)
                        }
                    }
                }
            }
        }
    }

    private static func distributeColumnVertically(frames: inout [NodeFrame], availableHeight: CGFloat, laneGap: CGFloat) {
        guard frames.count > 1 else { return }
        let contentHeight = frames.reduce(0) { $0 + $1.height }
        let slack = availableHeight - contentHeight - CGFloat(frames.count - 1) * laneGap
        guard slack > 0 else { return }
        let expandedGap = laneGap + slack / CGFloat(frames.count - 1)
        var currentY: CGFloat = 0
        for index in frames.indices {
            frames[index].minY = currentY
            currentY += frames[index].height + expandedGap
        }
    }

    private static func relaxRightToLeft(columns: inout [[NodeFrame]], edgeLayouts: [EdgeLayout], alpha: CGFloat) {
        guard columns.count > 1 else { return }
        for columnIndex in stride(from: columns.count - 2, through: 0, by: -1) {
            for nodeIndex in columns[columnIndex].indices {
                let nodeID = columns[columnIndex][nodeIndex].id
                let outgoing = edgeLayouts.filter { $0.sourceNodeID == nodeID }
                guard !outgoing.isEmpty else { continue }
                let totalWeight = outgoing.reduce(0.0) { $0 + Double($1.edge.scaledValue) }
                guard totalWeight > 0 else { continue }
                let targetCenter = outgoing.reduce(0.0) { $0 + Double(center(of: $1.targetNodeID, in: columns)) * $1.edge.scaledValue } / totalWeight
                columns[columnIndex][nodeIndex].minY += (CGFloat(targetCenter) - columns[columnIndex][nodeIndex].midY) * alpha
            }
        }
    }

    private static func relaxLeftToRight(columns: inout [[NodeFrame]], edgeLayouts: [EdgeLayout], alpha: CGFloat) {
        guard columns.count > 1 else { return }
        for columnIndex in 1..<columns.count {
            for nodeIndex in columns[columnIndex].indices {
                let nodeID = columns[columnIndex][nodeIndex].id
                let incoming = edgeLayouts.filter { $0.targetNodeID == nodeID }
                guard !incoming.isEmpty else { continue }
                let totalWeight = incoming.reduce(0.0) { $0 + Double($1.edge.scaledValue) }
                guard totalWeight > 0 else { continue }
                let sourceCenter = incoming.reduce(0.0) { $0 + Double(center(of: $1.sourceNodeID, in: columns)) * $1.edge.scaledValue } / totalWeight
                columns[columnIndex][nodeIndex].minY += (CGFloat(sourceCenter) - columns[columnIndex][nodeIndex].midY) * alpha
            }
        }
    }

    private static func center(of nodeID: String, in columns: [[NodeFrame]]) -> CGFloat {
        for column in columns {
            if let node = column.first(where: { $0.id == nodeID }) { return node.midY }
        }
        return 0
    }

    private static func resolveEdgeDepths(_ edgeLayouts: [EdgeLayout], columns: [[NodeFrame]]) -> [EdgeLayout] {
        let nodeCenterMap = Dictionary(uniqueKeysWithValues: columns.flatMap { $0.map { ($0.id, $0.midY) } })
        var sourceOrdered = edgeLayouts.sorted {
            $0.sourceNodeID != $1.sourceNodeID
                ? (nodeCenterMap[$0.sourceNodeID] ?? 0) < (nodeCenterMap[$1.sourceNodeID] ?? 0)
                : (nodeCenterMap[$0.targetNodeID] ?? 0) < (nodeCenterMap[$1.targetNodeID] ?? 0)
        }
        var outgoingOffsets = [String: CGFloat]()
        for index in sourceOrdered.indices {
            sourceOrdered[index].sourceOffset = outgoingOffsets[sourceOrdered[index].sourceNodeID, default: 0]
            outgoingOffsets[sourceOrdered[index].sourceNodeID, default: 0] += sourceOrdered[index].thickness
        }
        var targetOrdered = sourceOrdered.sorted {
            $0.targetNodeID != $1.targetNodeID
                ? (nodeCenterMap[$0.targetNodeID] ?? 0) < (nodeCenterMap[$1.targetNodeID] ?? 0)
                : (nodeCenterMap[$0.sourceNodeID] ?? 0) < (nodeCenterMap[$1.sourceNodeID] ?? 0)
        }
        var incomingOffsets = [String: CGFloat]()
        for index in targetOrdered.indices {
            targetOrdered[index].targetOffset = incomingOffsets[targetOrdered[index].targetNodeID, default: 0]
            incomingOffsets[targetOrdered[index].targetNodeID, default: 0] += targetOrdered[index].thickness
        }
        let resolvedMap = Dictionary(uniqueKeysWithValues: targetOrdered.map { ($0.edge.id, $0) })
        return edgeLayouts.compactMap { resolvedMap[$0.edge.id] }
    }

    private static func makeNodes(
        frames: [NodeFrame],
        x: CGFloat,
        nextX: CGFloat,
        barWidth: CGFloat,
        availableWidth: CGFloat,
        availableHeight: CGFloat,
        externalExitLabels: Bool
    ) -> [Node] {
        frames.map { frame in
            let labelHeight: CGFloat = 12
            let lineLimit: Int = 1
            let labelX = x + barWidth / 2 + (externalExitLabels ? 6 : 8)
            let labelWidth: CGFloat
            if externalExitLabels {
                labelWidth = max(availableWidth - labelX - 2, 1)
            } else {
                labelWidth = max(nextX - x - 16, 1)
            }
            let barRect = CGRect(x: x - barWidth / 2, y: frame.minY, width: barWidth, height: frame.height)
            let rawLabelY = frame.midY - labelHeight / 2
            let clampedLabelY = min(max(rawLabelY, 0), max(availableHeight - labelHeight, 0))
            let labelRect = CGRect(x: labelX, y: clampedLabelY, width: labelWidth, height: labelHeight)
            let title = externalExitLabels ? frame.title : (frame.title.count > 20 ? String(frame.title.prefix(20)) + "..." : frame.title)
            return Node(id: frame.id, title: title, color: frame.color, barRect: barRect,
                        labelRect: labelRect, labelWidth: labelWidth, labelAlignment: frame.labelAlignment, lineLimit: lineLimit)
        }
    }
}

// MARK: - 首页延迟 / 可用性详情（照搬 Mipa 的 Connectivity sheet）
//
// 详情页不是一个「一行一个目标」的列表，而是每个目标一张可选卡片：卡片上
// 直接画采样柱与 min/avg/max（延迟）或状态、地区、耗时（可用性），右上角
// 开关决定它是否出现在首页卡片上，排序由详情页工具栏里的排序页完成。
// 结构与 Mipa 的 OverviewLatencySheet / OverviewAvailabilitySheet 一致。

private let overviewConnectivityMinCardWidth: CGFloat = 260
private let overviewConnectivityCardSpacing: CGFloat = 12
private let overviewConnectivityCoordinateSpace = "overviewConnectivitySheet"
private let overviewConnectivityCardHeight: CGFloat = 140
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
        .frame(width: 780, height: 560)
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
        .padding(18)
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
        .padding(18)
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
                    OverviewLatencyStat(label: "min", value: item.statistics?.min)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    OverviewLatencyStat(label: "avg", value: item.statistics?.avg)
                        .frame(maxWidth: .infinity, alignment: .center)
                    OverviewLatencyStat(label: "max", value: item.statistics?.max)
                        .frame(maxWidth: .infinity, alignment: .trailing)
                }
                .frame(height: 18)
                .monospacedDigit()
            }
            .padding(.top, 12)
            .padding(.horizontal, 12)
            .padding(.bottom, 12)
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
        HStack(alignment: .bottom, spacing: barSpacing) {
            ForEach(0..<rounds, id: \.self) { index in
                GeometryReader { proxy in
                    let value = value(at: index)
                    let height = barHeight(value, available: proxy.size.height)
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

    private func barHeight(_ value: Int?, available: CGFloat) -> CGFloat {
        guard let value else { return 6 }
        let maxValue = max(values.filter { $0 > 0 }.max() ?? 1, 1)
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

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 2) {
            Text(label)
                .font(.caption2.weight(.light))
                .foregroundStyle(.white.opacity(0.70))
            if let value {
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
        .frame(width: 780, height: 560)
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
        .padding(18)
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
        .padding(18)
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

