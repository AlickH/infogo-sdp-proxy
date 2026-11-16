import SwiftUI

// MARK: - 设计令牌
//
// 下面这些**照搬 Mipa**（AppCornerRadius / GlassCardTintPalette / appSolidTag
// / appGlassCardEffect / appGlassCardBackgroundTint / proxySurfaceCard /
// rulesSurfaceCard / OverviewCardSeparator / ProxyMetadataTag / ProxyCardGrid）。
//
// 不再是「参照风格自己写一套近似实现」：之前那版按观感估了圆角、间距和颜色，
// 结果每一样都差一点，叠起来就是完全不同的两套视觉。要一致就取同一份数值。

/// 圆角。Mipa 的卡片是 28，卡内嵌套卡（代理选项）是 18。
enum AppCornerRadius {
    static let card: CGFloat = 28
    static let nestedCard: CGFloat = 18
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

// MARK: - 玻璃材质

struct BackgroundAwareGlassTextModifier: ViewModifier {
    @Environment(\.colorScheme) private var colorScheme

    func body(content: Content) -> some View {
        content.environment(\.colorScheme, colorScheme)
    }
}

/// 玻璃层本身。Mipa 的默认档是 `.clear`（它的偏好项默认值就是 true），
/// SDP 没有这个偏好项，直接用同一档。
struct AppGlassCardEffectModifier<GlassShape: Shape>: ViewModifier {
    let shape: GlassShape
    let tint: Color?

    func body(content: Content) -> some View {
        if let tint {
            content.glassEffect(.clear.tint(tint), in: shape)
        } else {
            content.glassEffect(.clear, in: shape)
        }
    }
}

/// 玻璃 + 强调色渐变。**玻璃不染色**，颜色只由这一层渐变给。
struct AppGlassCardBackgroundTintModifier<GlassShape: Shape>: ViewModifier {
    let tint: Color
    let shape: GlassShape
    @Environment(\.colorScheme) private var colorScheme

    func body(content: Content) -> some View {
        content
            .appGlassCardEffect(in: shape)
            .overlay {
                shape.fill(
                    LinearGradient(
                        colors: [
                            tint.opacity(colorScheme == .dark ? 0.10 : 0.06),
                            tint.opacity(colorScheme == .dark ? 0.38 : 0.26)
                        ],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    )
                )
            }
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

    func appGlassCardEffect<GlassShape: Shape>(
        tint: Color? = nil,
        in shape: GlassShape
    ) -> some View {
        modifier(AppGlassCardEffectModifier(shape: shape, tint: tint))
    }

    func appGlassCardBackgroundTint<GlassShape: Shape>(
        _ tint: Color,
        in shape: GlassShape
    ) -> some View {
        modifier(AppGlassCardBackgroundTintModifier(tint: tint, shape: shape))
    }

    /// 代理类卡片：橙色强调。
    func proxySurfaceCard(borderColor: Color = .white.opacity(0.12)) -> some View {
        let shape = RoundedRectangle(cornerRadius: AppCornerRadius.card, style: .continuous)
        return self
            .modifier(BackgroundAwareGlassTextModifier())
            .background {
                Color.clear.appGlassCardBackgroundTint(GlassCardTintPalette.proxyTrafficOrange, in: shape)
            }
            .overlay {
                shape.strokeBorder(borderColor, lineWidth: 1)
            }
    }

    /// 规则类卡片：靛紫强调。
    func rulesSurfaceCard(borderColor: Color = .white.opacity(0.12)) -> some View {
        let shape = RoundedRectangle(cornerRadius: AppCornerRadius.card, style: .continuous)
        return self
            .modifier(BackgroundAwareGlassTextModifier())
            .background {
                Color.clear.appGlassCardBackgroundTint(GlassCardTintPalette.topologySource, in: shape)
            }
            .overlay {
                shape.strokeBorder(borderColor, lineWidth: 1)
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
