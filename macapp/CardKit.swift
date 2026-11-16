import SwiftUI
import AppKit

/// 卡片式列表的公共尺寸与外观。
///
/// 造型参照 Mipa 的代理/规则页：整页一张延展的网格或列表，每项是一张
/// 独立圆角卡（标题区 + 分隔线 + 元数据区），类型、策略、来源都收成彩色
/// 小标签。桌面窗口的密度比手机紧一档，所以圆角取 16 而不是移动端的 28，
/// 字号从 15/13 收到 12/11，其余（间距、内边距、标签高度）保持同一套比例。
enum CardMetrics {
    static let cornerRadius: CGFloat = 16
    static let gridSpacing: CGFloat = 14
    static let cardPadding: CGFloat = 12
    static let minimumCardWidth: CGFloat = 250
    static let pageHorizontalPadding: CGFloat = 20
    static let pageVerticalPadding: CGFloat = 16
    /// 单列列表的宽度上限。规则要按顺序读，不能用多栏；但窗口拉到很宽时
    /// 一行 1500pt 的卡会把「类型 / 值 / 策略」甩到屏幕两端，读起来要转头。
    static let maxSingleColumnWidth: CGFloat = 980
}

/// 各类卡片的强调色。取值沿用 Mipa 的调色板，语义一一对应：
/// 代理 = 流量橙、策略 = 蓝、规则 = 靛紫、规则集 = 青。
enum CardTint {
    static let proxy = Color(red: 1.00, green: 0.60, blue: 0.00)
    /// 协议标签：与代理卡的强调色区分开，避免整张卡一个颜色
    static let protocolTag = Color(red: 0.30, green: 0.55, blue: 0.95)
    static let policy = Color(red: 0.35, green: 0.62, blue: 0.98)
    static let rule = Color(red: 0.42, green: 0.44, blue: 0.77)
    static let ruleProvider = Color(red: 0.30, green: 0.66, blue: 0.72)

    /// 规则类型的着色：同类规则一个颜色，扫一眼就能分出域名、网段、端口。
    static func forRuleType(_ type: String) -> Color {
        switch type.uppercased() {
        case "RULE-SET", "RULESET": return .blue
        case "AND", "OR", "NOT": return .teal
        case "IP-CIDR", "IP-CIDR6": return .purple
        case "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD": return .mint
        case "PORT", "DST-PORT": return .indigo
        case "GEOIP", "GEOSITE": return .orange
        case "MATCH", "FINAL": return .red
        default: return .secondary
        }
    }
}

/// 卡片底面：不透明控件底色上叠一层极淡的强调色渐变，再描一圈细边。
///
/// 没有用 `.glassEffect`：桌面窗口背后是纯色背景，玻璃材质叠上去看不出层次，
/// 反而让相邻卡片的边缘互相干扰。
struct SurfaceCard<Content: View>: View {
    var tint: Color
    /// 选中态：描边换成强调色。策略组详情里标当前出口用。
    var highlighted = false
    @ViewBuilder var content: () -> Content

    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        let shape = RoundedRectangle(cornerRadius: CardMetrics.cornerRadius, style: .continuous)
        content()
            .frame(maxWidth: .infinity, alignment: .leading)
            .background {
                ZStack {
                    shape.fill(Color(nsColor: .controlBackgroundColor))
                    shape.fill(
                        LinearGradient(
                            colors: [
                                tint.opacity(colorScheme == .dark ? 0.09 : 0.06),
                                tint.opacity(colorScheme == .dark ? 0.19 : 0.13)
                            ],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        )
                    )
                }
            }
            .overlay {
                shape.strokeBorder(highlighted
                                   ? Color.accentColor.opacity(0.65)
                                   : Color.primary.opacity(colorScheme == .dark ? 0.12 : 0.10),
                                   lineWidth: highlighted ? 1.5 : 1)
            }
            .clipShape(shape)
    }
}

/// 卡片内部的分隔线：标题区与元数据区之间的一条细线。
struct CardSeparator: View {
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        Rectangle()
            .fill(Color.primary.opacity(colorScheme == .dark ? 0.14 : 0.10))
            .frame(height: 1)
    }
}

/// 彩色小标签：规则类型、策略、协议、订阅周期都用它。
///
/// 用低透明底 + 同色字，而不是实心色块：桌面上大量实心标签会把页面压花，
/// 低饱和的底仍能一眼区分，文字对比度也够。
struct MetadataTag: View {
    let text: String
    var tint: Color = .secondary

    var body: some View {
        Text(text)
            .font(.system(size: 10, weight: .semibold))
            .foregroundStyle(tint)
            .lineLimit(1)
            .truncationMode(.tail)
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .background(tint.opacity(0.16),
                        in: RoundedRectangle(cornerRadius: 6, style: .continuous))
    }
}

/// 卡片右上角的进入箭头。
struct CardChevron: View {
    var tint: Color = .secondary

    var body: some View {
        Image(systemName: "chevron.right")
            .font(.system(size: 10, weight: .semibold))
            .foregroundStyle(tint.opacity(0.7))
    }
}

/// 卡片网格：按可用宽度自适应列数。窗口窄时收成一列，不会挤成窄条。
func cardGridColumns(minimumWidth: CGFloat = CardMetrics.minimumCardWidth) -> [GridItem] {
    [GridItem(.adaptive(minimum: minimumWidth), spacing: CardMetrics.gridSpacing, alignment: .top)]
}

/// 空列表的提示卡：与正常卡片同一套尺寸，只是没有内容。
struct EmptyCardHint: View {
    let text: String

    var body: some View {
        SurfaceCard(tint: .secondary) {
            Text(text)
                .font(.system(size: 11))
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
                .padding(CardMetrics.cardPadding)
        }
    }
}

/// 卡片底部整块的点击区域与右键菜单。
///
/// 每张卡都是「整块可点」，不用给内部每个 Text 单独加手势：系统会把
/// 点击统一落到这一层，右键菜单的范围也跟着卡片走。
extension View {
    func cardInteraction(onTap: @escaping () -> Void,
                         @ViewBuilder menu: () -> some View) -> some View {
        self
            .contentShape(RoundedRectangle(cornerRadius: CardMetrics.cornerRadius,
                                           style: .continuous))
            .onTapGesture(perform: onTap)
            .contextMenu(menuItems: menu)
    }
}
