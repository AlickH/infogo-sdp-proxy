import SwiftUI

// MARK: - Sheet 按钮布局
//
// macOS 的 sheet 没有标题栏，系统惯例是：内容铺满整块 sheet，按钮放底部。
// 这里统一用 `.toolbar` 承载——在 sheet 上它由系统渲染到底部，样式、间距、
// 回车键行为都是系统的，不用自己画。
//
//   取消  `.cancellationAction`（左侧）
//   确认  `.confirmationAction`（右侧，回车触发）
//   其它  `.primaryAction`，多个时用 `Menu` 收起来

extension View {
    /// 给 sheet 内容套上系统底部按钮。不传 `onConfirm` 就只有取消。
    ///
    /// 用不透明返回类型 + 单一函数，不用泛型重载：带默认值的泛型形参在
    /// 调用处推不出类型，而可选闭包又允许「返回 View 的闭包被当成 Void」
    /// 这一隐式转换，两个重载会互相歧义。
    func sheetChrome(confirmTitle: String = "完成",
                     onCancel: @escaping () -> Void,
                     cancelTitle: String = "取消",
                     onConfirm: (() -> Void)? = nil,
                     @ViewBuilder actions: () -> some View = { EmptyView() }) -> some View {
        NavigationStack {
            self.toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(cancelTitle, action: onCancel)
                }
                if let onConfirm {
                    ToolbarItem(placement: .confirmationAction) {
                        Button(confirmTitle, action: onConfirm)
                            .keyboardShortcut(.defaultAction)
                    }
                }
                ToolbarItem(placement: .primaryAction) { actions() }
            }
        }
    }
}

/// 「本地 / 订阅」来源标签。
struct SourceBadge: View {
    let local: Bool
    var body: some View {
        let color: Color = local ? .green : .orange
        Text(local ? "本地" : "订阅")
            .font(.system(size: 9))
            .foregroundStyle(color)
            .padding(.horizontal, 5).padding(.vertical, 1)
            .background(color.opacity(0.12))
            .clipShape(RoundedRectangle(cornerRadius: 3))
    }
}
