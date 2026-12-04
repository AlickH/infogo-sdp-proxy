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

/// 统一 Sheet 容器组件：所有表单/列表弹窗共用同一套系统 `.toolbar` 框架，外部只传入内容视图与按钮动作。
struct AppSheetContainer<Content: View, Actions: View>: View {
    let cancelTitle: String
    let confirmTitle: String
    let onCancel: () -> Void
    let onConfirm: (() -> Void)?
    let actions: Actions
    let content: Content

    init(
        cancelTitle: String = "取消",
        confirmTitle: String = "完成",
        onCancel: @escaping () -> Void,
        onConfirm: (() -> Void)? = nil,
        @ViewBuilder actions: () -> Actions,
        @ViewBuilder content: () -> Content
    ) {
        self.cancelTitle = cancelTitle
        self.confirmTitle = confirmTitle
        self.onCancel = onCancel
        self.onConfirm = onConfirm
        self.actions = actions()
        self.content = content()
    }

    var body: some View {
        NavigationStack {
            content.toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(cancelTitle, action: onCancel)
                }
                if let onConfirm {
                    ToolbarItem(placement: .confirmationAction) {
                        Button(confirmTitle, action: onConfirm)
                            .keyboardShortcut(.defaultAction)
                    }
                }
                ToolbarItem(placement: .primaryAction) { actions }
            }
        }
    }
}

extension AppSheetContainer where Actions == EmptyView {
    init(
        cancelTitle: String = "取消",
        confirmTitle: String = "完成",
        onCancel: @escaping () -> Void,
        onConfirm: (() -> Void)? = nil,
        @ViewBuilder content: () -> Content
    ) {
        self.init(
            cancelTitle: cancelTitle,
            confirmTitle: confirmTitle,
            onCancel: onCancel,
            onConfirm: onConfirm,
            actions: { EmptyView() },
            content: content
        )
    }
}

extension View {
    /// 给 sheet 内容套上统一的 `AppSheetContainer` 底栏（不传 `onConfirm` 就只有取消）。
    func sheetChrome(confirmTitle: String = "完成",
                     onCancel: @escaping () -> Void,
                     cancelTitle: String = "取消",
                     onConfirm: (() -> Void)? = nil,
                     @ViewBuilder actions: () -> some View = { EmptyView() }) -> some View {
        AppSheetContainer(
            cancelTitle: cancelTitle,
            confirmTitle: confirmTitle,
            onCancel: onCancel,
            onConfirm: onConfirm,
            actions: actions
        ) {
            self
        }
    }
}
