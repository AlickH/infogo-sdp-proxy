import SwiftUI
import AppKit

/// 菜单栏下拉菜单（系统原生菜单）。
///
/// 与 `MenuBarContent` 的区别：那个是 `.window` 样式的自定义面板，这个是
/// `.menu` 样式的原生菜单——点一下弹出系统菜单，和 Surge 一致。
///
/// 这里只放最常用的开关；配置、日志、资源列表都在主窗口里。
struct MenuBarMenu: View {
    @ObservedObject var model: AppModel
    @ObservedObject private var profileStore = ProfileStore.shared
    let openMainWindow: () -> Void

    var body: some View {
        // 总开关：读 model.vpnOn（与主界面同一来源）
        Button {
            model.setVPNWanted(!model.vpnOn)
        } label: {
            Text(model.vpnOn ? "断开 VPN（\(model.vpnStatus)）" : "连接 VPN")
        }

        Divider()

        Picker("出站模式", selection: Binding(
            get: { model.routingMode },
            set: { model.setRoutingMode($0) }
        )) {
            ForEach(RoutingMode.allCases) { mode in
                Text(mode.menuTitle).tag(mode)
            }
        }
        .pickerStyle(.inline)

        if model.routingMode == .global && !model.globalProxyChoices.isEmpty {
            let currentTarget = model.effectiveGlobalProxyTarget ?? "无"
            Menu("全局出口：\(currentTarget)") {
                Button {
                    model.setGlobalProxy("")
                } label: {
                    let autoTitle = "自动（\(model.defaultGlobalProxyTarget ?? "无")）"
                    if model.globalProxy.isEmpty {
                        Label(autoTitle, systemImage: "checkmark")
                    } else {
                        Text(autoTitle)
                    }
                }
                Divider()
                ForEach(model.globalProxyChoices, id: \.self) { name in
                    Button {
                        model.setGlobalProxy(name)
                    } label: {
                        if model.globalProxy.caseInsensitiveCompare(name) == .orderedSame {
                            Label(name, systemImage: "checkmark")
                        } else {
                            Text(name)
                        }
                    }
                }
            }
        }

        Divider()

        Button {
            openMainWindow()
            NSApp.activate(ignoringOtherApps: true)
        } label: {
            Text("打开主窗口…")
        }
        .keyboardShortcut("o")

        Divider()

        Button {
            model.setVPNWanted(false)
            // 给 stopVPNTunnel 一点时间落地；用户明确选择“退出并断开”。
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) {
                NSApp.terminate(nil)
            }
        } label: {
            Text("退出并断开 VPN")
        }

        Button {
            NSApp.terminate(nil)
        } label: {
            Text("退出界面（VPN 保持运行）")
        }
        .keyboardShortcut("q")
    }
}
