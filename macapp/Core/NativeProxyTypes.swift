import Foundation

/// 已迁移到原生实现的代理类型。
///
/// 「迁移一个、加一个」：这里列出的类型同时出现在「代理」页右上角的
/// 「+」菜单里，用户可以直接新建对应类型的节点。
///
/// **这份清单必须与扩展侧的 `DialerRegistry.implementations` 一致。**
/// 那边是真正的实现（metatype），这边只是给界面用的描述；不一致会导致
/// 菜单里能选、但拨号仍走 Go（或反之）。扩展启动时会做一次一致性校验
/// 并写日志。
enum NativeProxyTypes {
    struct Entry {
        let type: String        // Clash 类型名（小写）
        let title: String       // 菜单显示名
        let hint: String        // 建好后提示用户要填什么
    }

    /// 顺序即菜单顺序：先做完的在前
    static let all: [Entry] = [
        .init(type: "socks5", title: "SOCKS5",
              hint: "填 server / port，可选 username / password"),
    ]

    static func entry(for type: String) -> Entry? {
        all.first { $0.type == type.lowercased() }
    }
}
