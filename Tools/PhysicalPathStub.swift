import Foundation
import Network

/// 独立工具构建（build-easytier-wire-tool.sh）用的 PhysicalPath 最小替身：
/// 工具进程不在 NE 隧道里运行，绑物理网卡无意义，bind 直接返回 false
/// （调用方均以 `_ =` 丢弃，与生产实现 index==0 时的语义一致）；
/// interface 为 nil 表示不强制 requiredInterface。生产实现见
/// `ne/Merged/Net/DirectEgress.swift`，本替身不进 App target。
final class PhysicalPath: @unchecked Sendable {
    static let shared = PhysicalPath()

    var interface: NWInterface? { nil }
    var name: String { "" }
    var index: UInt32 { 0 }

    func start() {}

    @discardableResult
    static func bind(_ fd: Int32, family: Int32 = AF_INET) -> Bool {
        _ = fd
        _ = family
        return false
    }
}
