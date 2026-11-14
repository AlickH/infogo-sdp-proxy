import Foundation

/// 出图开关。
///
/// 玻璃材质由窗口服务器合成，进程内 `cacheDisplay` 拿不到，而且会让
/// 所在的整行视图被跳过（连标题文字一起消失）。快照巡览期间置为 true，
/// 把玻璃换成纯色圆，布局照旧、材质换成假的。
///
/// 只在 `SnapshotTour` 运行期间为 true，正常使用永远是 false。
enum SnapshotMode {
    nonisolated(unsafe) static var on = false
}
