import SwiftUI
import AppKit

/// YAML 编辑器：行号 + 语法高亮。
///
/// SwiftUI 的 `TextEditor` 没有行号，也不给改文本样式。这里用
/// `NSTextView` + `NSRulerView` 自绘行号——这是 AppKit 里做代码编辑器的
/// 标准做法，行号要跟着换行、滚动、字体度量算，SwiftUI 层做不了。
struct YAMLEditor: NSViewRepresentable {
    @Binding var text: String
    var isEditable: Bool = true
    /// 顶部留白：编辑器铺到标题栏下面时，正文从标题栏下方开始。
    /// 滚动后内容会滑到标题栏下面，由系统标题栏材质模糊——不用自己做遮罩。
    var topInset: CGFloat = 0

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeNSView(context: Context) -> NSScrollView {
        let scroll = NSTextView.scrollableTextView()
        guard let tv = scroll.documentView as? NSTextView else { return scroll }

        tv.isEditable = isEditable
        tv.isRichText = false
        tv.allowsUndo = true
        tv.font = Self.font
        tv.textColor = .labelColor
        tv.backgroundColor = .textBackgroundColor
        tv.drawsBackground = true
        tv.textContainerInset = NSSize(width: 4, height: 8)
        if topInset > 0 {
            scroll.automaticallyAdjustsContentInsets = false
            scroll.contentInsets = NSEdgeInsets(top: topInset, left: 0, bottom: 0, right: 0)
        }
        // 关闭自动替换：YAML 里的引号、破折号被「智能」替换会直接写坏配置
        tv.isAutomaticQuoteSubstitutionEnabled = false
        tv.isAutomaticDashSubstitutionEnabled = false
        tv.isAutomaticTextReplacementEnabled = false
        tv.isAutomaticSpellingCorrectionEnabled = false
        tv.delegate = context.coordinator
        tv.string = text
        // 首次显示就要着色。放这里而不是只靠 updateNSView：创建时
        // `tv.string` 已经等于 text，updateNSView 里「内容变了才高亮」
        // 那个分支进不去，结果是打开编辑器一片素色，敲一个字才亮。
        context.coordinator.highlight(tv)

        // 行号标尺
        scroll.hasVerticalRuler = true
        scroll.rulersVisible = true
        scroll.verticalRulerView = LineNumberRuler(textView: tv, topBand: topInset)
        scroll.hasHorizontalRuler = false

        context.coordinator.textView = tv
        context.coordinator.scrollView = scroll

        // 滚动时行号要跟着重绘
        scroll.contentView.postsBoundsChangedNotifications = true
        NotificationCenter.default.addObserver(
            context.coordinator, selector: #selector(Coordinator.boundsChanged(_:)),
            name: NSView.boundsDidChangeNotification, object: scroll.contentView)

        return scroll
    }

    func updateNSView(_ scroll: NSScrollView, context: Context) {
        guard let tv = scroll.documentView as? NSTextView else { return }
        tv.isEditable = isEditable
        if let ruler = scroll.verticalRulerView as? LineNumberRuler, ruler.topBand != topInset {
            ruler.topBand = topInset
            ruler.needsDisplay = true
        }
        if scroll.contentInsets.top != topInset {
            scroll.automaticallyAdjustsContentInsets = (topInset == 0)
            scroll.contentInsets = NSEdgeInsets(top: topInset, left: 0, bottom: 0, right: 0)
        }
        // 只在外部内容真的变了时回写，否则每次刷新光标都会跳回开头
        if tv.string != text {
            let sel = tv.selectedRange()
            tv.string = text
            tv.setSelectedRange(NSRange(location: min(sel.location, text.utf16.count), length: 0))
            context.coordinator.highlight(tv)
            (scroll.verticalRulerView as? LineNumberRuler)?.needsDisplay = true
        }
    }

    static func dismantleNSView(_ scroll: NSScrollView, coordinator: Coordinator) {
        NotificationCenter.default.removeObserver(coordinator)
    }

    nonisolated(unsafe) static let font = NSFont.monospacedSystemFont(ofSize: 12, weight: .regular)
    nonisolated(unsafe) static let semiboldFont = NSFont.monospacedSystemFont(ofSize: 12, weight: .semibold)

    // MARK: - 高亮

    final class Coordinator: NSObject, NSTextViewDelegate {
        let parent: YAMLEditor
        weak var textView: NSTextView?
        weak var scrollView: NSScrollView?

        init(_ parent: YAMLEditor) { self.parent = parent }

        func textDidChange(_ notification: Notification) {
            guard let tv = notification.object as? NSTextView else { return }
            parent.text = tv.string
            let sel = tv.selectedRange()
            let ns = tv.string as NSString
            if ns.length > 0 && sel.location <= ns.length {
                let lineRange = ns.lineRange(for: NSRange(location: sel.location, length: sel.length))
                if lineRange.length < 4096 {
                    highlight(tv, range: lineRange)
                } else {
                    highlight(tv)
                }
            } else {
                highlight(tv)
            }
            (scrollView?.verticalRulerView as? LineNumberRuler)?.needsDisplay = true
        }

        @objc func boundsChanged(_ note: Notification) {
            (scrollView?.verticalRulerView as? LineNumberRuler)?.needsDisplay = true
        }

        /// 逐行分类着色。
        ///
        /// 不用「正则扫全文」的做法：像 `[^:]*:` 这种模式里 `[^:]` 包含
        /// 换行符，会一口气跨过好几行，把值也染成键色。改成按行拆分，
        /// 每行只认「缩进 + 可选的 `- ` + 键 + 值」这一种结构，键和值
        /// 分别上色，值再按类型细分。
        func highlight(_ tv: NSTextView, range targetRange: NSRange? = nil) {
            let ns = tv.string as NSString
            let full = targetRange ?? NSRange(location: 0, length: ns.length)
            guard full.length > 0, full.location + full.length <= ns.length,
                  let storage = tv.textStorage else { return }

            storage.beginEditing()
            storage.setAttributes([.font: YAMLEditor.font, .foregroundColor: NSColor.labelColor],
                                  range: full)

            var index = full.location
            let end = NSMaxRange(full)
            while index < end {
                let lineRange = ns.lineRange(for: NSRange(location: index, length: 0))
                colorize(line: ns.substring(with: lineRange), at: lineRange.location,
                         storage: storage, ns: ns)
                if lineRange.length == 0 { break }
                index = lineRange.location + lineRange.length
            }

            storage.endEditing()
        }

        /// 单行着色。返回时 storage 只在这一行内加过属性。
        private func colorize(line raw: String, at base: Int,
                              storage: NSTextStorage, ns: NSString) {
            let line = raw.hasSuffix("\n") ? String(raw.dropLast()) : raw
            guard !line.isEmpty else { return }

            func paint(_ range: NSRange, _ color: NSColor) {
                guard range.length > 0,
                      range.location + range.length <= ns.length else { return }
                storage.addAttribute(.foregroundColor, value: color,
                                     range: NSRange(location: base + range.location,
                                                    length: range.length))
            }

            let nsLine = line as NSString
            var cursor = 0

            // 1. 缩进
            while cursor < nsLine.length,
                  nsLine.character(at: cursor) == 0x20 { cursor += 1 }

            // 2. 整行注释（YAML `#` 或 Surge `;` / `//`）
            if cursor < nsLine.length {
                let c = nsLine.character(at: cursor)
                let isSlashSlash = (c == 0x2F && cursor + 1 < nsLine.length && nsLine.character(at: cursor + 1) == 0x2F)
                if c == 0x23 || c == 0x3B || isSlashSlash {
                    paint(NSRange(location: cursor, length: nsLine.length - cursor),
                          .secondaryLabelColor)
                    return
                }
            }

            // 2.5 Surge 段落头 `[General]` / `[Proxy]` / `[Proxy Group]` / `[Rule]` / `[MITM]` 等
            let trimmedLine = nsLine.substring(from: cursor).trimmingCharacters(in: .whitespaces)
            if trimmedLine.hasPrefix("["), trimmedLine.hasSuffix("]"), trimmedLine.count >= 3 {
                let range = NSRange(location: base + cursor, length: nsLine.length - cursor)
                if range.location + range.length <= ns.length {
                    storage.addAttribute(.foregroundColor, value: NSColor.systemPurple, range: range)
                    storage.addAttribute(.font, value: YAMLEditor.semiboldFont, range: range)
                }
                return
            }

            // 3. 列表标记 "- "
            if cursor + 1 < nsLine.length,
               nsLine.character(at: cursor) == 0x2D,        // '-'
               nsLine.character(at: cursor + 1) == 0x20 {   // ' '
                paint(NSRange(location: cursor, length: 1), .secondaryLabelColor)
                cursor += 2
            }

            let rest = nsLine.substring(from: cursor)

            // 4. 键：兼容 Surge `key = value` 与 YAML `key: value`
            if let eq = rest.firstIndex(of: "=") {
                let key = String(rest[rest.startIndex..<eq])
                if !key.isEmpty, !key.contains(","), !key.contains("{"), !key.contains("[") {
                    let keyLen = (key as NSString).length
                    paint(NSRange(location: cursor, length: keyLen), .systemBlue)
                    paint(NSRange(location: cursor + keyLen, length: 1), .secondaryLabelColor)
                    cursor += keyLen + 1
                    while cursor < nsLine.length,
                          nsLine.character(at: cursor) == 0x20 { cursor += 1 }
                }
            } else if let colon = rest.firstIndex(of: ":") {
                let key = String(rest[rest.startIndex..<colon])
                let after = rest.index(after: colon)
                let tail = String(rest[after...])
                // 键不能含逗号/花括号，且冒号后面必须是空或空格——
                // 否则那是值里的冒号（例如 `endpoint: host:444`）
                if !key.isEmpty, !key.contains(","), !key.contains("{"),
                   !key.contains("["), tail.isEmpty || tail.hasPrefix(" ") {
                    let keyLength = (key as NSString).length
                    paint(NSRange(location: cursor, length: keyLength + 1), .systemBlue)
                    cursor += keyLength + 1
                    while cursor < nsLine.length,
                          nsLine.character(at: cursor) == 0x20 { cursor += 1 }
                }
            }

            guard cursor < nsLine.length else { return }

            // 5. 值：先摘掉行尾注释（引号内的 # 不算）
            let valueStart = cursor
            var inSingle = false, inDouble = false
            var commentStart = -1
            var i = cursor
            while i < nsLine.length {
                let c = nsLine.character(at: i)
                if c == 0x22 && !inSingle { inDouble.toggle() }
                else if c == 0x27 && !inDouble { inSingle.toggle() }
                else if c == 0x23 && !inSingle && !inDouble,
                        i > valueStart, nsLine.character(at: i - 1) == 0x20 {
                    commentStart = i
                    break
                }
                i += 1
            }
            let valueEnd = commentStart >= 0 ? commentStart : nsLine.length
            let value = nsLine.substring(with: NSRange(location: valueStart,
                                                       length: valueEnd - valueStart))
                .trimmingCharacters(in: .whitespaces)
            let valueRange = NSRange(location: valueStart, length: valueEnd - valueStart)

            let lower = value.lowercased()
            let color: NSColor
            if value.hasPrefix("\"") || value.hasPrefix("'") {
                color = .systemGreen                      // 字符串
            } else if ["true", "false", "yes", "no", "null", "~"].contains(lower) {
                color = .systemPurple                     // 布尔 / 空值
            } else if !value.isEmpty, Self.isNumericScalar(value) {
                color = .systemOrange                     // 数字
            } else if value.hasPrefix("{") || value.hasPrefix("[") {
                color = .systemTeal                       // 流式集合
            } else {
                color = .systemGreen                      // 裸标量
            }
            paint(valueRange, color)

            if commentStart >= 0 {
                paint(NSRange(location: commentStart, length: nsLine.length - commentStart),
                      .secondaryLabelColor)
            }
        }

        private static func isNumericScalar(_ value: String) -> Bool {
            let bytes = Array(value.utf8)
            guard !bytes.isEmpty else { return false }
            var idx = 0
            if bytes[0] == 0x2D { // '-'
                idx = 1
                guard idx < bytes.count else { return false }
            }
            var hasDigitBeforeDot = false
            var seenDot = false
            var hasDigitAfterDot = false
            while idx < bytes.count {
                let b = bytes[idx]
                if b >= 0x30 && b <= 0x39 {
                    if seenDot { hasDigitAfterDot = true } else { hasDigitBeforeDot = true }
                } else if b == 0x2E && !seenDot && hasDigitBeforeDot {
                    seenDot = true
                } else {
                    return false
                }
                idx += 1
            }
            return seenDot ? hasDigitAfterDot : hasDigitBeforeDot
        }

    }
}
/// 行号标尺。
///
/// 按文本布局逐行取行首 y 坐标；只画可见区间，长文件也不会卡。
final class LineNumberRuler: NSRulerView {
    private weak var textView: NSTextView?
    /// 顶部被悬浮标题栏遮住的高度：这段里不画行号，否则滚动时
    /// 行号会从句柄栏底下透出来，看着像浮在标题行上。
    var topBand: CGFloat = 0

    init(textView: NSTextView, topBand: CGFloat = 0) {
        self.textView = textView
        self.topBand = topBand
        super.init(scrollView: textView.enclosingScrollView, orientation: .verticalRuler)
        clientView = textView
        ruleThickness = 44
    }

    required init(coder: NSCoder) { fatalError("init(coder:) 未实现") }

    /// 标尺用翻转坐标系，绘制方向与文本一致
    override var isFlipped: Bool { true }

    /// 不走 `NSRulerView` 的默认绘制。
    ///
    /// 实测：父类 `draw(_:)` 会自己画一条边框/标记线，而且那条线不受
    /// `drawHashMarksAndLabels` 控制、还会越过标尺自身的 frame 画到标题栏
    /// 区域（表现为行号区的竖线伸进标题行）。这里只画我们自己的内容，
    /// 完全跳过 super。
    override func draw(_ rect: NSRect) {
        // 必须自己裁剪：父类的绘制带裁剪，绕过 super 之后就没有了。
        // 否则向上滚动时，可见区之外的行号会画到标尺外——表现为行号
        // 浮到标题行上面。
        NSGraphicsContext.saveGraphicsState()
        NSBezierPath(rect: NSRect(x: bounds.minX, y: bounds.minY + topBand,
                                  width: bounds.width,
                                  height: max(bounds.height - topBand, 0))).addClip()
        drawHashMarksAndLabels(in: rect)
        NSGraphicsContext.restoreGraphicsState()
    }

    private static let lineNumberAttrs: [NSAttributedString.Key: Any] = [
        .font: NSFont.monospacedDigitSystemFont(ofSize: 10, weight: .regular),
        .foregroundColor: NSColor.secondaryLabelColor,
    ]

    override func drawHashMarksAndLabels(in rect: NSRect) {
        guard let tv = textView,
              let layout = tv.layoutManager,
              let container = tv.textContainer else { return }

        NSColor.controlBackgroundColor.setFill()
        bounds.fill()

        NSColor.separatorColor.setFill()
        NSRect(x: bounds.maxX - 1, y: bounds.minY, width: 1, height: bounds.height).fill()

        let text = tv.string as NSString
        let visibleRect = tv.visibleRect
        let visibleGlyphRange = layout.glyphRange(forBoundingRect: visibleRect, in: container)
        let visibleCharRange = layout.characterRange(forGlyphRange: visibleGlyphRange, actualGlyphRange: nil)

        var line = 1
        let startLocation = visibleCharRange.location
        if startLocation > 0 {
            var searchIdx = 0
            while searchIdx < startLocation {
                let nl = text.range(of: "\n", options: [], range: NSRange(location: searchIdx, length: startLocation - searchIdx))
                if nl.location == NSNotFound { break }
                line += 1
                searchIdx = nl.location + 1
            }
        }

        let endLocation = min(text.length, NSMaxRange(visibleCharRange))
        var location = startLocation > 0
            ? text.lineRange(for: NSRange(location: startLocation, length: 0)).location
            : 0

        while location <= endLocation && location <= text.length {
            let lineRange = text.lineRange(for: NSRange(location: location, length: 0))
            let glyphRange = layout.glyphRange(forCharacterRange: lineRange,
                                               actualCharacterRange: nil)
            let fragment = layout.lineFragmentRect(
                forGlyphAt: min(glyphRange.location, max(layout.numberOfGlyphs - 1, 0)),
                effectiveRange: nil)

            // 关键：从文本视图坐标转到标尺坐标。
            // 自己拿 contentView.bounds.minY 去减会错位——标尺和文本视图
            // 的原点、翻转都不同，必须让 AppKit 换算。
            let inText = NSPoint(x: 0, y: fragment.minY + tv.textContainerOrigin.y)
            let y = tv.convert(inText, to: self).y

            if y >= -fragment.height && y <= bounds.height - 10 {
                let s = "\(line)" as NSString
                let size = s.size(withAttributes: Self.lineNumberAttrs)
                s.draw(at: NSPoint(x: ruleThickness - size.width - 8,
                                   y: y + (fragment.height - size.height) / 2),
                       withAttributes: Self.lineNumberAttrs)
            }

            if lineRange.length == 0 { break }
            location = lineRange.location + lineRange.length
            line += 1
        }
    }
}
