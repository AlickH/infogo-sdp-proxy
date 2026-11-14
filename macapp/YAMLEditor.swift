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
        // 关闭自动替换：YAML 里的引号、破折号被「智能」替换会直接写坏配置
        tv.isAutomaticQuoteSubstitutionEnabled = false
        tv.isAutomaticDashSubstitutionEnabled = false
        tv.isAutomaticTextReplacementEnabled = false
        tv.isAutomaticSpellingCorrectionEnabled = false
        tv.delegate = context.coordinator
        tv.string = text

        // 行号标尺
        scroll.hasVerticalRuler = true
        scroll.rulersVisible = true
        scroll.verticalRulerView = LineNumberRuler(textView: tv)
        scroll.hasHorizontalRuler = false

        context.coordinator.textView = tv
        context.coordinator.scrollView = scroll
        context.coordinator.highlight(tv)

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
        // 只在外部内容真的变了时回写，否则每次刷新光标都会跳回开头
        if tv.string != text {
            let sel = tv.selectedRange()
            tv.string = text
            tv.setSelectedRange(NSRange(location: min(sel.location, text.utf16.count), length: 0))
            context.coordinator.highlight(tv)
        }
        (scroll.verticalRulerView as? LineNumberRuler)?.needsDisplay = true
    }

    static func dismantleNSView(_ scroll: NSScrollView, coordinator: Coordinator) {
        NotificationCenter.default.removeObserver(coordinator)
    }

    static let font = NSFont.monospacedSystemFont(ofSize: 12, weight: .regular)

    // MARK: - 高亮

    final class Coordinator: NSObject, NSTextViewDelegate {
        let parent: YAMLEditor
        weak var textView: NSTextView?
        weak var scrollView: NSScrollView?

        init(_ parent: YAMLEditor) { self.parent = parent }

        func textDidChange(_ notification: Notification) {
            guard let tv = notification.object as? NSTextView else { return }
            parent.text = tv.string
            highlight(tv)
            (scrollView?.verticalRulerView as? LineNumberRuler)?.needsDisplay = true
        }

        @objc func boundsChanged(_ note: Notification) {
            (scrollView?.verticalRulerView as? LineNumberRuler)?.needsDisplay = true
        }

        /// 逐行扫描着色。
        ///
        /// 用正则而不是完整 YAML 解析器：编辑器要的是「看起来清楚」，
        /// 不是语义正确。整份文档解析在输入过程中会卡，正则足够。
        func highlight(_ tv: NSTextView) {
            let text = tv.string
            let full = NSRange(location: 0, length: (text as NSString).length)
            let storage = tv.textStorage!

            storage.beginEditing()
            storage.setAttributes([.font: YAMLEditor.font, .foregroundColor: NSColor.labelColor],
                                  range: full)

            func apply(_ pattern: String, _ color: NSColor) {
                guard let re = try? NSRegularExpression(pattern: pattern,
                                                        options: [.anchorsMatchLines]) else { return }
                for m in re.matches(in: text, range: full) {
                    storage.addAttribute(.foregroundColor, value: color, range: m.range)
                }
            }

            // 顺序有意义：后应用的覆盖前面的
            apply(#"^\s*-\s"#, .systemTeal)                     // 列表项
            apply(#"^\s*#.*$"#, .secondaryLabelColor)           // 整行注释
            apply(#"[^:\s][^:]*:"#, .systemBlue)                // 键
            apply(#""[^"]*""#, .systemGreen)                    // 字符串
            apply(#"'[^']*'"#, .systemGreen)
            apply(#"\b(true|false|null|yes|no)\b"#, .systemPurple)
            apply(#"\b\d+(\.\d+)?\b"#, .systemOrange)           // 数字
            apply(#"\s#.*$"#, .secondaryLabelColor)             // 行尾注释

            storage.endEditing()
        }
    }
}

/// 行号标尺。
///
/// 按文本布局逐行取行首 y 坐标；只画可见区间，长文件也不会卡。
final class LineNumberRuler: NSRulerView {
    private weak var textView: NSTextView?

    init(textView: NSTextView) {
        self.textView = textView
        super.init(scrollView: textView.enclosingScrollView, orientation: .verticalRuler)
        clientView = textView
        ruleThickness = 44
    }

    required init(coder: NSCoder) { fatalError("init(coder:) 未实现") }

    /// 标尺用翻转坐标系，绘制方向与文本一致
    override var isFlipped: Bool { true }

    override func drawHashMarksAndLabels(in rect: NSRect) {
        guard let tv = textView,
              let layout = tv.layoutManager else { return }

        NSColor.controlBackgroundColor.setFill()
        bounds.fill()

        NSColor.separatorColor.setFill()
        NSRect(x: bounds.maxX - 1, y: bounds.minY, width: 1, height: bounds.height).fill()

        let text = tv.string as NSString
        let attrs: [NSAttributedString.Key: Any] = [
            .font: NSFont.monospacedDigitSystemFont(ofSize: 10, weight: .regular),
            .foregroundColor: NSColor.secondaryLabelColor,
        ]

        var line = 1
        var location = 0

        while location <= text.length {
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

            if y >= -24 && y <= bounds.height + 24 {
                let s = "\(line)" as NSString
                let size = s.size(withAttributes: attrs)
                s.draw(at: NSPoint(x: ruleThickness - size.width - 8,
                                   y: y + (fragment.height - size.height) / 2),
                       withAttributes: attrs)
            }

            if lineRange.length == 0 { break }
            location = lineRange.location + lineRange.length
            line += 1
        }
    }
}
