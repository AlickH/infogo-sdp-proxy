import SwiftUI
import AppKit
import QuartzCore
import Charts

enum OverviewSparklineScaleStyle {
    case byteRate
    case count
}

struct OverviewSparklineChart: View, Equatable {
    let primarySamples: [Double]
    let primaryTint: Color
    var pulseTint: Color? = nil
    var gridColor: Color = Color.white.opacity(0.16)
    var scaleStyle: OverviewSparklineScaleStyle = .byteRate
    var minimumScale: Double = 1024
    var height: CGFloat = 76
    var frameID: Date = Date()
    var sampleInterval: TimeInterval = 1.0
    var isPaused: Bool = false

    private var computedMaxVal: Double {
        max(minimumScale, primarySamples.max() ?? 0)
    }

    var body: some View {
        OverviewSparklineRepresentable(
            samples: primarySamples,
            tint: primaryTint,
            pulseTint: pulseTint ?? primaryTint,
            gridColor: gridColor,
            scaleStyle: scaleStyle,
            maxScale: computedMaxVal,
            minimumScale: minimumScale,
            frameID: frameID,
            sampleInterval: sampleInterval,
            isPaused: isPaused
        )
        .frame(maxWidth: .infinity)
        .frame(height: height)
        .allowsHitTesting(false)
    }
}

private struct OverviewSparklineRepresentable: NSViewRepresentable {
    let samples: [Double]
    let tint: Color
    let pulseTint: Color
    let gridColor: Color
    let scaleStyle: OverviewSparklineScaleStyle
    let maxScale: Double
    let minimumScale: Double
    let frameID: Date
    let sampleInterval: TimeInterval
    let isPaused: Bool

    func makeNSView(context: Context) -> OverviewSparklineNSView {
        let view = OverviewSparklineNSView()
        view.sparklineColor = NSColor(tint)
        view.pulseColor = NSColor(pulseTint)
        view.gridStrokeColor = NSColor(gridColor)
        view.scaleStyle = scaleStyle
        return view
    }

    func updateNSView(_ nsView: OverviewSparklineNSView, context: Context) {
        nsView.sparklineColor = NSColor(tint)
        nsView.pulseColor = NSColor(pulseTint)
        nsView.gridStrokeColor = NSColor(gridColor)
        nsView.scaleStyle = scaleStyle
        nsView.maxScale = maxScale
        nsView.minimumScale = minimumScale
        nsView.sampleInterval = sampleInterval
        nsView.frameID = frameID
        nsView.setPaused(isPaused)
        nsView.cachedData = samples
        if nsView.bounds.width > 4 {
            if nsView.needsUpdate(for: samples) {
                nsView.updateData(samples)
            }
        } else {
            nsView.needsLayout = true
        }
    }
}

private final class OverviewSparklineNSView: NSView {
    private static let gridLabelFont = NSFont.monospacedDigitSystemFont(ofSize: 8.5, weight: .medium)
    private static let easeOutTiming = CAMediaTimingFunction(name: .easeOut)
    private static let linearTiming = CAMediaTimingFunction(name: .linear)
    private static let easeInOutTiming = CAMediaTimingFunction(name: .easeInEaseOut)

    var sparklineColor: NSColor = .white {
        didSet {
            guard sparklineColor != oldValue else { return }
            updateColors()
        }
    }
    var pulseColor: NSColor = .white {
        didSet {
            guard pulseColor != oldValue else { return }
            updateColors()
        }
    }
    var gridStrokeColor: NSColor = NSColor.white.withAlphaComponent(0.16) {
        didSet {
            guard gridStrokeColor != oldValue else { return }
            updateGridColors()
        }
    }
    var scaleStyle: OverviewSparklineScaleStyle = .byteRate
    var maxScale: Double = 1
    var minimumScale: Double = 1
    var frameID: Date = Date()
    var sampleInterval: TimeInterval = 1.0
    var cachedData: [Double] = []
    private(set) var isPaused = false

    override var isFlipped: Bool { true }

    private let rootLayer = CALayer()
    private let maskedContainer = CALayer()
    private let viewportMask = CAShapeLayer()
    private let gridLineLayer = CALayer()
    private let gridLabelLayer = CALayer()
    private var gridLineLayers: [Double: CAShapeLayer] = [:]
    private var gridLabelLayers: [Double: CATextLayer] = [:]
    private let scrollLayer = CALayer()
    private let lineLayer = CAShapeLayer()
    private let fillLayer = CAShapeLayer()
    private let gradientLayer = CAGradientLayer()
    private let pulseContainer = CALayer()
    private let haloLayer = CAShapeLayer()
    private let dotLayer = CALayer()

    private let strokeWidth: CGFloat = 2.25
    private let gridLabelHeight: CGFloat = 10
    private let gridLabelLineGap: CGFloat = 1
    private var chartContentTop: CGFloat { gridLabelHeight + gridLabelLineGap }
    private let gridLabelLeading: CGFloat = 6

    private var previousSnapshot: [Double] = []
    private var leftBufferValue: Double?
    private var leftBufferValue2: Double?
    private var previousRenderScale: Double?
    private var lastLaidOutSize: CGSize = .zero
    private var lastRenderedData: [Double] = []
    private var lastRenderedFrameID: Date?
    private var lastRenderedMaxScale: Double?
    private var lastRenderedPaused: Bool?
    private var lastRenderedGridScale: Double?
    private var lastRenderedGridSize: CGSize?
    private var lastRenderedGridStyle: OverviewSparklineScaleStyle?
    private var hasPlayedInitialReveal = false
    /// 描线动画只在本次 App 运行里播放一次。
    ///
    /// 切到别的页面会销毁概览页，回来时 SwiftUI 重建 NSView，
    /// `hasPlayedInitialReveal` 也跟着回到 false；不额外记一笔的话，
    /// 每次回首页都会把整条折线重新描一遍。
    private static var hasPlayedSessionReveal = false
    private var isDisplayingShiftedPath = false

    private var scaleDisplayLink: CADisplayLink?
    private var isScaleAnimating = false
    private var currentRenderedScale: Double = 0
    private var scaleAnimationStartTime: CFTimeInterval = 0
    private var scaleAnimationDuration: CFTimeInterval = 0
    private var scaleAnimationFrom: Double = 1
    private var scaleAnimationTo: Double = 1
    private var activeData: [Double] = []
    private var activeStepX: CGFloat = 0
    private var activeDrawShift: CGFloat = 0

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        setup()
    }

    required init?(coder: NSCoder) {
        super.init(coder: coder)
        setup()
    }

    isolated deinit {
        scaleDisplayLink?.invalidate()
    }

    override func viewDidMoveToWindow() {
        super.viewDidMoveToWindow()
        if window == nil {
            stopScaleDisplayLink()
        } else if !isPaused, isScaleAnimating, activeData.count > 1 {
            startScaleDisplayLinkIfNeeded()
        }
    }

    private func setup() {
        wantsLayer = true
        layer?.masksToBounds = false
        guard let hostLayer = layer else { return }

        rootLayer.masksToBounds = false
        hostLayer.addSublayer(rootLayer)

        maskedContainer.mask = viewportMask
        rootLayer.addSublayer(maskedContainer)
        maskedContainer.addSublayer(gridLineLayer)
        maskedContainer.addSublayer(scrollLayer)

        gridLabelLayer.zPosition = 20
        rootLayer.addSublayer(gridLabelLayer)

        gradientLayer.startPoint = CGPoint(x: 0.5, y: 0.0)
        gradientLayer.endPoint = CGPoint(x: 0.5, y: 1.0)
        gradientLayer.mask = fillLayer
        scrollLayer.addSublayer(gradientLayer)

        lineLayer.fillColor = nil
        lineLayer.lineWidth = strokeWidth
        lineLayer.lineCap = .round
        lineLayer.lineJoin = .round
        lineLayer.strokeEnd = 1
        lineLayer.zPosition = 10
        scrollLayer.addSublayer(lineLayer)

        pulseContainer.zPosition = 10_000
        pulseContainer.isHidden = true
        rootLayer.addSublayer(pulseContainer)

        haloLayer.fillColor = nil
        haloLayer.lineWidth = 1.6
        let haloSize: CGFloat = 14
        haloLayer.bounds = CGRect(x: 0, y: 0, width: haloSize, height: haloSize)
        haloLayer.path = CGPath(ellipseIn: haloLayer.bounds, transform: nil)
        haloLayer.position = .zero
        haloLayer.zPosition = 10_000
        pulseContainer.addSublayer(haloLayer)

        dotLayer.bounds = CGRect(x: 0, y: 0, width: 12, height: 12)
        dotLayer.cornerRadius = 6
        dotLayer.borderWidth = 2
        dotLayer.borderColor = NSColor.white.cgColor
        dotLayer.position = .zero
        dotLayer.zPosition = 10_001
        pulseContainer.addSublayer(dotLayer)

        updateColors()
        updateGridColors()
    }

    override func layout() {
        super.layout()
        let sizeChanged = bounds.size != lastLaidOutSize
        guard sizeChanged || lastLaidOutSize == .zero else { return }
        lastLaidOutSize = bounds.size
        guard bounds.width > 4, bounds.height > 8 else { return }

        let stepX = bounds.width / CGFloat(max(max(20, cachedData.count) - 1, 1))
        let drawingSize = CGSize(width: bounds.width + stepX, height: bounds.height)
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        rootLayer.frame = bounds
        maskedContainer.frame = bounds
        gridLineLayer.frame = bounds
        gridLabelLayer.frame = bounds
        viewportMask.path = CGPath(rect: bounds, transform: nil)
        scrollLayer.bounds = CGRect(origin: .zero, size: drawingSize)
        scrollLayer.position = CGPoint(x: drawingSize.width / 2, y: drawingSize.height / 2)
        lineLayer.frame = CGRect(origin: .zero, size: drawingSize)
        gradientLayer.frame = CGRect(x: -stepX, y: 0, width: bounds.width + stepX * 2, height: bounds.height)
        fillLayer.frame = CGRect(x: stepX, y: 0, width: drawingSize.width, height: drawingSize.height)
        CATransaction.commit()

        if sizeChanged, cachedData.count > 1 {
            updateData(cachedData, isLayoutPass: true)
        }
    }

    private func updateColors() {
        let srgb = (sparklineColor.usingColorSpace(.sRGB) ?? sparklineColor)
        let pulseSRGB = (pulseColor.usingColorSpace(.sRGB) ?? pulseColor)
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        lineLayer.strokeColor = srgb.cgColor
        gradientLayer.colors = [
            srgb.withAlphaComponent(0.36).cgColor,
            srgb.withAlphaComponent(0.03).cgColor,
        ]
        haloLayer.strokeColor = pulseSRGB.withAlphaComponent(0.85).cgColor
        dotLayer.backgroundColor = pulseSRGB.cgColor
        CATransaction.commit()
    }

    private func updateGridColors() {
        let srgb = (gridStrokeColor.usingColorSpace(.sRGB) ?? gridStrokeColor)
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        gridLineLayers.values.forEach { $0.strokeColor = srgb.cgColor }
        gridLabelLayers.values.forEach { $0.foregroundColor = NSColor.white.withAlphaComponent(0.64).cgColor }
        CATransaction.commit()
    }

    func setPaused(_ paused: Bool) {
        guard isPaused != paused else { return }
        isPaused = paused
        if paused {
            isScaleAnimating = false
            stopScaleDisplayLink()
            haloLayer.removeAnimation(forKey: "pulse")
            scrollLayer.removeAnimation(forKey: "scroll")
            pulseContainer.removeAnimation(forKey: "pulseY")
        } else if cachedData.count > 1, bounds.width > 4 {
            startHaloPulseIfNeeded()
            updateData(cachedData)
        }
    }

    func needsUpdate(for newData: [Double]) -> Bool {
        lastRenderedData != newData ||
        lastRenderedFrameID != frameID ||
        lastRenderedMaxScale != maxScale ||
        lastRenderedPaused != isPaused
    }

    private func startHaloPulseIfNeeded() {
        guard !isPaused, haloLayer.animation(forKey: "pulse") == nil else { return }
        let scaleAnim = CABasicAnimation(keyPath: "transform.scale")
        scaleAnim.fromValue = 1.0
        scaleAnim.toValue = 15.0 / 7.0

        let opacityAnim = CABasicAnimation(keyPath: "opacity")
        opacityAnim.fromValue = 0.85
        opacityAnim.toValue = 0.0

        let group = CAAnimationGroup()
        group.animations = [scaleAnim, opacityAnim]
        group.duration = 1.0
        group.repeatCount = .infinity
        group.timingFunction = CAMediaTimingFunction(name: .easeOut)
        haloLayer.add(group, forKey: "pulse")
    }

    func updateData(_ newData: [Double], isLayoutPass: Bool = false) {
        guard newData.count > 1, bounds.width > 4, bounds.height > 8 else { return }
        let renderScale = max(maxScale, minimumScale, 1)
        let oldRenderScale = previousRenderScale ?? renderScale
        let scaleChanged = abs(oldRenderScale - renderScale) > 0.000_001
        let width = bounds.width
        let height = bounds.height
        let stepX = width / CGFloat(max(max(20, newData.count) - 1, 1))

        updateScaleGrid(scale: renderScale, width: width, height: height, animated: scaleChanged && !isLayoutPass)

        if !previousSnapshot.isEmpty, !isLayoutPass {
            leftBufferValue2 = leftBufferValue ?? previousSnapshot.first
            leftBufferValue = previousSnapshot.first
        }
        if !isLayoutPass {
            previousSnapshot = newData
        }

        if !hasPlayedInitialReveal || isLayoutPass || isPaused {
            isScaleAnimating = false
            stopScaleDisplayLink()
            currentRenderedScale = renderScale
            let curvePoints = makeCurvePoints(data: newData, stepX: stepX, drawShift: 0, height: height, scale: renderScale)
            let paths = makePaths(curvePoints: curvePoints, height: height)
            let pulsePosition = CGPoint(x: width, y: curvePoints.last?.y ?? height)
            CATransaction.begin()
            CATransaction.setDisableActions(true)
            scrollLayer.removeAnimation(forKey: "scroll")
            pulseContainer.removeAnimation(forKey: "pulseY")
            lineLayer.path = paths.line
            lineLayer.strokeEnd = 1
            fillLayer.path = paths.fill
            fillLayer.opacity = 1
            scrollLayer.transform = CATransform3DIdentity
            pulseContainer.position = pulsePosition
            pulseContainer.opacity = 1
            pulseContainer.isHidden = false
            CATransaction.commit()

            if !hasPlayedInitialReveal && window != nil {
                if !Self.hasPlayedSessionReveal {
                    let timing = CAMediaTimingFunction(name: .easeOut)
                    let reveal = CABasicAnimation(keyPath: "strokeEnd")
                    reveal.fromValue = 0
                    reveal.toValue = 1
                    reveal.duration = 0.45
                    reveal.timingFunction = timing
                    lineLayer.add(reveal, forKey: "initialReveal")
                    Self.hasPlayedSessionReveal = true
                }
                hasPlayedInitialReveal = true
            }
            if !isPaused { startHaloPulseIfNeeded() }
            isDisplayingShiftedPath = false
            previousRenderScale = renderScale
            recordRendered(newData: newData)
            return
        }

        let drawShift = stepX
        let prevTx = scrollLayer.presentation()?.transform.m41 ?? scrollLayer.transform.m41
        let scrollStart: CGFloat = isDisplayingShiftedPath ? min(max(prevTx + stepX, -stepX), stepX) : 0
        let effectiveDuration = max(0.18, sampleInterval)

        let startScale = scaleChanged
            ? max(currentRenderedScale > 0 ? currentRenderedScale : oldRenderScale, 1)
            : renderScale
        let willAnimateScale = scaleChanged && abs(startScale - renderScale) > 0.000_001
        let scaleDuration = min(0.28, effectiveDuration)
        let startCurvePoints = makeCurvePoints(data: newData, stepX: stepX, drawShift: drawShift, height: height, scale: startScale)
        let paths = makePaths(curvePoints: startCurvePoints, height: height)

        activeData = newData
        activeStepX = stepX
        activeDrawShift = drawShift
        currentRenderedScale = startScale

        let keyframeSteps = 24
        var pulseYValues: [CGFloat] = []
        pulseYValues.reserveCapacity(keyframeSteps + 1)
        for step in 0...keyframeSteps {
            let u = Double(step) / Double(keyframeSteps)
            let tx = scrollStart + (-stepX - scrollStart) * CGFloat(u)
            let curveAtT: [CGPoint]
            if willAnimateScale {
                let t = u * effectiveDuration
                let scaleProgress = min(max(t / max(scaleDuration, 0.001), 0), 1)
                let eased = 0.5 - cos(scaleProgress * .pi) * 0.5
                let scaleAtT = max(startScale + (renderScale - startScale) * eased, 1)
                curveAtT = makeCurvePoints(data: newData, stepX: stepX, drawShift: drawShift, height: height, scale: scaleAtT)
            } else {
                curveAtT = startCurvePoints
            }
            pulseYValues.append(evaluateCurveY(points: curveAtT, atX: width - tx))
        }

        let scrollAnim = CABasicAnimation(keyPath: "transform.translation.x")
        scrollAnim.fromValue = scrollStart
        scrollAnim.toValue = -stepX
        scrollAnim.duration = effectiveDuration
        scrollAnim.timingFunction = CAMediaTimingFunction(name: .linear)
        scrollAnim.fillMode = .backwards

        let pulseYAnim = CAKeyframeAnimation(keyPath: "position.y")
        pulseYAnim.values = pulseYValues
        pulseYAnim.duration = effectiveDuration
        pulseYAnim.calculationMode = .linear
        pulseYAnim.fillMode = .backwards

        if willAnimateScale {
            isScaleAnimating = true
            scaleAnimationStartTime = CACurrentMediaTime()
            scaleAnimationDuration = scaleDuration
            scaleAnimationFrom = startScale
            scaleAnimationTo = renderScale
        } else {
            isScaleAnimating = false
            stopScaleDisplayLink()
            currentRenderedScale = renderScale
        }

        CATransaction.begin()
        CATransaction.setDisableActions(true)
        scrollLayer.removeAnimation(forKey: "scroll")
        pulseContainer.removeAnimation(forKey: "pulseY")
        lineLayer.path = paths.line
        lineLayer.strokeEnd = 1
        fillLayer.path = paths.fill
        fillLayer.opacity = 1
        scrollLayer.transform = CATransform3DMakeTranslation(-stepX, 0, 0)
        scrollLayer.add(scrollAnim, forKey: "scroll")
        pulseContainer.position = CGPoint(x: width, y: pulseYValues.last ?? height)
        pulseContainer.opacity = 1
        pulseContainer.isHidden = false
        pulseContainer.add(pulseYAnim, forKey: "pulseY")
        CATransaction.commit()

        if willAnimateScale {
            startScaleDisplayLinkIfNeeded()
        }
        startHaloPulseIfNeeded()
        isDisplayingShiftedPath = true
        previousRenderScale = renderScale
        recordRendered(newData: newData)
    }

    private func recordRendered(newData: [Double]) {
        lastRenderedData = newData
        lastRenderedFrameID = frameID
        lastRenderedMaxScale = maxScale
        lastRenderedPaused = isPaused
    }

    // MARK: - CADisplayLink 仅在标尺变化时平滑变形

    private func startScaleDisplayLinkIfNeeded() {
        guard !isPaused, window != nil, scaleDisplayLink == nil else { return }
        let link = self.displayLink(target: self, selector: #selector(handleScaleDisplayLinkFrame))
        link.add(to: .main, forMode: .common)
        scaleDisplayLink = link
    }

    private func stopScaleDisplayLink() {
        scaleDisplayLink?.invalidate()
        scaleDisplayLink = nil
    }

    @objc private func handleScaleDisplayLinkFrame() {
        guard !isPaused, isScaleAnimating, bounds.width > 4, bounds.height > 8, activeData.count > 1 else {
            isScaleAnimating = false
            stopScaleDisplayLink()
            return
        }

        let elapsed = CACurrentMediaTime() - scaleAnimationStartTime
        let progress = min(max(elapsed / max(scaleAnimationDuration, 0.001), 0), 1)
        let easedProgress = 0.5 - cos(progress * .pi) * 0.5
        let scale = scaleAnimationFrom + (scaleAnimationTo - scaleAnimationFrom) * easedProgress
        let nextScale = max(scale, 1)
        currentRenderedScale = nextScale

        let curvePoints = makeCurvePoints(
            data: activeData,
            stepX: activeStepX,
            drawShift: activeDrawShift,
            height: bounds.height,
            scale: nextScale
        )
        let paths = makePaths(curvePoints: curvePoints, height: bounds.height)

        CATransaction.begin()
        CATransaction.setDisableActions(true)
        lineLayer.path = paths.line
        fillLayer.path = paths.fill
        CATransaction.commit()

        if progress >= 1 {
            isScaleAnimating = false
            currentRenderedScale = max(scaleAnimationTo, 1)
            stopScaleDisplayLink()
        }
    }

    // MARK: - 动态网格与 Y 轴刻度平滑动画

    private func updateScaleGrid(scale: Double, width: CGFloat, height: CGFloat, animated: Bool) {
        guard width > 0, height > 0 else { return }
        let size = CGSize(width: width, height: height)
        guard lastRenderedGridScale != scale || lastRenderedGridSize != size || lastRenderedGridStyle != scaleStyle else {
            return
        }
        lastRenderedGridScale = scale
        lastRenderedGridSize = size
        lastRenderedGridStyle = scaleStyle

        CATransaction.begin()
        CATransaction.setDisableActions(true)
        gridLineLayer.frame = CGRect(x: 0, y: 0, width: width, height: height)
        gridLabelLayer.frame = CGRect(x: 0, y: 0, width: width, height: height)

        let tickValues = niceGridTickValues(for: scale, splitNumber: 4)
        let labelValues = filteredLabelValues(tickValues: tickValues, scale: scale, height: height)
        let tickSet = Set(tickValues.map(gridKey))
        let labelSet = Set(labelValues.map(gridKey))

        for key in gridLineLayers.keys where !tickSet.contains(key) {
            if let layer = gridLineLayers.removeValue(forKey: key) {
                fadeOutAndRemove(layer, duration: animated ? 0.2 : 0)
            }
        }
        for key in gridLabelLayers.keys where !labelSet.contains(key) {
            if let layer = gridLabelLayers.removeValue(forKey: key) {
                fadeOutAndRemove(layer, duration: animated ? 0.2 : 0)
            }
        }

        let lineColor = (gridStrokeColor.usingColorSpace(.sRGB) ?? gridStrokeColor).cgColor
        let labelColor = NSColor.white.withAlphaComponent(0.64).cgColor
        let backingScale = window?.backingScaleFactor ?? NSScreen.main?.backingScaleFactor ?? 2.0

        for value in tickValues {
            let y = calculateY(value: value, height: height, scale: scale)
            let linePath = CGMutablePath()
            linePath.move(to: CGPoint(x: 0, y: y))
            linePath.addLine(to: CGPoint(x: width, y: y))

            let key = gridKey(value)
            let line = gridLineLayers[key] ?? CAShapeLayer()
            let oldPath = line.presentation()?.path ?? line.path
            line.path = linePath
            line.strokeColor = lineColor
            line.lineWidth = 0.75
            line.lineDashPattern = [3, 3]
            line.fillColor = nil
            if line.superlayer == nil {
                line.opacity = animated ? 0 : 1
                gridLineLayer.addSublayer(line)
                gridLineLayers[key] = line
                if animated { animateOpacity(layer: line, from: 0, to: 1, duration: 0.2) }
            } else if animated, let oldPath {
                animatePath(layer: line, from: oldPath, to: linePath, duration: 0.28)
            }

            guard labelValues.contains(where: { abs($0 - value) < 0.000_001 }) else { continue }

            let label = gridLabelLayers[key] ?? CATextLayer()
            label.contentsScale = backingScale
            label.string = formatTick(value)
            label.font = Self.gridLabelFont
            label.fontSize = 8.5
            label.foregroundColor = labelColor
            label.alignmentMode = .left
            label.truncationMode = .end
            let rawLabelY = y - gridLabelHeight - gridLabelLineGap
            let labelY = min(max(0, rawLabelY), max(0, height - gridLabelHeight))
            let newFrame = CGRect(
                x: gridLabelLeading,
                y: labelY,
                width: min(70, max(width - gridLabelLeading, 0)),
                height: gridLabelHeight
            )
            let oldFrame = label.presentation()?.frame ?? label.frame
            label.frame = newFrame
            if label.superlayer == nil {
                label.opacity = animated ? 0 : 1
                gridLabelLayer.addSublayer(label)
                gridLabelLayers[key] = label
                if animated { animateOpacity(layer: label, from: 0, to: 1, duration: 0.2) }
            } else if animated, oldFrame != .zero {
                animateFrame(layer: label, from: oldFrame, to: newFrame, duration: 0.28)
            }
        }
        CATransaction.commit()
    }

    private func animatePath(layer: CAShapeLayer, from: CGPath, to: CGPath, duration: CFTimeInterval) {
        let anim = CABasicAnimation(keyPath: "path")
        anim.fromValue = from
        anim.toValue = to
        anim.duration = duration
        anim.timingFunction = Self.easeInOutTiming
        layer.add(anim, forKey: "pathMove")
    }

    private func animateFrame(layer: CALayer, from: CGRect, to: CGRect, duration: CFTimeInterval) {
        let boundsAnim = CABasicAnimation(keyPath: "bounds")
        boundsAnim.fromValue = CGRect(origin: .zero, size: from.size)
        boundsAnim.toValue = CGRect(origin: .zero, size: to.size)
        boundsAnim.duration = duration
        boundsAnim.timingFunction = Self.easeInOutTiming
        layer.add(boundsAnim, forKey: "boundsMove")

        let posAnim = CABasicAnimation(keyPath: "position")
        posAnim.fromValue = CGPoint(x: from.midX, y: from.midY)
        posAnim.toValue = CGPoint(x: to.midX, y: to.midY)
        posAnim.duration = duration
        posAnim.timingFunction = Self.easeInOutTiming
        layer.add(posAnim, forKey: "positionMove")
    }

    private func animateOpacity(layer: CALayer, from: Float, to: Float, duration: CFTimeInterval) {
        let anim = CABasicAnimation(keyPath: "opacity")
        anim.fromValue = from
        anim.toValue = to
        anim.duration = duration
        anim.timingFunction = CAMediaTimingFunction(name: .easeInEaseOut)
        layer.opacity = to
        layer.add(anim, forKey: "opacity")
    }

    private func fadeOutAndRemove(_ layer: CALayer, duration: CFTimeInterval) {
        guard duration > 0 else {
            layer.removeFromSuperlayer()
            return
        }
        CATransaction.begin()
        CATransaction.setCompletionBlock {
            layer.removeFromSuperlayer()
        }
        animateOpacity(layer: layer, from: layer.presentation()?.opacity ?? layer.opacity, to: 0, duration: duration)
        CATransaction.commit()
    }

    private func niceGridTickValues(for scale: Double, splitNumber: Int) -> [Double] {
        let topValue = max(scale, 1)
        let rawStep = topValue / Double(max(splitNumber, 1))
        let exponent = floor(log10(rawStep))
        let magnitude = pow(10, exponent)
        let normalized = rawStep / magnitude
        let niceNormalized: Double = normalized < 1.5 ? 1 : (normalized < 2.5 ? 2 : (normalized < 4 ? 3 : (normalized < 7 ? 5 : 10)))
        let interval = niceNormalized * magnitude
        let precision = max(0, -Int(floor(log10(interval)))) + 2
        let multiplier = pow(10, Double(precision))
        let roundVal: (Double) -> Double = { ($0 * multiplier).rounded() / multiplier }

        let niceMax = roundVal(floor(topValue / interval) * interval)
        var values: [Double] = []
        var tick = 0.0
        while tick <= niceMax {
            values.append(tick)
            tick = roundVal(tick + interval)
        }
        if topValue > (values.last ?? niceMax) {
            values.append(topValue)
        }
        return values.sorted(by: >)
    }

    private func filteredLabelValues(tickValues: [Double], scale: Double, height: CGFloat) -> [Double] {
        guard tickValues.count > 1,
              let topTick = tickValues.first,
              abs(topTick - max(scale, 1)) < 0.000_001 else {
            return tickValues
        }
        let nextTick = tickValues[1]
        let topY = calculateY(value: topTick, height: height, scale: scale)
        let nextY = calculateY(value: nextTick, height: height, scale: scale)
        if abs(nextY - topY) < gridLabelHeight {
            return tickValues.filter { abs($0 - nextTick) >= 0.000_001 }
        }
        return tickValues
    }

    private func gridKey(_ value: Double) -> Double {
        (value * 1_000).rounded() / 1_000
    }

    private func formatTick(_ value: Double) -> String {
        switch scaleStyle {
        case .count:
            return "\(Int(value.rounded()))"
        case .byteRate:
            if value < 1024 { return "\(Int(value.rounded())) B" }
            let kb = value / 1024
            if kb < 1024 { return String(format: kb >= 100 ? "%.0f K" : "%.1f K", kb) }
            let mb = kb / 1024
            return String(format: mb >= 100 ? "%.0f M" : "%.2f M", mb)
        }
    }

    // MARK: - 路径与平滑曲线

    private func calculateY(value: Double, height: CGFloat, scale: Double) -> CGFloat {
        let minY = chartContentTop
        let maxY = height - strokeWidth / 2
        let availableHeight = max(maxY - minY, 1)
        let ratio = max(0, min(1, value / max(scale, 1)))
        return maxY - availableHeight * CGFloat(ratio)
    }

    private func makeCurvePoints(
        data: [Double],
        stepX: CGFloat,
        drawShift: CGFloat,
        height: CGFloat,
        scale: Double
    ) -> [CGPoint] {
        var points: [CGPoint] = []
        if drawShift > 0 {
            points.reserveCapacity(data.count + 2)
            let bufferValue = leftBufferValue ?? data.first ?? 0
            let bufferValue2 = leftBufferValue2 ?? bufferValue
            points.append(CGPoint(x: -stepX, y: calculateY(value: bufferValue2, height: height, scale: scale)))
            points.append(CGPoint(x: 0, y: calculateY(value: bufferValue, height: height, scale: scale)))
            for (idx, v) in data.enumerated() {
                points.append(CGPoint(x: CGFloat(idx) * stepX + drawShift, y: calculateY(value: v, height: height, scale: scale)))
            }
        } else {
            points.reserveCapacity(data.count)
            for (idx, v) in data.enumerated() {
                points.append(CGPoint(x: CGFloat(idx) * stepX, y: calculateY(value: v, height: height, scale: scale)))
            }
        }
        return points
    }

    private func makePaths(
        curvePoints: [CGPoint],
        height: CGFloat
    ) -> (line: CGPath, fill: CGPath) {
        let linePath = CGMutablePath()
        let fillPath = CGMutablePath()
        guard let first = curvePoints.first, let last = curvePoints.last else {
            return (linePath, fillPath)
        }
        linePath.move(to: first)
        fillPath.move(to: first)
        appendSmoothCurve(to: linePath, points: curvePoints)
        appendSmoothCurve(to: fillPath, points: curvePoints)

        fillPath.addLine(to: CGPoint(x: last.x, y: height))
        fillPath.addLine(to: CGPoint(x: first.x, y: height))
        fillPath.closeSubpath()
        return (linePath, fillPath)
    }

    private func curveControlPoints(for points: [CGPoint], at index: Int) -> (c1: CGPoint, c2: CGPoint) {
        let tension: CGFloat = 1.0
        let previous = index > 0 ? points[index - 1] : points[index]
        let start = points[index]
        let end = points[index + 1]
        let next = index + 2 < points.count ? points[index + 2] : end
        let minY = min(start.y, end.y)
        let maxY = max(start.y, end.y)
        let c1 = CGPoint(
            x: start.x + (end.x - previous.x) * tension / 6,
            y: min(max(start.y + (end.y - previous.y) * tension / 6, minY), maxY)
        )
        let c2 = CGPoint(
            x: end.x - (next.x - start.x) * tension / 6,
            y: min(max(end.y - (next.y - start.y) * tension / 6, minY), maxY)
        )
        return (c1, c2)
    }

    private func appendSmoothCurve(to path: CGMutablePath, points: [CGPoint]) {
        guard points.count > 1 else { return }
        for index in 0..<(points.count - 1) {
            let (c1, c2) = curveControlPoints(for: points, at: index)
            path.addCurve(to: points[index + 1], control1: c1, control2: c2)
        }
    }

    private func evaluateCurveY(points: [CGPoint], atX targetX: CGFloat) -> CGFloat {
        guard let first = points.first else { return 0 }
        guard points.count > 1, let last = points.last else { return first.y }
        if targetX <= first.x { return first.y }
        if targetX >= last.x { return last.y }

        for index in 0..<(points.count - 1) {
            let p0 = points[index]
            let p3 = points[index + 1]
            if targetX >= p0.x && targetX <= p3.x {
                let (p1, p2) = curveControlPoints(for: points, at: index)
                var lo: CGFloat = 0
                var hi: CGFloat = 1
                for _ in 0..<10 {
                    let u = (lo + hi) * 0.5
                    let m = 1 - u
                    let x = m * m * m * p0.x + 3 * m * m * u * p1.x + 3 * m * u * u * p2.x + u * u * u * p3.x
                    if x < targetX {
                        lo = u
                    } else {
                        hi = u
                    }
                }
                let u = (lo + hi) * 0.5
                let m = 1 - u
                return m * m * m * p0.y + 3 * m * m * u * p1.y + 3 * m * u * u * p2.y + u * u * u * p3.y
            }
        }
        return last.y
    }
}

struct OverviewTrafficSample: Equatable {
    let upRate: Double
    let downRate: Double
}

struct OverviewTrafficDumbbellChart: View, Equatable {
    let samples: [OverviewTrafficSample]
    let isActive: Bool
    let uploadTint: Color
    let downloadTint: Color
    var minimumScale: Double = 1024
    var height: CGFloat = 84

    var body: some View {
        OverviewTrafficDumbbellRepresentable(
            samples: samples,
            isActive: isActive,
            uploadTint: uploadTint,
            downloadTint: downloadTint,
            minimumScale: minimumScale
        )
        .frame(maxWidth: .infinity)
        .frame(height: height)
        .allowsHitTesting(false)
    }
}

private struct OverviewTrafficDumbbellRepresentable: NSViewRepresentable {
    let samples: [OverviewTrafficSample]
    let isActive: Bool
    let uploadTint: Color
    let downloadTint: Color
    let minimumScale: Double

    func makeNSView(context: Context) -> OverviewTrafficDumbbellNSView {
        let view = OverviewTrafficDumbbellNSView()
        view.uploadNSColor = NSColor(uploadTint)
        view.downloadNSColor = NSColor(downloadTint)
        view.minimumScale = minimumScale
        return view
    }

    func updateNSView(_ nsView: OverviewTrafficDumbbellNSView, context: Context) {
        let upNS = NSColor(uploadTint)
        let downNS = NSColor(downloadTint)
        if nsView.uploadNSColor != upNS { nsView.uploadNSColor = upNS }
        if nsView.downloadNSColor != downNS { nsView.downloadNSColor = downNS }
        nsView.minimumScale = minimumScale
        nsView.apply(samples: samples, isActive: isActive)
    }
}

/// Core Animation 胶囊流量图：用 30 组复用 CALayer + CASpringAnimation 在渲染服务侧执行弹簧动画，
/// 完整保留弹性起伏效果，同时彻底消除 90 个 SwiftUI 动画视图与 `.drawingGroup()` 离屏光栅化开销。
private final class OverviewTrafficDumbbellNSView: NSView {
    private static let easeInOutTiming = CAMediaTimingFunction(name: .easeInEaseOut)
    var uploadNSColor: NSColor = .white { didSet { cachedPalette = nil } }
    var downloadNSColor: NSColor = NSColor(red: 1.0, green: 0.88, blue: 0.45, alpha: 1.0) { didSet { cachedPalette = nil } }
    var minimumScale: Double = 1024

    private struct ColorPalette {
        let bothColors: [CGColor]
        let upOnlyColors: [CGColor]
        let downOnlyColors: [CGColor]
        let idleSampleColors: [CGColor]
        let emptySlotColors: [CGColor]
        let upDotCG: CGColor
        let downDotCG: CGColor
        let neutralDotCG: CGColor
        let clearCG: CGColor
    }
    private var cachedPalette: ColorPalette?

    private func palette() -> ColorPalette {
        if let cachedPalette { return cachedPalette }
        let upSRGB = uploadNSColor.usingColorSpace(.sRGB) ?? uploadNSColor
        let downSRGB = downloadNSColor.usingColorSpace(.sRGB) ?? downloadNSColor
        let whiteSRGB = NSColor.white.usingColorSpace(.sRGB) ?? .white
        let p = ColorPalette(
            bothColors: [
                upSRGB.withAlphaComponent(0.36).cgColor,
                downSRGB.withAlphaComponent(0.36).cgColor,
            ],
            upOnlyColors: [
                upSRGB.withAlphaComponent(0.38).cgColor,
                upSRGB.withAlphaComponent(0.24).cgColor,
            ],
            downOnlyColors: [
                downSRGB.withAlphaComponent(0.24).cgColor,
                downSRGB.withAlphaComponent(0.38).cgColor,
            ],
            idleSampleColors: [
                whiteSRGB.withAlphaComponent(0.48).cgColor,
                whiteSRGB.withAlphaComponent(0.48).cgColor,
            ],
            emptySlotColors: [
                whiteSRGB.withAlphaComponent(0.30).cgColor,
                whiteSRGB.withAlphaComponent(0.30).cgColor,
            ],
            upDotCG: upSRGB.cgColor,
            downDotCG: downSRGB.cgColor,
            neutralDotCG: whiteSRGB.withAlphaComponent(0.50).cgColor,
            clearCG: NSColor.clear.cgColor
        )
        cachedPalette = p
        return p
    }

    override var isFlipped: Bool { true }

    private let slotCount = 30
    private let midLineLayer = CAShapeLayer()
    private var slots: [SlotLayers] = []
    private var lastLaidOutSize: CGSize = .zero
    private var lastSamples: [OverviewTrafficSample] = []
    private var lastIsActive: Bool = false
    private var hasRenderedInitial = false

    private struct SlotLayers {
        let capsule: CAGradientLayer
        let topDot: CALayer
        let bottomDot: CALayer
    }

    override init(frame frameRect: NSRect) {
        super.init(frame: frameRect)
        setup()
    }

    required init?(coder: NSCoder) {
        super.init(coder: coder)
        setup()
    }

    private func setup() {
        wantsLayer = true
        layer?.masksToBounds = false
        guard let hostLayer = layer else { return }

        midLineLayer.fillColor = nil
        midLineLayer.strokeColor = NSColor.white.withAlphaComponent(0.22).cgColor
        midLineLayer.lineWidth = 0.5
        midLineLayer.lineDashPattern = [3, 3]
        hostLayer.addSublayer(midLineLayer)

        slots.reserveCapacity(slotCount)
        for _ in 0..<slotCount {
            let capsule = CAGradientLayer()
            capsule.startPoint = CGPoint(x: 0.5, y: 0.0)
            capsule.endPoint = CGPoint(x: 0.5, y: 1.0)
            capsule.masksToBounds = true
            hostLayer.addSublayer(capsule)

            let topDot = CALayer()
            topDot.masksToBounds = true
            hostLayer.addSublayer(topDot)

            let bottomDot = CALayer()
            bottomDot.masksToBounds = true
            hostLayer.addSublayer(bottomDot)

            slots.append(SlotLayers(capsule: capsule, topDot: topDot, bottomDot: bottomDot))
        }
    }

    override func layout() {
        super.layout()
        guard bounds.width > 4, bounds.height > 8 else { return }
        let sizeChanged = bounds.size != lastLaidOutSize
        guard sizeChanged || !hasRenderedInitial else { return }
        lastLaidOutSize = bounds.size
        updateMidLine()
        renderSlots(samples: lastSamples, isActive: lastIsActive, animated: false)
        hasRenderedInitial = true
    }

    func apply(samples: [OverviewTrafficSample], isActive: Bool) {
        let changed = samples != lastSamples || isActive != lastIsActive
        lastSamples = samples
        lastIsActive = isActive
        guard bounds.width > 4, bounds.height > 8 else {
            needsLayout = true
            return
        }
        if !hasRenderedInitial {
            lastLaidOutSize = bounds.size
            updateMidLine()
            renderSlots(samples: samples, isActive: isActive, animated: false)
            hasRenderedInitial = true
            return
        }
        guard changed else { return }
        renderSlots(samples: samples, isActive: isActive, animated: true)
    }

    private func updateMidLine() {
        let midY = bounds.height / 2
        let path = CGMutablePath()
        path.move(to: CGPoint(x: 0, y: midY))
        path.addLine(to: CGPoint(x: bounds.width, y: midY))
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        midLineLayer.frame = bounds
        midLineLayer.path = path
        CATransaction.commit()
    }

    private func extent(for rate: Double, scaleMax: Double, maxHalfSpan: CGFloat) -> CGFloat {
        guard rate > 0, scaleMax > 0 else { return 0 }
        let ratio = min(1, max(0, rate / scaleMax))
        let curved = pow(ratio, 0.52)
        return max(maxHalfSpan * 0.16, CGFloat(curved) * maxHalfSpan)
    }

    private func makeSpring(keyPath: String, from: Any, to: Any) -> CASpringAnimation {
        // 对齐 SwiftUI .spring(response: 0.42, dampingFraction: 0.78)
        let anim = CASpringAnimation(keyPath: keyPath)
        anim.mass = 1.0
        anim.stiffness = 223.8
        anim.damping = 23.34
        anim.fromValue = from
        anim.toValue = to
        anim.duration = anim.settlingDuration
        return anim
    }

    private func renderSlots(samples: [OverviewTrafficSample], isActive: Bool, animated: Bool) {
        let midY = bounds.height / 2
        let pad: CGFloat = 6
        let horizontalPad: CGFloat = 14
        let usableW = max(1, bounds.width - horizontalPad * 2)
        let dotSize = min(7.0, max(4.5, (usableW / CGFloat(slotCount)) * 0.52))
        let halfDot = dotSize / 2
        let maxHalfSpan = max(4, midY - pad - halfDot)
        let stepX = slotCount > 1 ? (usableW - dotSize) / CGFloat(slotCount - 1) : 0
        let activeCount = isActive ? min(samples.count, slotCount) : 0

        var maxRate: Double = 0
        for s in samples {
            if s.upRate > maxRate { maxRate = s.upRate }
            if s.downRate > maxRate { maxRate = s.downRate }
        }
        let scaleMax = max(minimumScale, maxRate) * 1.15

        let pal = palette()
        let clearCG = pal.clearCG
        let bothColors = pal.bothColors
        let upOnlyColors = pal.upOnlyColors
        let downOnlyColors = pal.downOnlyColors
        let idleSampleColors = pal.idleSampleColors
        let emptySlotColors = pal.emptySlotColors
        let upDotCG = pal.upDotCG
        let downDotCG = pal.downDotCG
        let neutralDotCG = pal.neutralDotCG

        let dotBounds = CGRect(x: 0, y: 0, width: dotSize, height: dotSize)

        CATransaction.begin()
        CATransaction.setDisableActions(true)

        for slotIndex in 0..<slotCount {
            let slot = slots[slotIndex]
            let sampleIndex = slotIndex - (slotCount - activeCount)
            let sample: OverviewTrafficSample? = (sampleIndex >= 0 && sampleIndex < activeCount)
                ? samples[samples.count - activeCount + sampleIndex]
                : nil

            let x = horizontalPad + halfDot + CGFloat(slotIndex) * stepX
            let upExtent = sample.map { extent(for: $0.upRate, scaleMax: scaleMax, maxHalfSpan: maxHalfSpan) } ?? 0
            let downExtent = sample.map { extent(for: $0.downRate, scaleMax: scaleMax, maxHalfSpan: maxHalfSpan) } ?? 0
            let topY = midY - upExtent
            let bottomY = midY + downExtent
            let barHeight = max(dotSize, (bottomY - topY) + dotSize)
            let barCenterY = (topY + bottomY) / 2
            let hasUp = upExtent > 0
            let hasDown = downExtent > 0

            let targetCapsuleBounds = CGRect(x: 0, y: 0, width: dotSize, height: barHeight)
            let targetCapsulePos = CGPoint(x: x, y: barCenterY)
            let targetTopPos = CGPoint(x: x, y: topY)
            let targetBottomPos = CGPoint(x: x, y: bottomY)

            let capsuleColors: [CGColor] = {
                if hasUp && hasDown { return bothColors }
                if hasUp { return upOnlyColors }
                if hasDown { return downOnlyColors }
                return sample == nil ? emptySlotColors : idleSampleColors
            }()

            let topColor: CGColor = hasUp ? upDotCG : (hasDown ? neutralDotCG : clearCG)
            let bottomColor: CGColor = hasDown ? downDotCG : (hasUp ? neutralDotCG : clearCG)
            let topOpacity: Float = (hasUp || hasDown) ? 1.0 : 0.0
            let bottomOpacity: Float = (hasUp || hasDown) ? 1.0 : 0.0

            if animated {
                let prevCapBounds = slot.capsule.presentation()?.bounds ?? slot.capsule.bounds
                let prevCapPos = slot.capsule.presentation()?.position ?? slot.capsule.position
                let prevTopPos = slot.topDot.presentation()?.position ?? slot.topDot.position
                let prevBotPos = slot.bottomDot.presentation()?.position ?? slot.bottomDot.position

                if abs(prevCapBounds.height - barHeight) > 0.25 {
                    slot.capsule.add(makeSpring(keyPath: "bounds.size.height", from: prevCapBounds.height, to: barHeight), forKey: "springHeight")
                }
                if abs(prevCapPos.y - barCenterY) > 0.25 {
                    slot.capsule.add(makeSpring(keyPath: "position.y", from: prevCapPos.y, to: barCenterY), forKey: "springY")
                }
                if abs(prevTopPos.y - topY) > 0.25 {
                    slot.topDot.add(makeSpring(keyPath: "position.y", from: prevTopPos.y, to: topY), forKey: "springY")
                }
                if abs(prevBotPos.y - bottomY) > 0.25 {
                    slot.bottomDot.add(makeSpring(keyPath: "position.y", from: prevBotPos.y, to: bottomY), forKey: "springY")
                }

                let prevTopOpacity = slot.topDot.presentation()?.opacity ?? slot.topDot.opacity
                if abs(prevTopOpacity - topOpacity) > 0.01 {
                    let fade = CABasicAnimation(keyPath: "opacity")
                    fade.fromValue = prevTopOpacity
                    fade.toValue = topOpacity
                    fade.duration = 0.25
                    fade.timingFunction = Self.easeInOutTiming
                    slot.topDot.add(fade, forKey: "fadeOpacity")
                }
                let prevBotOpacity = slot.bottomDot.presentation()?.opacity ?? slot.bottomDot.opacity
                if abs(prevBotOpacity - bottomOpacity) > 0.01 {
                    let fade = CABasicAnimation(keyPath: "opacity")
                    fade.fromValue = prevBotOpacity
                    fade.toValue = bottomOpacity
                    fade.duration = 0.25
                    fade.timingFunction = Self.easeInOutTiming
                    slot.bottomDot.add(fade, forKey: "fadeOpacity")
                }
            } else {
                slot.capsule.removeAllAnimations()
                slot.topDot.removeAllAnimations()
                slot.bottomDot.removeAllAnimations()
            }

            slot.capsule.cornerRadius = halfDot
            slot.capsule.bounds = targetCapsuleBounds
            slot.capsule.position = targetCapsulePos
            slot.capsule.colors = capsuleColors

            slot.topDot.cornerRadius = halfDot
            slot.topDot.bounds = dotBounds
            slot.topDot.position = targetTopPos
            slot.topDot.backgroundColor = topColor
            slot.topDot.opacity = topOpacity

            slot.bottomDot.cornerRadius = halfDot
            slot.bottomDot.bounds = dotBounds
            slot.bottomDot.position = targetBottomPos
            slot.bottomDot.backgroundColor = bottomColor
            slot.bottomDot.opacity = bottomOpacity
        }

        CATransaction.commit()
    }
}

private struct OverviewRatioRingSegment: Identifiable {
    let id: Int
    let value: Double
    let tint: Color

    var gradient: LinearGradient {
        LinearGradient(
            colors: [tint.opacity(0.68), tint],
            startPoint: .top,
            endPoint: .bottom
        )
    }
}

struct OverviewRatioRing: View, @MainActor Equatable {
    let segments: [(value: Double, color: Color)]
    var lineWidth: CGFloat = 11
    var size: CGFloat = 46
    var segmentGap: CGFloat = 3
    var endCornerRadius: CGFloat = 3

    static func == (lhs: OverviewRatioRing, rhs: OverviewRatioRing) -> Bool {
        guard lhs.segments.count == rhs.segments.count,
              lhs.lineWidth == rhs.lineWidth,
              lhs.size == rhs.size,
              lhs.segmentGap == rhs.segmentGap,
              lhs.endCornerRadius == rhs.endCornerRadius else { return false }
        for (a, b) in zip(lhs.segments, rhs.segments) {
            if a.value != b.value || a.color != b.color { return false }
        }
        return true
    }

    private var chartSegments: [OverviewRatioRingSegment] {
        let total = segments.reduce(0.0) { $0 + max(0, $1.value) }
        guard total > 0 else {
            return segments.enumerated().map { idx, item in
                OverviewRatioRingSegment(id: idx, value: 1, tint: item.color)
            }
        }
        return segments.enumerated().compactMap { idx, item in
            let v = max(0, item.value)
            guard v > 0 else { return nil }
            return OverviewRatioRingSegment(id: idx, value: v, tint: item.color)
        }
    }

    var body: some View {
        Chart(chartSegments) { segment in
            SectorMark(
                angle: .value("Total", segment.value),
                innerRadius: .fixed(max(1, (size - lineWidth * 2) / 2)),
                outerRadius: .fixed(size / 2),
                angularInset: segmentGap
            )
            .cornerRadius(endCornerRadius)
            .foregroundStyle(segment.gradient)
        }
        .frame(width: size, height: size)
        .chartLegend(.hidden)
        .chartBackground { _ in Color.clear }
        .accessibilityHidden(true)
    }
}


struct OverviewLatencyStatistics: Equatable {
    let min: Int
    let avg: Int
    let max: Int
}

struct OverviewLatencyTooltipState: Equatable {
    let id: String
    let value: Int
    let position: CGPoint
}

struct OverviewLatencyTooltipView: View {
    let value: Int

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 2) {
            OverviewNumericText(
                text: "\(value)",
                font: .system(size: 11, weight: .semibold),
                color: .white
            )
            Text("ms")
                .font(.system(size: 10, weight: .medium))
                .foregroundStyle(.white.opacity(0.76))
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        // 交给系统液态玻璃：描边、高光、阴影都由材质自己渲染。
        // 原先的黑底 + stroke + shadow 是手绘的，和卡片自身的玻璃质感不一致，
        // 也给滚动时多加了一层离屏阴影。
        .glassEffect(.regular, in: .rect(cornerRadius: 10, style: .continuous))
    }
}

struct OverviewLatencyRangeBar: View {
    let statistics: OverviewLatencyStatistics?
    var itemID: String = ""
    var coordinateSpaceName: String = "overviewLatencyCard"
    var onHoverAverage: ((String, OverviewLatencyTooltipState?) -> Void)? = nil
    private let minimumSegmentWidth: CGFloat = 6
    private let rangeBoundaries = [0, 50, 100, 200, 500, 1_000, 1_500, 2_000]

    var body: some View {
        GeometryReader { proxy in
            let width = proxy.size.width
            let seg = segment(for: width)
            let avgPos = position(for: statistics?.avg, in: width)

            ZStack(alignment: .leading) {
                ZStack(alignment: .leading) {
                    Capsule()
                        .fill(Color.white.opacity(0.20))
                        .frame(height: 8)

                    if let statistics {
                        Capsule()
                            .fill(
                                LinearGradient(
                                    colors: [barColor(statistics.min), barColor(statistics.max)],
                                    startPoint: .leading,
                                    endPoint: .trailing
                                )
                            )
                            .frame(width: seg.width, height: 8)
                            .offset(x: seg.origin)
                            .animation(.smooth(duration: 0.35), value: statistics)

                        Circle()
                            .fill(.black)
                            .frame(width: 14, height: 14)
                            .blendMode(.destinationOut)
                            .position(x: avgPos, y: proxy.size.height / 2)
                            .animation(.smooth(duration: 0.35), value: statistics)
                    }
                }
                .compositingGroup()

                if let statistics {
                    Circle()
                        .fill(.white)
                        .frame(width: 10, height: 10)
                        .frame(width: 24, height: 24)
                        .contentShape(Circle())
                        .onHover { hovering in
                            if hovering {
                                let frame = proxy.frame(in: .named(coordinateSpaceName))
                                onHoverAverage?(
                                    itemID,
                                    OverviewLatencyTooltipState(
                                        id: itemID,
                                        value: statistics.avg,
                                        position: CGPoint(x: frame.minX + avgPos, y: frame.midY - 22)
                                    )
                                )
                            } else {
                                onHoverAverage?(itemID, nil)
                            }
                        }
                        .position(x: avgPos, y: proxy.size.height / 2)
                        .animation(.smooth(duration: 0.35), value: statistics)
                        .accessibilityLabel(Text("平均延迟"))
                        .accessibilityValue(Text("\(statistics.avg) ms"))
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
        }
        .frame(height: 22)
    }

    private func barColor(_ millis: Int) -> Color {
        if millis == 0 || millis >= 800 { return Color(red: 1.0, green: 0.62, blue: 0.62) }
        if millis >= 400 { return Color(red: 1.0, green: 0.85, blue: 0.42) }
        return Color(red: 0.62, green: 0.96, blue: 0.72)
    }

    private func segment(for width: CGFloat) -> (origin: CGFloat, width: CGFloat) {
        guard let statistics, width > 0 else { return (0, 0) }
        let lowerBound = position(for: statistics.min, in: width)
        let upperBound = position(for: statistics.max, in: width)
        let segmentWidth = min(max(upperBound - lowerBound, minimumSegmentWidth), width)
        return (min(lowerBound, max(width - segmentWidth, 0)), segmentWidth)
    }

    private func position(for millis: Int?, in width: CGFloat) -> CGFloat {
        guard let millis else { return 0 }
        let range = max(displayMaximumMillis - displayMinimumMillis, 1)
        let ratio = min(max(CGFloat(millis - displayMinimumMillis) / CGFloat(range), 0), 1)
        return ratio * width
    }

    private var displayMaximumMillis: Int {
        rangeBoundaries.first { $0 >= statistics?.max ?? 0 } ?? 2_000
    }

    private var displayMinimumMillis: Int {
        rangeBoundaries.last { $0 < statistics?.min ?? 0 } ?? 0
    }
}

