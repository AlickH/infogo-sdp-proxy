import SwiftUI

struct OverviewRouteFlow: Identifiable, Equatable, Sendable {
    let id: String
    let source: String
    let rule: String
    let chainEntry: String
    let chainExit: String
    let count: Int
}

@MainActor
private final class OverviewTopologyLayoutCache {
    private var lastFlows: [OverviewRouteFlow] = []
    private var lastSize: CGSize = .zero
    private var lastExitLabelWidthRatio: CGFloat = -1
    private var cached: OverviewTopologyLayout?

    func layout(
        flows: [OverviewRouteFlow],
        size: CGSize,
        exitLabelWidthRatio: CGFloat
    ) -> OverviewTopologyLayout {
        if let cached,
           abs(lastSize.width - size.width) < 0.5,
           abs(lastSize.height - size.height) < 0.5,
           abs(lastExitLabelWidthRatio - exitLabelWidthRatio) < 0.0001,
           lastFlows == flows {
            return cached
        }
        let next = OverviewTopologyLayout(
            flows: flows,
            size: size,
            exitLabelWidthRatio: exitLabelWidthRatio
        )
        lastFlows = flows
        lastSize = size
        lastExitLabelWidthRatio = exitLabelWidthRatio
        cached = next
        return next
    }
}

struct OverviewTopologyChart: View, @MainActor Equatable {
    let flows: [OverviewRouteFlow]
    var exitLabelWidthRatio: CGFloat = 0.14
    var labelFontSize: CGFloat = 6.5
    var labelFontWeight: Font.Weight = .light
    var usePrimaryLabelColor: Bool = false
    @State private var selectedRouteID: String?
    @State private var layoutCache = OverviewTopologyLayoutCache()

    static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.flows == rhs.flows
            && lhs.exitLabelWidthRatio == rhs.exitLabelWidthRatio
            && lhs.labelFontSize == rhs.labelFontSize
            && lhs.labelFontWeight == rhs.labelFontWeight
            && lhs.usePrimaryLabelColor == rhs.usePrimaryLabelColor
    }

    var body: some View {
        GeometryReader { proxy in
            let layout = layoutCache.layout(
                flows: flows,
                size: proxy.size,
                exitLabelWidthRatio: exitLabelWidthRatio
            )
            let highlightedNodeIDs = layout.highlightedNodeIDs(for: selectedRouteID)

            ZStack {
                Canvas { context, _ in
                    for segment in layout.segments {
                        let effectiveOpacity: Double
                        if let selectedRouteID {
                            effectiveOpacity = selectedRouteID == segment.routeID ? 0.85 : 0.15
                        } else {
                            effectiveOpacity = segment.opacity
                        }
                        context.fill(
                            segment.path,
                            with: .linearGradient(
                                Gradient(colors: [
                                    segment.startColor.opacity(effectiveOpacity),
                                    segment.endColor.opacity(effectiveOpacity),
                                ]),
                                startPoint: segment.startTop,
                                endPoint: segment.endTop
                            )
                        )
                    }
                }
                .allowsHitTesting(false)

                ForEach(layout.nodes) { node in
                    Rectangle()
                        .fill(node.color.gradient)
                        .frame(width: node.barRect.width, height: node.barRect.height)
                        .position(x: node.barRect.midX, y: node.barRect.midY)
                        .opacity(nodeOpacity(for: node.id, highlightedNodeIDs: highlightedNodeIDs))
                        .allowsHitTesting(false)

                    Text(node.title)
                        .font(.system(size: labelFontSize, weight: labelFontWeight))
                        .lineLimit(1)
                        .truncationMode(.tail)
                        .multilineTextAlignment(.leading)
                        .foregroundStyle(usePrimaryLabelColor ? Color.primary : Color.white)
                        .frame(width: node.labelWidth, alignment: node.labelAlignment)
                        .position(x: node.labelRect.midX, y: node.labelRect.midY)
                        .opacity(nodeOpacity(for: node.id, highlightedNodeIDs: highlightedNodeIDs))
                        .allowsHitTesting(false)
                }

                OverviewTopologyHoverOverlay(
                    layout: layout,
                    size: proxy.size,
                    selectedRouteID: $selectedRouteID
                )
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .clipped()
        }
    }

    private func nodeOpacity(for nodeID: String, highlightedNodeIDs: Set<String>) -> Double {
        guard selectedRouteID != nil else { return 1 }
        return highlightedNodeIDs.contains(nodeID) ? 1 : 0.28
    }
}

/// 独立的交互与提示框覆盖层：持有 hoverPoint / hoveredSegmentID，
/// 仅在已选中某条路径时响应悬停移动，避免滚动或鼠标划过时重算桑基布局与重绘 Canvas。
private struct OverviewTopologyHoverOverlay: View {
    let layout: OverviewTopologyLayout
    let size: CGSize
    @Binding var selectedRouteID: String?
    @State private var hoveredSegmentID: String?
    @State private var hoverPoint: CGPoint?

    var body: some View {
        ZStack {
            Color.clear
                .contentShape(Rectangle())
                .onTapGesture { location in
                    if let segment = layout.segments.reversed().first(where: { $0.path.contains(location) }) {
                        if selectedRouteID == segment.routeID {
                            selectedRouteID = nil
                            hoveredSegmentID = nil
                            hoverPoint = nil
                        } else {
                            selectedRouteID = segment.routeID
                            hoveredSegmentID = segment.id
                        }
                    } else if selectedRouteID != nil {
                        selectedRouteID = nil
                        hoveredSegmentID = nil
                        hoverPoint = nil
                    }
                }

            if let selectedRouteID,
               let hoveredSegmentID,
               let seg = layout.segments.first(where: { $0.id == hoveredSegmentID && $0.routeID == selectedRouteID }) {
                let anchor = hoverPoint ?? seg.midPoint
                let marginX = min(size.width * 0.25, 90)
                let clampedX = min(max(anchor.x, marginX), max(size.width - marginX, marginX))
                let clampedY = min(max(anchor.y - 24, 22), max(size.height - 22, 22))
                let fullFlow = "\(seg.sourceTitle) → \(seg.targetTitle)"
                let flowTitle = fullFlow.count > 36 ? String(fullFlow.prefix(35)) + "…" : fullFlow

                VStack(alignment: .leading, spacing: 1.5) {
                    Text(flowTitle)
                        .font(.system(size: 10.5, weight: .medium))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    Text("连接数: \(seg.count)")
                        .font(.system(size: 9.5, weight: .regular).monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                .padding(.horizontal, 9)
                .padding(.vertical, 6)
                .fixedSize()
                .glassEffect(.regular, in: .rect(cornerRadius: 10, style: .continuous))
                .position(x: clampedX, y: clampedY)
                .allowsHitTesting(false)
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .onContinuousHover(coordinateSpace: .local) { phase in
            guard let selectedRouteID, !OverviewScrollCoordinator.shared.isScrolling else {
                if hoverPoint != nil { hoverPoint = nil }
                if hoveredSegmentID != nil { hoveredSegmentID = nil }
                return
            }
            switch phase {
            case .active(let location):
                hoverPoint = location
                let nextID = layout.segments
                    .first(where: { $0.routeID == selectedRouteID && $0.path.contains(location) })?.id
                if nextID != hoveredSegmentID {
                    hoveredSegmentID = nextID
                }
            case .ended:
                if hoverPoint != nil { hoverPoint = nil }
                if hoveredSegmentID != nil { hoveredSegmentID = nil }
            }
        }
    }
}

private struct OverviewTopologyLayout {
    struct Node: Identifiable {
        let id: String
        let title: String
        let color: Color
        let barRect: CGRect
        let labelRect: CGRect
        let labelWidth: CGFloat
        let labelAlignment: Alignment
    }

    struct Segment: Identifiable {
        let id: String
        let routeID: String
        let startTop: CGPoint
        let startBottom: CGPoint
        let endTop: CGPoint
        let endBottom: CGPoint
        let startColor: Color
        let endColor: Color
        let opacity: Double
        let sourceNodeID: String
        let targetNodeID: String
        let sourceTitle: String
        let targetTitle: String
        let count: Int
        let path: Path

        init(
            id: String,
            routeID: String,
            startTop: CGPoint,
            startBottom: CGPoint,
            endTop: CGPoint,
            endBottom: CGPoint,
            startColor: Color,
            endColor: Color,
            opacity: Double,
            controlOffset: CGFloat,
            sourceNodeID: String,
            targetNodeID: String,
            sourceTitle: String,
            targetTitle: String,
            count: Int
        ) {
            self.id = id
            self.routeID = routeID
            self.startTop = startTop
            self.startBottom = startBottom
            self.endTop = endTop
            self.endBottom = endBottom
            self.startColor = startColor
            self.endColor = endColor
            self.opacity = opacity
            self.sourceNodeID = sourceNodeID
            self.targetNodeID = targetNodeID
            self.sourceTitle = sourceTitle
            self.targetTitle = targetTitle
            self.count = count

            var p = Path()
            p.move(to: startTop)
            p.addCurve(
                to: endTop,
                control1: CGPoint(x: startTop.x + controlOffset, y: startTop.y),
                control2: CGPoint(x: endTop.x - controlOffset, y: endTop.y)
            )
            p.addLine(to: endBottom)
            p.addCurve(
                to: startBottom,
                control1: CGPoint(x: endBottom.x - controlOffset, y: endBottom.y),
                control2: CGPoint(x: startBottom.x + controlOffset, y: startBottom.y)
            )
            p.closeSubpath()
            self.path = p
        }

        var midPoint: CGPoint {
            CGPoint(
                x: (startTop.x + endTop.x) / 2,
                y: (startTop.y + startBottom.y + endTop.y + endBottom.y) / 4
            )
        }
    }

    private struct Edge {
        let id: String
        let routeID: String
        let sourceLayer: TopologyColumn
        let sourceKey: String
        let targetLayer: TopologyColumn
        let targetKey: String
        let scaledValue: Double
        let count: Int
    }

    private struct ColumnItem {
        let id: String
        let title: String
        let value: Double
        let color: Color
        let labelAlignment: Alignment
        let sortRank: Int
    }

    private struct EdgeLayout {
        let edge: Edge
        let sourceNodeID: String
        let targetNodeID: String
        let sourceColumn: Int
        let targetColumn: Int
        let thickness: CGFloat
        var sourceOffset: CGFloat
        var targetOffset: CGFloat
    }

    private enum TopologyColumn: String {
        case source, rule, chain, exit
    }

    private struct NodeFrame {
        let id: String
        let title: String
        let color: Color
        let labelAlignment: Alignment
        let value: Double
        var minY: CGFloat
        var height: CGFloat
        var midY: CGFloat { minY + height / 2 }
    }

    let nodes: [Node]
    let segments: [Segment]

    init(flows: [OverviewRouteFlow], size: CGSize, exitLabelWidthRatio: CGFloat = 0.14) {
        let barWidth: CGFloat = 12
        let availableHeight = max(size.height, 1)
        let exitLabelReserve = min(max(size.width * exitLabelWidthRatio, 52), 84)
        let contentRightX = max(size.width - exitLabelReserve - 8, 160)
        let chartWidth = max(contentRightX, barWidth)
        let laneGap: CGFloat = 4
        let breadthStep = max((chartWidth - barWidth) / 3, 1)
        let sourceX = barWidth / 2
        let ruleX = sourceX + breadthStep
        let chainX = sourceX + breadthStep * 2
        let exitX = sourceX + breadthStep * 3
        let colors: [TopologyColumn: Color] = [
            .source: GlassCardTintPalette.topologySource,
            .rule: GlassCardTintPalette.topologyRule,
            .chain: GlassCardTintPalette.topologyChain,
            .exit: GlassCardTintPalette.topologyExit,
        ]

        let edges = Self.makeEdges(from: flows)
        let sourceValues = Self.nodeValues(edges: edges, layer: .source)
        let ruleValues = Self.nodeValues(edges: edges, layer: .rule)
        let chainValues = Self.nodeValues(edges: edges, layer: .chain)
        let exitValues = Self.nodeValues(edges: edges, layer: .exit)
        let exitDepths = Self.exitDepths(edges: edges)
        let directExitValues = exitValues.filter { exitDepths[$0.key] == 2 }
        let leafExitValues = exitValues.filter { exitDepths[$0.key] == 3 }
        let sourceItems = sourceValues.map {
            ColumnItem(id: Self.nodeID(layer: .source, key: $0.key, exitDepth: nil), title: $0.key, value: $0.value, color: colors[.source]!, labelAlignment: .leading, sortRank: 0)
        }
        let ruleItems = ruleValues.map {
            ColumnItem(id: Self.nodeID(layer: .rule, key: $0.key, exitDepth: nil), title: $0.key, value: $0.value, color: colors[.rule]!, labelAlignment: .leading, sortRank: 0)
        }
        let chainItems = chainValues.map {
            ColumnItem(id: Self.nodeID(layer: .chain, key: $0.key, exitDepth: nil), title: $0.key, value: $0.value, color: colors[.chain]!, labelAlignment: .leading, sortRank: 0)
        }
        let directExitItems = directExitValues.map {
            ColumnItem(id: Self.nodeID(layer: .exit, key: $0.key, exitDepth: 2), title: $0.key, value: $0.value, color: colors[.exit]!, labelAlignment: .leading, sortRank: 1)
        }
        let leafExitItems = leafExitValues.map {
            ColumnItem(id: Self.nodeID(layer: .exit, key: $0.key, exitDepth: 3), title: $0.key, value: $0.value, color: colors[.exit]!, labelAlignment: .leading, sortRank: 0)
        }
        let midItems = (chainItems + directExitItems).sorted {
            $0.sortRank != $1.sortRank ? $0.sortRank < $1.sortRank : $0.title.localizedStandardCompare($1.title) == .orderedAscending
        }
        let maxNodesInColumn = max(sourceItems.count, ruleItems.count, midItems.count, leafExitItems.count)
        let effectiveLaneGap: CGFloat = maxNodesInColumn > 1
            ? min(laneGap, (availableHeight * 0.28) / CGFloat(maxNodesInColumn - 1))
            : laneGap
        let thicknessScale = Self.minimumScale(columns: [sourceItems, ruleItems, midItems, leafExitItems], availableHeight: availableHeight, laneGap: effectiveLaneGap)
        var columns = [
            Self.makeInitialFrames(items: sourceItems, scale: thicknessScale),
            Self.makeInitialFrames(items: ruleItems, scale: thicknessScale),
            Self.makeInitialFrames(items: midItems, scale: thicknessScale),
            Self.makeInitialFrames(items: leafExitItems, scale: thicknessScale),
        ]
        Self.resolveCollisions(columns: &columns, laneGap: effectiveLaneGap, availableHeight: availableHeight)
        let edgeLayouts = Self.makeEdgeLayouts(edges: edges, exitDepths: exitDepths, scale: thicknessScale)
        var outgoingBySource: [String: [EdgeLayout]] = [:]
        var incomingByTarget: [String: [EdgeLayout]] = [:]
        for el in edgeLayouts {
            outgoingBySource[el.sourceNodeID, default: []].append(el)
            incomingByTarget[el.targetNodeID, default: []].append(el)
        }
        var midYMap: [String: CGFloat] = [:]
        midYMap.reserveCapacity(columns.reduce(0) { $0 + $1.count })
        for col in columns {
            for frame in col { midYMap[frame.id] = frame.midY }
        }
        var alpha: CGFloat = 1
        for _ in 0..<32 {
            alpha *= 0.99
            Self.relaxRightToLeft(columns: &columns, outgoingBySource: outgoingBySource, midYMap: &midYMap, alpha: alpha)
            Self.resolveCollisions(columns: &columns, laneGap: effectiveLaneGap, availableHeight: availableHeight)
            for col in columns {
                for frame in col { midYMap[frame.id] = frame.midY }
            }
            Self.relaxLeftToRight(columns: &columns, incomingByTarget: incomingByTarget, midYMap: &midYMap, alpha: alpha)
            Self.resolveCollisions(columns: &columns, laneGap: effectiveLaneGap, availableHeight: availableHeight)
            for col in columns {
                for frame in col { midYMap[frame.id] = frame.midY }
            }
        }
        for columnIndex in columns.indices {
            Self.distributeColumnVertically(frames: &columns[columnIndex], availableHeight: availableHeight, laneGap: effectiveLaneGap)
        }

        let sourceFrames = columns[0]
        let ruleFrames = columns[1]
        let midFrames = columns[2]
        let exitFrames = columns[3]

        nodes = Self.makeNodes(frames: sourceFrames, x: sourceX, nextX: ruleX, barWidth: barWidth, availableWidth: size.width, availableHeight: availableHeight, externalExitLabels: false)
            + Self.makeNodes(frames: ruleFrames, x: ruleX, nextX: chainX, barWidth: barWidth, availableWidth: size.width, availableHeight: availableHeight, externalExitLabels: false)
            + Self.makeNodes(frames: midFrames, x: chainX, nextX: exitX, barWidth: barWidth, availableWidth: size.width, availableHeight: availableHeight, externalExitLabels: false)
            + Self.makeNodes(frames: exitFrames, x: exitX, nextX: size.width, barWidth: barWidth, availableWidth: size.width, availableHeight: availableHeight, externalExitLabels: true)

        let frameMaps: [TopologyColumn: [String: NodeFrame]] = [
            .source: Dictionary(uniqueKeysWithValues: sourceFrames.map { ($0.id, $0) }),
            .rule: Dictionary(uniqueKeysWithValues: ruleFrames.map { ($0.id, $0) }),
            .chain: Dictionary(uniqueKeysWithValues: midFrames.filter { $0.id.hasPrefix("chain|") }.map { ($0.id, $0) }),
            .exit: Dictionary(uniqueKeysWithValues: (midFrames.filter { $0.id.hasPrefix("exit-mid|") } + exitFrames).map { ($0.id, $0) }),
        ]
        let xMap: [String: CGFloat] = ["source": sourceX, "rule": ruleX, "mid": chainX, "exit": exitX]
        let resolvedEdgeLayouts = Self.resolveEdgeDepths(edgeLayouts, columns: columns)

        var builtSegments: [Segment] = []
        for edgeLayout in resolvedEdgeLayouts {
            guard
                let sourceFrame = frameMaps[edgeLayout.edge.sourceLayer]?[edgeLayout.sourceNodeID],
                let targetFrame = frameMaps[edgeLayout.edge.targetLayer]?[edgeLayout.targetNodeID],
                let sx = xMap[Self.columnXKey(edgeLayout.sourceColumn)],
                let tx = xMap[Self.columnXKey(edgeLayout.targetColumn)]
            else { continue }
            let sourceTopY = sourceFrame.minY + edgeLayout.sourceOffset
            let targetTopY = targetFrame.minY + edgeLayout.targetOffset
            let horizontalDistance = max(tx - sx - barWidth, 1)
            let controlOffset = min(horizontalDistance * 0.5, 52)
            builtSegments.append(
                Segment(
                    id: edgeLayout.edge.id,
                    routeID: edgeLayout.edge.routeID,
                    startTop: CGPoint(x: sx + barWidth / 2, y: sourceTopY),
                    startBottom: CGPoint(x: sx + barWidth / 2, y: sourceTopY + edgeLayout.thickness),
                    endTop: CGPoint(x: tx - barWidth / 2, y: targetTopY),
                    endBottom: CGPoint(x: tx - barWidth / 2, y: targetTopY + edgeLayout.thickness),
                    startColor: colors[edgeLayout.edge.sourceLayer]!,
                    endColor: colors[edgeLayout.edge.targetLayer]!,
                    opacity: 0.52,
                    controlOffset: controlOffset,
                    sourceNodeID: edgeLayout.sourceNodeID,
                    targetNodeID: edgeLayout.targetNodeID,
                    sourceTitle: edgeLayout.edge.sourceKey,
                    targetTitle: edgeLayout.edge.targetKey,
                    count: edgeLayout.edge.count
                )
            )
        }
        segments = builtSegments
    }

    func highlightedNodeIDs(for routeID: String?) -> Set<String> {
        guard let routeID else { return [] }
        return Set(segments.filter { $0.routeID == routeID }.flatMap { [$0.sourceNodeID, $0.targetNodeID] })
    }

    private static func makeEdges(from flows: [OverviewRouteFlow]) -> [Edge] {
        flows.flatMap { flow in
            let scaledValue = log10(Double(flow.count) + 1) * 10
            if flow.chainEntry.isEmpty {
                return [
                    Edge(id: "\(flow.id)-source-rule", routeID: flow.id, sourceLayer: .source, sourceKey: flow.source, targetLayer: .rule, targetKey: flow.rule, scaledValue: scaledValue, count: flow.count),
                    Edge(id: "\(flow.id)-rule-exit", routeID: flow.id, sourceLayer: .rule, sourceKey: flow.rule, targetLayer: .exit, targetKey: flow.chainExit, scaledValue: scaledValue, count: flow.count),
                ]
            }
            return [
                Edge(id: "\(flow.id)-source-rule", routeID: flow.id, sourceLayer: .source, sourceKey: flow.source, targetLayer: .rule, targetKey: flow.rule, scaledValue: scaledValue, count: flow.count),
                Edge(id: "\(flow.id)-rule-chain", routeID: flow.id, sourceLayer: .rule, sourceKey: flow.rule, targetLayer: .chain, targetKey: flow.chainEntry, scaledValue: scaledValue, count: flow.count),
                Edge(id: "\(flow.id)-chain-exit", routeID: flow.id, sourceLayer: .chain, sourceKey: flow.chainEntry, targetLayer: .exit, targetKey: flow.chainExit, scaledValue: scaledValue, count: flow.count),
            ]
        }
    }

    private static func nodeValues(edges: [Edge], layer: TopologyColumn) -> [(key: String, value: Double)] {
        var incoming = [String: Double]()
        var outgoing = [String: Double]()
        for edge in edges {
            if edge.sourceLayer == layer { outgoing[edge.sourceKey, default: 0] += edge.scaledValue }
            if edge.targetLayer == layer { incoming[edge.targetKey, default: 0] += edge.scaledValue }
        }
        let keys = Set(incoming.keys).union(outgoing.keys).filter { !$0.isEmpty }
        return keys.map { key in
            let val: Double
            switch layer {
            case .source: val = outgoing[key, default: 0]
            case .exit: val = incoming[key, default: 0]
            case .rule, .chain: val = max(incoming[key, default: 0], outgoing[key, default: 0])
            }
            return (key, val)
        }
        .filter { $0.value > 0 }
        .sorted { $0.key.localizedStandardCompare($1.key) == .orderedAscending }
    }

    private static func nodeID(layer: TopologyColumn, key: String, exitDepth: Int?) -> String {
        switch layer {
        case .source, .rule, .chain: "\(layer.rawValue)|\(key)"
        case .exit: exitDepth == 2 ? "exit-mid|\(key)" : "exit|\(key)"
        }
    }

    private static func exitDepths(edges: [Edge]) -> [String: Int] {
        var depths = [String: Int]()
        for edge in edges where edge.targetLayer == .exit {
            depths[edge.targetKey] = max(depths[edge.targetKey] ?? 0, edge.sourceLayer == .chain ? 3 : 2)
        }
        return depths
    }

    private static func minimumScale(columns: [[ColumnItem]], availableHeight: CGFloat, laneGap: CGFloat) -> CGFloat {
        let scales = columns.compactMap { items -> CGFloat? in
            guard !items.isEmpty else { return nil }
            let total = items.reduce(0.0) { $0 + $1.value }
            guard total > 0 else { return nil }
            let usable = max(availableHeight - CGFloat(max(items.count - 1, 0)) * laneGap, 1)
            return usable / CGFloat(total)
        }
        return max(scales.min() ?? 1, 0.01)
    }

    private static func makeInitialFrames(items: [ColumnItem], scale: CGFloat) -> [NodeFrame] {
        items.enumerated().map { index, item in
            NodeFrame(id: item.id, title: item.title, color: item.color, labelAlignment: item.labelAlignment,
                      value: item.value, minY: CGFloat(index), height: max(CGFloat(item.value) * scale, 1))
        }
    }

    private static func makeEdgeLayouts(edges: [Edge], exitDepths: [String: Int], scale: CGFloat) -> [EdgeLayout] {
        edges.map { edge in
            let sCol: Int = switch edge.sourceLayer {
            case .source: 0
            case .rule: 1
            case .chain: 2
            case .exit: exitDepths[edge.sourceKey] == 2 ? 2 : 3
            }
            let tCol: Int = switch edge.targetLayer {
            case .source: 0
            case .rule: 1
            case .chain: 2
            case .exit: exitDepths[edge.targetKey] == 2 ? 2 : 3
            }
            return EdgeLayout(
                edge: edge,
                sourceNodeID: nodeID(layer: edge.sourceLayer, key: edge.sourceKey, exitDepth: exitDepths[edge.sourceKey]),
                targetNodeID: nodeID(layer: edge.targetLayer, key: edge.targetKey, exitDepth: exitDepths[edge.targetKey]),
                sourceColumn: sCol,
                targetColumn: tCol,
                thickness: max(CGFloat(edge.scaledValue) * scale, 1),
                sourceOffset: 0,
                targetOffset: 0
            )
        }
    }

    private static func columnXKey(_ column: Int) -> String {
        switch column {
        case 0: "source"
        case 1: "rule"
        case 2: "mid"
        default: "exit"
        }
    }

    private static func resolveCollisions(columns: inout [[NodeFrame]], laneGap: CGFloat, availableHeight: CGFloat) {
        for columnIndex in columns.indices {
            columns[columnIndex].sort { $0.minY < $1.minY }
            var y0: CGFloat = 0
            for nodeIndex in columns[columnIndex].indices {
                let dy = y0 - columns[columnIndex][nodeIndex].minY
                if dy > 0 { columns[columnIndex][nodeIndex].minY += dy }
                y0 = columns[columnIndex][nodeIndex].minY + columns[columnIndex][nodeIndex].height + laneGap
            }
            let overflow = y0 - laneGap - availableHeight
            if overflow > 0, !columns[columnIndex].isEmpty {
                columns[columnIndex][columns[columnIndex].count - 1].minY -= overflow
                var currentY = columns[columnIndex][columns[columnIndex].count - 1].minY
                if columns[columnIndex].count > 1 {
                    for nodeIndex in stride(from: columns[columnIndex].count - 2, through: 0, by: -1) {
                        let dy = columns[columnIndex][nodeIndex].minY + columns[columnIndex][nodeIndex].height + laneGap - currentY
                        if dy > 0 { columns[columnIndex][nodeIndex].minY -= dy }
                        currentY = columns[columnIndex][nodeIndex].minY
                    }
                }
                if let firstMinY = columns[columnIndex].first?.minY, firstMinY < 0 {
                    let shift = -firstMinY
                    for nodeIndex in columns[columnIndex].indices {
                        columns[columnIndex][nodeIndex].minY += shift
                    }
                    let bottom = columns[columnIndex].last.map { $0.minY + $0.height } ?? availableHeight
                    if bottom > availableHeight, bottom > 0 {
                        let ratio = availableHeight / bottom
                        for nodeIndex in columns[columnIndex].indices {
                            columns[columnIndex][nodeIndex].minY *= ratio
                            columns[columnIndex][nodeIndex].height = max(columns[columnIndex][nodeIndex].height * ratio, 1)
                        }
                    }
                }
            }
        }
    }

    private static func distributeColumnVertically(frames: inout [NodeFrame], availableHeight: CGFloat, laneGap: CGFloat) {
        guard frames.count > 1 else { return }
        let contentHeight = frames.reduce(0) { $0 + $1.height }
        let slack = availableHeight - contentHeight - CGFloat(frames.count - 1) * laneGap
        guard slack > 0 else { return }
        let expandedGap = laneGap + slack / CGFloat(frames.count - 1)
        var currentY: CGFloat = 0
        for index in frames.indices {
            frames[index].minY = currentY
            currentY += frames[index].height + expandedGap
        }
    }

    private static func relaxRightToLeft(
        columns: inout [[NodeFrame]],
        outgoingBySource: [String: [EdgeLayout]],
        midYMap: inout [String: CGFloat],
        alpha: CGFloat
    ) {
        guard columns.count > 1 else { return }
        for columnIndex in stride(from: columns.count - 2, through: 0, by: -1) {
            for nodeIndex in columns[columnIndex].indices {
                let nodeID = columns[columnIndex][nodeIndex].id
                guard let outgoing = outgoingBySource[nodeID], !outgoing.isEmpty else { continue }
                var totalWeight = 0.0
                var weightedSum = 0.0
                for edge in outgoing {
                    let w = edge.edge.scaledValue
                    totalWeight += w
                    weightedSum += Double(midYMap[edge.targetNodeID] ?? 0) * w
                }
                guard totalWeight > 0 else { continue }
                let targetCenter = weightedSum / totalWeight
                columns[columnIndex][nodeIndex].minY += (CGFloat(targetCenter) - columns[columnIndex][nodeIndex].midY) * alpha
                midYMap[nodeID] = columns[columnIndex][nodeIndex].midY
            }
        }
    }

    private static func relaxLeftToRight(
        columns: inout [[NodeFrame]],
        incomingByTarget: [String: [EdgeLayout]],
        midYMap: inout [String: CGFloat],
        alpha: CGFloat
    ) {
        guard columns.count > 1 else { return }
        for columnIndex in 1..<columns.count {
            for nodeIndex in columns[columnIndex].indices {
                let nodeID = columns[columnIndex][nodeIndex].id
                guard let incoming = incomingByTarget[nodeID], !incoming.isEmpty else { continue }
                var totalWeight = 0.0
                var weightedSum = 0.0
                for edge in incoming {
                    let w = edge.edge.scaledValue
                    totalWeight += w
                    weightedSum += Double(midYMap[edge.sourceNodeID] ?? 0) * w
                }
                guard totalWeight > 0 else { continue }
                let sourceCenter = weightedSum / totalWeight
                columns[columnIndex][nodeIndex].minY += (CGFloat(sourceCenter) - columns[columnIndex][nodeIndex].midY) * alpha
                midYMap[nodeID] = columns[columnIndex][nodeIndex].midY
            }
        }
    }

    private static func resolveEdgeDepths(_ edgeLayouts: [EdgeLayout], columns: [[NodeFrame]]) -> [EdgeLayout] {
        let nodeCenterMap = Dictionary(uniqueKeysWithValues: columns.flatMap { $0.map { ($0.id, $0.midY) } })
        var sourceOrdered = edgeLayouts.sorted {
            $0.sourceNodeID != $1.sourceNodeID
                ? (nodeCenterMap[$0.sourceNodeID] ?? 0) < (nodeCenterMap[$1.sourceNodeID] ?? 0)
                : (nodeCenterMap[$0.targetNodeID] ?? 0) < (nodeCenterMap[$1.targetNodeID] ?? 0)
        }
        var outgoingOffsets = [String: CGFloat]()
        for index in sourceOrdered.indices {
            sourceOrdered[index].sourceOffset = outgoingOffsets[sourceOrdered[index].sourceNodeID, default: 0]
            outgoingOffsets[sourceOrdered[index].sourceNodeID, default: 0] += sourceOrdered[index].thickness
        }
        var targetOrdered = sourceOrdered.sorted {
            $0.targetNodeID != $1.targetNodeID
                ? (nodeCenterMap[$0.targetNodeID] ?? 0) < (nodeCenterMap[$1.targetNodeID] ?? 0)
                : (nodeCenterMap[$0.sourceNodeID] ?? 0) < (nodeCenterMap[$1.sourceNodeID] ?? 0)
        }
        var incomingOffsets = [String: CGFloat]()
        for index in targetOrdered.indices {
            targetOrdered[index].targetOffset = incomingOffsets[targetOrdered[index].targetNodeID, default: 0]
            incomingOffsets[targetOrdered[index].targetNodeID, default: 0] += targetOrdered[index].thickness
        }
        let resolvedMap = Dictionary(uniqueKeysWithValues: targetOrdered.map { ($0.edge.id, $0) })
        return edgeLayouts.compactMap { resolvedMap[$0.edge.id] }
    }

    private static func makeNodes(
        frames: [NodeFrame],
        x: CGFloat,
        nextX: CGFloat,
        barWidth: CGFloat,
        availableWidth: CGFloat,
        availableHeight: CGFloat,
        externalExitLabels: Bool
    ) -> [Node] {
        frames.map { frame in
            let labelHeight: CGFloat = 12
            let labelX = x + barWidth / 2 + (externalExitLabels ? 6 : 8)
            let labelWidth: CGFloat
            if externalExitLabels {
                labelWidth = max(availableWidth - labelX - 2, 1)
            } else {
                labelWidth = max(nextX - x - 16, 1)
            }
            let barRect = CGRect(x: x - barWidth / 2, y: frame.minY, width: barWidth, height: frame.height)
            let rawLabelY = frame.midY - labelHeight / 2
            let clampedLabelY = min(max(rawLabelY, 0), max(availableHeight - labelHeight, 0))
            let labelRect = CGRect(x: labelX, y: clampedLabelY, width: labelWidth, height: labelHeight)
            let title = externalExitLabels ? frame.title : (frame.title.count > 20 ? String(frame.title.prefix(20)) + "..." : frame.title)
            return Node(id: frame.id, title: title, color: frame.color, barRect: barRect,
                        labelRect: labelRect, labelWidth: labelWidth, labelAlignment: frame.labelAlignment)
        }
    }
}

