import Foundation

/// MASQUEConnection 包装层自检：处理器镜像属性加锁、cancel() 清理与强捕获自环解除。
///
/// MASQUEConnection.swift 依赖 `MQCoreConnectionImpl`（真实实现位于 MASQUECore.swift）；
/// 本自检只编译包装层，用最小桩替身隔离协议核心，不 mock 网络。

private var passed = 0
private var failed = 0

private func check(_ condition: Bool, _ message: String) {
    if condition {
        passed += 1
        print("  [PASS] \(message)")
    } else {
        failed += 1
        print("  [FAIL] \(message)")
    }
}

private final class FlagBox: @unchecked Sendable {
    var value = false
}

private final class FakeStreamCore: NSObject, MQCoreStream, @unchecked Sendable {
    private let lock = NSLock()
    private var _failureHandler: (((any Error)) -> Void)?
    private var _cancelCount = 0

    var failureHandler: (((any Error)) -> Void)? {
        lock.lock()
        defer { lock.unlock() }
        return _failureHandler
    }

    var cancelCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return _cancelCount
    }

    func send(_ data: Data, completion: @escaping @Sendable ((any Error)?) -> Void) {
        completion(nil)
    }

    func receiveMaximumLength(
        _ length: UInt,
        completion: @escaping @Sendable (Data?, Bool, (any Error)?) -> Void
    ) {
        completion(nil, true, nil)
    }

    func finishSend() {}

    func cancel() {
        lock.lock()
        _cancelCount += 1
        _failureHandler = nil
        lock.unlock()
    }

    func setFailureHandler(_ handler: (((any Error)) -> Void)?) {
        lock.lock()
        _failureHandler = handler
        lock.unlock()
    }
}

private final class FakeUDPCore: NSObject, MQCoreUDPFlow, @unchecked Sendable {
    private let lock = NSLock()
    private var _receiveHandler: ((Data) -> Void)?
    private var _failureHandler: (((any Error)) -> Void)?
    private var _cancelCount = 0

    var receiveHandler: ((Data) -> Void)? {
        lock.lock()
        defer { lock.unlock() }
        return _receiveHandler
    }

    var failureHandler: (((any Error)) -> Void)? {
        lock.lock()
        defer { lock.unlock() }
        return _failureHandler
    }

    var cancelCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return _cancelCount
    }

    func sendPayload(_ payload: Data, completion: @escaping @Sendable ((any Error)?) -> Void) {
        completion(nil)
    }

    func setReceiveHandler(_ handler: ((Data) -> Void)?) {
        lock.lock()
        _receiveHandler = handler
        lock.unlock()
    }

    func setFailureHandler(_ handler: (((any Error)) -> Void)?) {
        lock.lock()
        _failureHandler = handler
        lock.unlock()
    }

    func cancel() {
        lock.lock()
        _cancelCount += 1
        _receiveHandler = nil
        _failureHandler = nil
        lock.unlock()
    }
}

private final class FakeIPCore: NSObject, MQCoreIPFlow, @unchecked Sendable {
    private let lock = NSLock()
    private var _packetHandler: ((Data) -> Void)?
    private var _configurationHandler: (([String], [String], Bool, Bool) -> Void)?
    private var _failureHandler: (((any Error)) -> Void)?
    private var _cancelCount = 0

    var maxPacketSize: UInt { 1400 }

    var packetHandler: ((Data) -> Void)? {
        lock.lock()
        defer { lock.unlock() }
        return _packetHandler
    }

    var configurationHandler: (([String], [String], Bool, Bool) -> Void)? {
        lock.lock()
        defer { lock.unlock() }
        return _configurationHandler
    }

    var failureHandler: (((any Error)) -> Void)? {
        lock.lock()
        defer { lock.unlock() }
        return _failureHandler
    }

    var cancelCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return _cancelCount
    }

    func sendPacket(_ packet: Data, completion: @escaping @Sendable ((any Error)?) -> Void) {
        completion(nil)
    }

    func sendPackets(_ packets: [Data]) {}

    func setPacketHandler(_ handler: ((Data) -> Void)?) {
        lock.lock()
        _packetHandler = handler
        lock.unlock()
    }

    func setConfigurationHandler(_ handler: (([String], [String], Bool, Bool) -> Void)?) {
        lock.lock()
        _configurationHandler = handler
        lock.unlock()
    }

    func setFailureHandler(_ handler: (((any Error)) -> Void)?) {
        lock.lock()
        _failureHandler = handler
        lock.unlock()
    }

    func cancel() {
        lock.lock()
        _cancelCount += 1
        _packetHandler = nil
        _configurationHandler = nil
        _failureHandler = nil
        lock.unlock()
    }
}

/// 门控核心：首次非 nil failureHandler 转发先信号 entered 并等待 release，
/// 用于确定性复现 setter 转发与 cancel 并发时的顺序窗口。
private final class GatedStreamCore: NSObject, MQCoreStream, @unchecked Sendable {
    private let lock = NSLock()
    private var _failureHandler: (((any Error)) -> Void)?
    private var _cancelCount = 0
    private var gateArmed = false
    let entered = DispatchSemaphore(value: 0)
    let release = DispatchSemaphore(value: 0)

    var failureHandler: (((any Error)) -> Void)? {
        lock.lock()
        defer { lock.unlock() }
        return _failureHandler
    }

    var cancelCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return _cancelCount
    }

    func armGate() {
        lock.lock()
        gateArmed = true
        lock.unlock()
    }

    func send(_ data: Data, completion: @escaping @Sendable ((any Error)?) -> Void) {
        completion(nil)
    }

    func receiveMaximumLength(
        _ length: UInt,
        completion: @escaping @Sendable (Data?, Bool, (any Error)?) -> Void
    ) {
        completion(nil, true, nil)
    }

    func finishSend() {}

    func cancel() {
        lock.lock()
        _cancelCount += 1
        _failureHandler = nil
        lock.unlock()
    }

    func setFailureHandler(_ handler: (((any Error)) -> Void)?) {
        if handler != nil {
            lock.lock()
            let armed = gateArmed
            if armed { gateArmed = false }
            lock.unlock()
            if armed {
                entered.signal()
                _ = release.wait(timeout: .now() + .seconds(5))
            }
        }
        lock.lock()
        _failureHandler = handler
        lock.unlock()
    }
}

/// 仅用于让 MASQUEConnection.swift 编译通过的最小桩；本自检不触发真实连接。
final class MQCoreConnectionImpl {
    init(
        host: String,
        port: UInt16,
        sni: String?,
        privateKey: String?,
        publicKey: String?,
        skipCertVerify: Bool,
        network: String?,
        congestionControl: String?,
        cwnd: Int,
        bbrProfile: String?,
        username: String?,
        password: String?
    ) {}

    var usable: Bool { false }

    func openTCP(
        toHost host: String,
        port: UInt16,
        completion: @escaping @Sendable (MQCoreStream?, (any Error)?) -> Void
    ) {
        completion(nil, nil)
    }

    func openUDP(
        toHost host: String,
        port: UInt16,
        completion: @escaping @Sendable (MQCoreUDPFlow?, (any Error)?) -> Void
    ) {
        completion(nil, nil)
    }

    func openIP(
        withURI uri: String,
        completion: @escaping @Sendable (MQCoreIPFlow?, (any Error)?) -> Void
    ) {
        completion(nil, nil)
    }

    func getRTTMilliseconds(_ completion: @escaping @Sendable (Double) -> Void) {
        completion(0)
    }

    func cancel() {}
}

private func installStreamSelfCapture(_ target: MASQUEStream) {
    target.failureHandler = { _ in _ = target }
}

private func installUDPSelfCapture(_ target: MASQUEUDPFlow) {
    target.receiveHandler = { _ in _ = target }
    target.failureHandler = { _ in _ = target }
}

private func installIPSelfCapture(_ target: MASQUEIPFlow) {
    target.packetHandler = { _ in _ = target }
    target.configurationHandler = { _, _, _, _ in _ = target }
    target.failureHandler = { _ in _ = target }
}

private func testStream() {
    print("=== 1. MASQUEStream ===")
    let core = FakeStreamCore()
    let stream = MASQUEStream(core: core)
    let called = FlagBox()
    stream.failureHandler = { _ in called.value = true }
    check(stream.failureHandler != nil && core.failureHandler != nil,
          "failureHandler 镜像与核心同步")
    stream.failureHandler?(NSError(domain: "t", code: 1))
    check(called.value, "failureHandler getter 返回已设置闭包")

    weak var weakStream: MASQUEStream?
    var cycleStream: MASQUEStream? = MASQUEStream(core: FakeStreamCore())
    weakStream = cycleStream
    installStreamSelfCapture(cycleStream!)
    check(weakStream != nil, "强捕获自环安装后对象存活")
    cycleStream!.cancel()
    check(cycleStream!.failureHandler == nil, "cancel() 将 failureHandler 镜像置 nil")
    cycleStream = nil
    check(weakStream == nil, "cancel() 解除强捕获自环，对象可释放")

    stream.cancel()
    check(stream.failureHandler == nil && core.failureHandler == nil && core.cancelCount == 1,
          "cancel() 清理镜像与核心处理器并调用 core.cancel()")
}

private func testUDP() {
    print("=== 2. MASQUEUDPFlow ===")
    let core = FakeUDPCore()
    let flow = MASQUEUDPFlow(core: core)
    let called = FlagBox()
    flow.receiveHandler = { _ in called.value = true }
    flow.failureHandler = { _ in called.value = true }
    check(flow.receiveHandler != nil && flow.failureHandler != nil
            && core.receiveHandler != nil && core.failureHandler != nil,
          "receive/failure 处理器镜像与核心同步")
    flow.receiveHandler?(Data([1]))
    flow.failureHandler?(NSError(domain: "t", code: 1))
    check(called.value, "UDP 处理器 getter 返回已设置闭包")

    weak var weakFlow: MASQUEUDPFlow?
    var cycleFlow: MASQUEUDPFlow? = MASQUEUDPFlow(core: FakeUDPCore())
    weakFlow = cycleFlow
    installUDPSelfCapture(cycleFlow!)
    cycleFlow!.cancel()
    check(cycleFlow!.receiveHandler == nil && cycleFlow!.failureHandler == nil,
          "cancel() 将 UDP 两个处理器镜像置 nil")
    cycleFlow = nil
    check(weakFlow == nil, "cancel() 解除 UDP 强捕获自环，对象可释放")

    flow.cancel()
    check(flow.receiveHandler == nil && flow.failureHandler == nil
            && core.receiveHandler == nil && core.failureHandler == nil
            && core.cancelCount == 1,
          "cancel() 清理 UDP 镜像/核心处理器并调用 core.cancel()")
}

private func testIP() {
    print("=== 3. MASQUEIPFlow ===")
    let core = FakeIPCore()
    let flow = MASQUEIPFlow(core: core)
    let called = FlagBox()
    flow.packetHandler = { _ in called.value = true }
    flow.configurationHandler = { _, _, _, _ in called.value = true }
    flow.failureHandler = { _ in called.value = true }
    check(flow.packetHandler != nil && flow.configurationHandler != nil && flow.failureHandler != nil
            && core.packetHandler != nil && core.configurationHandler != nil && core.failureHandler != nil,
          "packet/configuration/failure 处理器镜像与核心同步")
    flow.packetHandler?(Data([1]))
    flow.configurationHandler?(["10.0.0.1/32"], ["0.0.0.0/0"], true, false)
    flow.failureHandler?(NSError(domain: "t", code: 1))
    check(called.value, "IP 处理器 getter 返回已设置闭包")
    check(flow.maxPacketSize == 1400, "maxPacketSize 透传核心值")

    weak var weakFlow: MASQUEIPFlow?
    var cycleFlow: MASQUEIPFlow? = MASQUEIPFlow(core: FakeIPCore())
    weakFlow = cycleFlow
    installIPSelfCapture(cycleFlow!)
    cycleFlow!.cancel()
    check(cycleFlow!.packetHandler == nil && cycleFlow!.configurationHandler == nil
            && cycleFlow!.failureHandler == nil,
          "cancel() 将 IP 三个处理器镜像置 nil")
    cycleFlow = nil
    check(weakFlow == nil, "cancel() 解除 IP 强捕获自环，对象可释放")

    flow.cancel()
    check(flow.packetHandler == nil && flow.configurationHandler == nil && flow.failureHandler == nil
            && core.packetHandler == nil && core.configurationHandler == nil && core.failureHandler == nil
            && core.cancelCount == 1,
          "cancel() 清理 IP 镜像/核心处理器并调用 core.cancel()")
}

private func testConcurrentHandlerAccess() {
    print("=== 4. 并发处理器读写 ===")
    let core = FakeStreamCore()
    let stream = MASQUEStream(core: core)
    DispatchQueue.concurrentPerform(iterations: 2000) { index in
        switch index % 3 {
        case 0:
            stream.failureHandler = { _ in }
        case 1:
            _ = stream.failureHandler
        default:
            stream.failureHandler = nil
        }
    }
    stream.failureHandler = nil
    check(stream.failureHandler == nil && core.failureHandler == nil,
          "MASQUEStream 并发 set/get/nil 后镜像与核心一致")

    let udp = MASQUEUDPFlow(core: FakeUDPCore())
    DispatchQueue.concurrentPerform(iterations: 1000) { index in
        if index % 2 == 0 {
            udp.receiveHandler = { _ in }
            udp.failureHandler = { _ in }
        } else {
            _ = udp.receiveHandler
            _ = udp.failureHandler
        }
    }
    udp.cancel()
    check(udp.receiveHandler == nil && udp.failureHandler == nil,
          "MASQUEUDPFlow 并发读写后 cancel() 全部置 nil")

    let ip = MASQUEIPFlow(core: FakeIPCore())
    DispatchQueue.concurrentPerform(iterations: 1000) { index in
        if index % 2 == 0 {
            ip.packetHandler = { _ in }
            ip.configurationHandler = { _, _, _, _ in }
            ip.failureHandler = { _ in }
        } else {
            _ = ip.packetHandler
            _ = ip.configurationHandler
            _ = ip.failureHandler
        }
    }
    ip.cancel()
    check(ip.packetHandler == nil && ip.configurationHandler == nil && ip.failureHandler == nil,
          "MASQUEIPFlow 并发读写后 cancel() 全部置 nil")
}

private func testStreamCancelVersusSetRace() {
    print("=== 4b. setter 转发与 cancel 并发线性化 ===")
    let core = GatedStreamCore()
    let stream = MASQUEStream(core: core)
    core.armGate()

    let setterDone = DispatchSemaphore(value: 0)
    DispatchQueue.global().async {
        stream.failureHandler = { _ in }
        setterDone.signal()
    }
    check(core.entered.wait(timeout: .now() + .seconds(5)) == .success,
          "门控核心：setter 已进入核心转发")

    let cancelDone = DispatchSemaphore(value: 0)
    DispatchQueue.global().async {
        stream.cancel()
        cancelDone.signal()
    }
    // 窗口内 cancel 若先完成，其后的迟到转发会复活核心 handler（旧实现）；
    // 统一释放门控后，最终镜像与核心必须同为 nil。
    _ = cancelDone.wait(timeout: .now() + .milliseconds(300))
    core.release.signal()

    check(setterDone.wait(timeout: .now() + .seconds(5)) == .success, "门控核心：setter 完成")
    check(cancelDone.wait(timeout: .now() + .seconds(5)) == .success, "门控核心：cancel 完成")
    check(stream.failureHandler == nil && core.failureHandler == nil && core.cancelCount == 1,
          "setter 与 cancel 并发：最终镜像与核心 handler 同为 nil")
}

private func testConnectionWrapper() {
    print("=== 5. MASQUEConnection 包装 ===")
    let connection = MASQUEConnection(
        host: "127.0.0.1", port: 443, sni: nil,
        privateKey: nil, publicKey: nil, skipCertVerify: true
    )
    check(connection.usable == false, "usable 透传核心值")
    let tcpDone = FlagBox()
    connection.openTCP(toHost: "example.com", port: 80) { stream, error in
        tcpDone.value = stream == nil && error == nil
    }
    check(tcpDone.value, "openTCP 回调透传 nil 流")
    let udpDone = FlagBox()
    connection.openUDP(toHost: "example.com", port: 53) { flow, error in
        udpDone.value = flow == nil && error == nil
    }
    check(udpDone.value, "openUDP 回调透传 nil 流")
    let ipDone = FlagBox()
    connection.openIP(withURI: "https://example.com") { flow, error in
        ipDone.value = flow == nil && error == nil
    }
    check(ipDone.value, "openIP 回调透传 nil 流")
    let rttDone = FlagBox()
    connection.getRTTMilliseconds { ms in rttDone.value = ms == 0 }
    check(rttDone.value, "getRTTMilliseconds 回调透传")
    connection.cancel()
    check(true, "cancel() 不崩溃")
}

@main
struct MASQUEConnectionSelfTest {
    static func main() {
        testStream()
        testUDP()
        testIP()
        testConcurrentHandlerAccess()
        testStreamCancelVersusSetRace()
        testConnectionWrapper()
        print("\n总计: \(passed) passed, \(failed) failed")
        if failed > 0 { exit(1) }
    }
}
