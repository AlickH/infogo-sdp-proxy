import Foundation
import Darwin
import IOKit
import IOKit.pwr_mgt

#if !HELPER_ATTRIBUTION_STANDALONE_TEST
/// 防断网看门狗：每 2 秒检测 utun 与 198.18.0.2:53 存活，同时监听 IOKit 系统睡眠/唤醒事件。
/// 一旦 FlameNE 断开或 Mac 进入睡眠，立即通知上层将 DNS 降级到物理上游并暂停新 DHCP 分配。
final class GatewayWatchdog: @unchecked Sendable {
    struct State: Equatable, Sendable {
        var neHealthy: Bool
        var systemSleeping: Bool
        var shouldDegrade: Bool { !neHealthy || systemSleeping }
    }

    private let lock = NSLock()
    private let queue = DispatchQueue(label: "com.alick.flame.helper.watchdog", qos: .utility)
    private var timer: DispatchSourceTimer?
    private var state = State(neHealthy: false, systemSleeping: false)

    // IOKit 电源通知句柄
    private var rootPort: io_connect_t = 0
    private var notifyPortRef: IONotificationPortRef?
    private var notifierObject: io_object_t = 0

    var onStateChanged: (@Sendable (State) -> Void)?

    func start() {
        registerPowerNotifications()
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now(), repeating: 2.0, leeway: .milliseconds(250))
        t.setEventHandler { [weak self] in
            self?.tick()
        }
        t.resume()
        timer = t
    }

    func stop() {
        queue.sync {
            timer?.cancel()
            timer = nil
            unregisterPowerNotifications()
        }
    }

    func currentState() -> State {
        lock.lock()
        defer { lock.unlock() }
        return state
    }

    private func tick() {
        let healthy = Self.probeFlameNEHealth()
        updateState { $0.neHealthy = healthy }
    }

    private func updateState(_ mutate: (inout State) -> Void) {
        lock.lock()
        let old = state
        mutate(&state)
        let new = state
        lock.unlock()
        if old != new {
            onStateChanged?(new)
        }
    }

    /// 1) 检查是否存在带有 198.18.0.2 或 UP|RUNNING 的 utun 接口；
    /// 2) 向 198.18.0.2:53 发送最小 DNS 查询（localhost. A），验证 FlameNE DnsProxy 存活。
    private static func probeFlameNEHealth() -> Bool {
        guard hasActiveFlameUtun() else { return false }
        return probeDNS19818()
    }

    private static func hasActiveFlameUtun() -> Bool {
        var ifap: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifap) == 0, let first = ifap else { return false }
        defer { freeifaddrs(first) }

        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let cur = ptr {
            let name = String(cString: cur.pointee.ifa_name)
            if name.hasPrefix("utun"),
               (Int32(cur.pointee.ifa_flags) & (IFF_UP | IFF_RUNNING)) == (IFF_UP | IFF_RUNNING),
               let addr = cur.pointee.ifa_addr,
               Int32(addr.pointee.sa_family) == AF_INET {
                let sin = addr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                let ip = GatewayRuleBuilder.formatIPv4(sin.sin_addr)
                if ip == "198.18.0.2" || ip.hasPrefix("198.19.") || ip.hasPrefix("198.18.") {
                    return true
                }
            }
            ptr = cur.pointee.ifa_next
        }
        return false
    }

    private static func probeDNS19818() -> Bool {
        guard let addr = GatewayRuleBuilder.parseIPv4("198.18.0.2") else { return false }
        let fd = socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { return false }
        defer { close(fd) }

        var tv = timeval(tv_sec: 0, tv_usec: 800_000)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        // 标准 DNS A 查询：localhost.
        let query: [UInt8] = [
            0x46, 0x4C, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x09, 0x6C, 0x6F, 0x63, 0x61, 0x6C, 0x68, 0x6F, 0x73, 0x74, 0x00,
            0x00, 0x01, 0x00, 0x01,
        ]
        var sin = sockaddr_in()
        sin.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        sin.sin_family = sa_family_t(AF_INET)
        sin.sin_port = UInt16(53).bigEndian
        sin.sin_addr = addr

        let sent = withUnsafePointer(to: &sin) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                sendto(fd, query, query.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard sent == query.count else { return false }
        var buf = [UInt8](repeating: 0, count: 512)
        let n = recv(fd, &buf, buf.count, 0)
        return n >= 12 && buf[0] == 0x46 && buf[1] == 0x4C
    }

    // MARK: - IOKit 休眠/唤醒监听

    private func registerPowerNotifications() {
        let refcon = Unmanaged.passUnretained(self).toOpaque()
        let callback: IOServiceInterestCallback = { refcon, _, messageType, messageArgument in
            guard let refcon else { return }
            let wd = Unmanaged<GatewayWatchdog>.fromOpaque(refcon).takeUnretainedValue()
            wd.handlePowerMessage(type: messageType, arg: messageArgument)
        }
        var notifyPort: IONotificationPortRef?
        var notifier: io_object_t = 0
        let root = IORegisterForSystemPower(refcon, &notifyPort, callback, &notifier)
        guard root != 0, let notifyPort else { return }
        IONotificationPortSetDispatchQueue(notifyPort, queue)
        rootPort = root
        notifyPortRef = notifyPort
        notifierObject = notifier
    }

    private func unregisterPowerNotifications() {
        if notifierObject != 0 {
            IODeregisterForSystemPower(&notifierObject)
            notifierObject = 0
        }
        if let notifyPort = notifyPortRef {
            IONotificationPortDestroy(notifyPort)
            notifyPortRef = nil
        }
        if rootPort != 0 {
            IOServiceClose(rootPort)
            rootPort = 0
        }
    }

    private func handlePowerMessage(type: UInt32, arg: UnsafeMutableRawPointer?) {
        // IOKit 电源消息常量
        let kIOMessageCanSystemSleep: UInt32 = 0xE0000270
        let kIOMessageSystemWillSleep: UInt32 = 0xE0000280
        let kIOMessageSystemHasPoweredOn: UInt32 = 0xE0000300

        switch type {
        case kIOMessageCanSystemSleep:
            IOAllowPowerChange(rootPort, Int(bitPattern: arg))
        case kIOMessageSystemWillSleep:
            updateState { $0.systemSleeping = true }
            IOAllowPowerChange(rootPort, Int(bitPattern: arg))
        case kIOMessageSystemHasPoweredOn:
            updateState { $0.systemSleeping = false }
            queue.asyncAfter(deadline: .now() + 1.0) { [weak self] in
                self?.tick()
            }
        default:
            break
        }
    }
}
#endif
