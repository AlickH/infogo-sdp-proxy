import Foundation

public enum FlameHelperConstants {
    public static let machServiceName = "KLU8GF65GP.com.alick.flame.helper"
    public static let launchDaemonLabel = "com.alick.flame.helper"
    public static let httpHost = "127.0.0.1"
    public static let httpPort: UInt16 = 19517
    public static let pushPort: UInt16 = 19518
    public static let pfAnchorName = "com.apple/com.alick.flame.gateway"
    /// 每次更新 FlameHelper 守护进程行为或规则时递增，用于主 App 与增强助手检测后台进程是否待更新。
    public static let helperBuildVersion = 11
    public static let teamID = "KLU8GF65GP"
    public static let allowedBundleIDs: Set<String> = [
        "com.alick.flame",
        "com.alick.flame.helper.app",
    ]
}

@objc(FlameHelperXPCProtocol)
public protocol FlameHelperXPCProtocol {
    func wakeUp(_ reply: @escaping (Bool, String?) -> Void)
    func shutdownDaemon(_ reply: @escaping (Bool, String?) -> Void)
    func restartDaemon(_ reply: @escaping (Bool, String?) -> Void)
    func uninstallDaemon(_ reply: @escaping (Bool, String?) -> Void)
    func applyGatewayConfig(_ configData: Data, reply: @escaping (Bool, String?) -> Void)
    func stopGateway(_ reply: @escaping (Bool, String?) -> Void)
    func applyDHCPConfig(_ configData: Data, reply: @escaping (Bool, String?) -> Void)
    func stopDHCP(_ reply: @escaping (Bool, String?) -> Void)
    func setDevicePolicy(mac: String, allowed: Bool, staticIP: String?, reply: @escaping (Bool, String?) -> Void)
    func rescanDevices(_ reply: @escaping (Bool, String?) -> Void)
    func setSystemSocksProxy(enabled: Bool, host: String, port: Int, reply: @escaping (Bool, String?) -> Void)
    func setSystemWebProxy(enabled: Bool, host: String, port: Int, bypassDomains: [String], reply: @escaping (Bool, String?) -> Void)
}

public struct HelperStatusPayload: Codable, Equatable, Sendable {
    public let version: Int
    public let pid: Int32
    public let features: [String]
    public let gatewayRunning: Bool
    public let dhcpRunning: Bool
    public let binaryHash: String?

    public init(
        version: Int = FlameHelperConstants.helperBuildVersion,
        pid: Int32,
        features: [String],
        gatewayRunning: Bool,
        dhcpRunning: Bool,
        binaryHash: String? = nil
    ) {
        self.version = version
        self.pid = pid
        self.features = features
        self.gatewayRunning = gatewayRunning
        self.dhcpRunning = dhcpRunning
        self.binaryHash = binaryHash
    }
}

public struct GatewayInterfaceInfo: Codable, Equatable, Sendable, Identifiable {
    public var id: String { name }
    public let name: String
    public let displayName: String
    public let ipAddress: String
    public let subnetMask: String
    public let subnetCIDR: String
    public let macAddress: String
    public let isPrimary: Bool

    public init(
        name: String,
        displayName: String,
        ipAddress: String,
        subnetMask: String,
        subnetCIDR: String,
        macAddress: String,
        isPrimary: Bool
    ) {
        self.name = name
        self.displayName = displayName
        self.ipAddress = ipAddress
        self.subnetMask = subnetMask
        self.subnetCIDR = subnetCIDR
        self.macAddress = macAddress
        self.isPrimary = isPrimary
    }
}

public struct GatewayConfigPayload: Codable, Equatable, Sendable {
    public var enabled: Bool
    public var interfaceName: String
    public var dnsEnabled: Bool
    public var stripIPv6ForProxy: Bool

    public init(
        enabled: Bool,
        interfaceName: String = "",
        dnsEnabled: Bool = true,
        stripIPv6ForProxy: Bool = false
    ) {
        self.enabled = enabled
        self.interfaceName = interfaceName
        self.dnsEnabled = dnsEnabled
        self.stripIPv6ForProxy = stripIPv6ForProxy
    }
}

public struct GatewayStatusPayload: Codable, Equatable, Sendable {
    public let interfaceName: String
    public let lanIP: String
    public let subnetMask: String
    public let subnetCIDR: String
    public let gatewayActive: Bool
    public let dnsActive: Bool
    public let neHealthy: Bool
    public let degradedToDirect: Bool
    public let upstreamDNS: [String]
    public let lastError: String?
    public let availableInterfaces: [GatewayInterfaceInfo]

    public init(
        interfaceName: String = "",
        lanIP: String = "",
        subnetMask: String = "",
        subnetCIDR: String = "",
        gatewayActive: Bool = false,
        dnsActive: Bool = false,
        neHealthy: Bool = false,
        degradedToDirect: Bool = false,
        upstreamDNS: [String] = [],
        lastError: String? = nil,
        availableInterfaces: [GatewayInterfaceInfo] = []
    ) {
        self.interfaceName = interfaceName
        self.lanIP = lanIP
        self.subnetMask = subnetMask
        self.subnetCIDR = subnetCIDR
        self.gatewayActive = gatewayActive
        self.dnsActive = dnsActive
        self.neHealthy = neHealthy
        self.degradedToDirect = degradedToDirect
        self.upstreamDNS = upstreamDNS
        self.lastError = lastError
        self.availableInterfaces = availableInterfaces
    }
}

public enum DHCPMode: String, Codable, CaseIterable, Equatable, Sendable {
    case whitelist = "whitelist"
    case blacklist = "blacklist"
    case global = "global"

    public var title: String {
        switch self {
        case .whitelist: return "白名单模式（推荐）"
        case .blacklist: return "排除名单模式"
        case .global: return "全局接管模式"
        }
    }
}

public struct DHCPConfigPayload: Codable, Equatable, Sendable {
    public var enabled: Bool
    public var interfaceName: String
    public var mode: DHCPMode
    public var poolStart: String
    public var poolEnd: String
    public var leaseSeconds: UInt32
    public var minLeaseSeconds: UInt32?
    public var maxLeaseSeconds: UInt32?
    public var oneLeasePerClient: Bool?
    public var pingCheck: Bool?
    public var routerIP: String?
    public var dnsIP: String?

    public init(
        enabled: Bool,
        interfaceName: String = "",
        mode: DHCPMode = .whitelist,
        poolStart: String = "",
        poolEnd: String = "",
        leaseSeconds: UInt32 = 1800,
        minLeaseSeconds: UInt32? = nil,
        maxLeaseSeconds: UInt32? = nil,
        oneLeasePerClient: Bool? = nil,
        pingCheck: Bool? = nil,
        routerIP: String? = nil,
        dnsIP: String? = nil
    ) {
        self.enabled = enabled
        self.interfaceName = interfaceName
        self.mode = mode
        self.poolStart = poolStart
        self.poolEnd = poolEnd
        self.leaseSeconds = leaseSeconds
        self.minLeaseSeconds = minLeaseSeconds
        self.maxLeaseSeconds = maxLeaseSeconds
        self.oneLeasePerClient = oneLeasePerClient
        self.pingCheck = pingCheck
        self.routerIP = routerIP
        self.dnsIP = dnsIP
    }
}

public struct DHCPLeaseInfo: Codable, Equatable, Sendable, Identifiable {
    public var id: String { mac }
    public let mac: String
    public let ip: String
    public let hostname: String
    public let expiresAt: Double
    public let staticBound: Bool
    public let staticIP: String?
    public let allowed: Bool
    public let lastSeen: Double
    public let online: Bool
    public let model: String?
    public let vendor: String?
    public let osHint: String?
    public let isPrivateMAC: Bool?
    public let isRouter: Bool?

    public init(
        mac: String,
        ip: String,
        hostname: String,
        expiresAt: Double,
        staticBound: Bool,
        staticIP: String? = nil,
        allowed: Bool,
        lastSeen: Double,
        online: Bool,
        model: String? = nil,
        vendor: String? = nil,
        osHint: String? = nil,
        isPrivateMAC: Bool? = nil,
        isRouter: Bool? = nil
    ) {
        self.mac = mac
        self.ip = ip
        self.hostname = hostname
        self.expiresAt = expiresAt
        self.staticBound = staticBound
        self.staticIP = staticIP
        self.allowed = allowed
        self.lastSeen = lastSeen
        self.online = online
        self.model = model
        self.vendor = vendor
        self.osHint = osHint
        self.isPrivateMAC = isPrivateMAC
        self.isRouter = isRouter
    }
}

public struct DHCPLeasesPayload: Codable, Equatable, Sendable {
    public let running: Bool
    public let mode: DHCPMode
    public let interfaceName: String
    public let poolStart: String
    public let poolEnd: String
    public let leaseSeconds: UInt32
    public let minLeaseSeconds: UInt32?
    public let maxLeaseSeconds: UInt32?
    public let oneLeasePerClient: Bool?
    public let pingCheck: Bool?
    public let conflictDetected: Bool
    public let conflictServerIP: String?
    public let leases: [DHCPLeaseInfo]
    public let discoveredDevices: [DHCPLeaseInfo]
    public let lastError: String?

    public init(
        running: Bool = false,
        mode: DHCPMode = .whitelist,
        interfaceName: String = "",
        poolStart: String = "",
        poolEnd: String = "",
        leaseSeconds: UInt32 = 1800,
        minLeaseSeconds: UInt32? = nil,
        maxLeaseSeconds: UInt32? = nil,
        oneLeasePerClient: Bool? = nil,
        pingCheck: Bool? = nil,
        conflictDetected: Bool = false,
        conflictServerIP: String? = nil,
        leases: [DHCPLeaseInfo] = [],
        discoveredDevices: [DHCPLeaseInfo] = [],
        lastError: String? = nil
    ) {
        self.running = running
        self.mode = mode
        self.interfaceName = interfaceName
        self.poolStart = poolStart
        self.poolEnd = poolEnd
        self.leaseSeconds = leaseSeconds
        self.minLeaseSeconds = minLeaseSeconds
        self.maxLeaseSeconds = maxLeaseSeconds
        self.oneLeasePerClient = oneLeasePerClient
        self.pingCheck = pingCheck
        self.conflictDetected = conflictDetected
        self.conflictServerIP = conflictServerIP
        self.leases = leases
        self.discoveredDevices = discoveredDevices
        self.lastError = lastError
    }
}
