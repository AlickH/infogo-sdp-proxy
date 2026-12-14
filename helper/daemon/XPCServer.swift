import Foundation
import Security
import FlameShared

protocol HelperControlHandler: AnyObject, Sendable {
    func wakeUp() -> (Bool, String?)
    func shutdownDaemon() -> (Bool, String?)
    func restartDaemon() -> (Bool, String?)
    func uninstallDaemon() -> (Bool, String?)
    func applyGatewayConfig(_ configData: Data) -> (Bool, String?)
    func stopGateway() -> (Bool, String?)
    func applyDHCPConfig(_ configData: Data) -> (Bool, String?)
    func stopDHCP() -> (Bool, String?)
    func setDevicePolicy(mac: String, allowed: Bool, staticIP: String?) -> (Bool, String?)
    func rescanDevices() -> (Bool, String?)
    func setSystemSocksProxy(enabled: Bool, host: String, port: Int) -> (Bool, String?)
    func setSystemWebProxy(enabled: Bool, host: String, port: Int, bypassDomains: [String]) -> (Bool, String?)
}

final class XPCServer: NSObject, NSXPCListenerDelegate, FlameHelperXPCProtocol, @unchecked Sendable {
    private let listener: NSXPCListener
    private weak var handler: HelperControlHandler?

    /// 严格签名要求：TeamID == KLU8GF65GP 且 BundleID 为 Flame 主程序或 FlameHelperApp。
    static let clientRequirementString =
        "anchor apple generic and certificate leaf[subject.OU] = \"\(FlameHelperConstants.teamID)\" and (identifier \"com.alick.flame\" or identifier \"com.alick.flame.helper.app\")"

    init(handler: HelperControlHandler) {
        self.handler = handler
        self.listener = NSXPCListener(machServiceName: FlameHelperConstants.machServiceName)
        super.init()
        self.listener.delegate = self
    }

    func start() {
        listener.resume()
    }

    func stop() {
        listener.suspend()
        listener.invalidate()
    }

    // MARK: - NSXPCListenerDelegate

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection newConnection: NSXPCConnection) -> Bool {
        guard Self.verifyPeerCodeSignature(connection: newConnection) else {
            HelperLog.log(.warning, "xpc", "rejected unauthorized XPC connection pid=\(newConnection.processIdentifier)")
            return false
        }
        newConnection.exportedInterface = NSXPCInterface(with: FlameHelperXPCProtocol.self)
        newConnection.exportedObject = self
        newConnection.resume()
        return true
    }

    static func verifyPeerCodeSignature(connection: NSXPCConnection) -> Bool {
        var token = audit_token_t()
        guard flame_xpc_get_audit_token(connection, &token) else {
            return false
        }
        let tokenData = withUnsafeBytes(of: &token) { Data($0) }
        let attrs: NSDictionary = [kSecGuestAttributeAudit: tokenData]

        var guestCode: SecCode?
        guard SecCodeCopyGuestWithAttributes(nil, attrs, [], &guestCode) == errSecSuccess,
              let secCode = guestCode else {
            return false
        }

        var requirement: SecRequirement?
        guard SecRequirementCreateWithString(clientRequirementString as CFString, [], &requirement) == errSecSuccess,
              let req = requirement else {
            return false
        }

        var validityError: Unmanaged<CFError>?
        let validStatus = SecCodeCheckValidityWithErrors(secCode, [], req, &validityError)
        validityError?.release()
        guard validStatus == errSecSuccess else {
            return false
        }

        // 强制校验已开启 Hardened Runtime（防止 dylib 注入借壳调 XPC）
        var staticCode: SecStaticCode?
        guard SecCodeCopyStaticCode(secCode, [], &staticCode) == errSecSuccess,
              let sCode = staticCode else {
            return false
        }
        var infoCF: CFDictionary?
        guard SecCodeCopySigningInformation(sCode, SecCSFlags(rawValue: kSecCSDynamicInformation), &infoCF) == errSecSuccess,
              let info = infoCF as? [String: Any],
              let flags = info[kSecCodeInfoFlags as String] as? UInt32 else {
            return false
        }
        let hardenedRuntimeFlag = SecCodeSignatureFlags.runtime.rawValue
        return (flags & hardenedRuntimeFlag) != 0
    }

    // MARK: - FlameHelperXPCProtocol

    func wakeUp(_ reply: @escaping (Bool, String?) -> Void) {
        guard let handler else {
            reply(false, "helper not ready")
            return
        }
        let (ok, err) = handler.wakeUp()
        reply(ok, err)
    }

    func shutdownDaemon(_ reply: @escaping (Bool, String?) -> Void) {
        guard let handler else {
            reply(false, "helper not ready")
            return
        }
        let (ok, err) = handler.shutdownDaemon()
        reply(ok, err)
    }

    func restartDaemon(_ reply: @escaping (Bool, String?) -> Void) {
        guard let handler else {
            reply(false, "helper not ready")
            return
        }
        let (ok, err) = handler.restartDaemon()
        reply(ok, err)
    }

    func uninstallDaemon(_ reply: @escaping (Bool, String?) -> Void) {
        guard let handler else {
            reply(false, "helper not ready")
            return
        }
        let (ok, err) = handler.uninstallDaemon()
        reply(ok, err)
    }

    func applyGatewayConfig(_ configData: Data, reply: @escaping (Bool, String?) -> Void) {
        guard let handler else {
            reply(false, "helper not ready")
            return
        }
        let (ok, err) = handler.applyGatewayConfig(configData)
        reply(ok, err)
    }

    func stopGateway(_ reply: @escaping (Bool, String?) -> Void) {
        guard let handler else {
            reply(false, "helper not ready")
            return
        }
        let (ok, err) = handler.stopGateway()
        reply(ok, err)
    }

    func applyDHCPConfig(_ configData: Data, reply: @escaping (Bool, String?) -> Void) {
        guard let handler else {
            reply(false, "helper not ready")
            return
        }
        let (ok, err) = handler.applyDHCPConfig(configData)
        reply(ok, err)
    }

    func stopDHCP(_ reply: @escaping (Bool, String?) -> Void) {
        guard let handler else {
            reply(false, "helper not ready")
            return
        }
        let (ok, err) = handler.stopDHCP()
        reply(ok, err)
    }

    func setDevicePolicy(mac: String, allowed: Bool, staticIP: String?, reply: @escaping (Bool, String?) -> Void) {
        guard let handler else {
            reply(false, "helper not ready")
            return
        }
        let (ok, err) = handler.setDevicePolicy(mac: mac, allowed: allowed, staticIP: staticIP)
        reply(ok, err)
    }

    func rescanDevices(_ reply: @escaping (Bool, String?) -> Void) {
        guard let handler else {
            reply(false, "helper not ready")
            return
        }
        let (ok, err) = handler.rescanDevices()
        reply(ok, err)
    }

    func setSystemSocksProxy(enabled: Bool, host: String, port: Int, reply: @escaping (Bool, String?) -> Void) {
        guard let handler else {
            reply(false, "helper not ready")
            return
        }
        let (ok, err) = handler.setSystemSocksProxy(enabled: enabled, host: host, port: port)
        reply(ok, err)
    }

    func setSystemWebProxy(enabled: Bool, host: String, port: Int, bypassDomains: [String], reply: @escaping (Bool, String?) -> Void) {
        guard let handler else {
            reply(false, "helper not ready")
            return
        }
        let (ok, err) = handler.setSystemWebProxy(enabled: enabled, host: host, port: port, bypassDomains: bypassDomains)
        reply(ok, err)
    }
}
