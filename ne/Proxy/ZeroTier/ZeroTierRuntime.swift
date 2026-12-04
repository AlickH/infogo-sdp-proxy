import Foundation

/// 原生 Swift + C ZeroTier 运行时（彻底替代 `Tsbridge` Go 桥）。
///
/// 底层由 `ZTNode` + `ZTIdentity` + `ZTWorld` + `ZTPacket` + `ZTIPLink` 构成，
/// 零 Go 运行时依赖、零 `Tsbridge` 引用。
final class ZeroTierRuntime: ZeroTierTransport, @unchecked Sendable {
    private let lock = NSLock()
    private let startQueue = DispatchQueue(label: "zerotier.native.start")
    private var node: ZTNode?
    private var generation: UInt64 = 0
    private var configUpdateHandler: (() -> Void)?

    func setConfigUpdateHandler(_ handler: @escaping () -> Void) {
        lock.lock()
        configUpdateHandler = handler
        lock.unlock()
    }

    func start(configuration: [String: Any],
               packetHandler: @escaping (Data) -> Void,
               completion: @escaping (Error?) -> Void) {
        guard let rawNet = (configuration["network"] as? String)?
                .trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
              rawNet.count == 16,
              let networkID = UInt64(rawNet, radix: 16), networkID != 0 else {
            completion(ZeroTierError.invalidConfiguration)
            return
        }

        lock.lock()
        generation &+= 1
        let gen = generation
        let oldNode = node
        node = nil
        lock.unlock()
        oldNode?.stop()

        startQueue.async {
            do {
                let stateDir = (configuration["stateDir"] as? String) ?? NSTemporaryDirectory()
                let identity = try self.loadOrCreateIdentity(
                    explicitSecret: configuration["identitySecret"] as? String,
                    stateDir: stateDir
                )
                let planet: ZTWorld
                if let planetPath = configuration["planetPath"] as? String, !planetPath.isEmpty,
                   let data = try? Data(contentsOf: URL(fileURLWithPath: planetPath)) {
                    planet = try ZTWorld.parsePlanet(data)
                } else {
                    planet = try ZTWorld.defaultPlanet()
                }
                let port = UInt16(max(0, min(65535, (configuration["primaryPort"] as? Int) ?? 0)))
                let tcpFallback = (configuration["tcpFallback"] as? Bool) ?? false
                let orbits = configuration["orbit"] as? [[String: String]]
                let extraRoots = self.loadMoonRoots(orbits: orbits, stateDir: stateDir)
                let orbitSeeds = self.parseOrbitSeeds(orbits: orbits)

                let ztNode = ZTNode(identity: identity, networkID: networkID, planet: planet,
                                    listenPort: port, extraRoots: extraRoots, orbitSeeds: orbitSeeds,
                                    stateDir: stateDir, tcpFallback: tcpFallback)
                try ztNode.start(onIPPacket: packetHandler, onConfigUpdated: { [weak self] _ in
                    guard let self else { return }
                    self.lock.lock()
                    let cb = self.configUpdateHandler
                    self.lock.unlock()
                    cb?()
                })

                self.lock.lock()
                let stillValid = (self.generation == gen)
                if stillValid { self.node = ztNode }
                self.lock.unlock()

                if !stillValid {
                    ztNode.stop()
                    completion(ZeroTierError.notRunning)
                    return
                }
                completion(nil)
            } catch {
                completion(error)
            }
        }
    }

    func deliverInboundPacket(_ packet: Data) -> Error? {
        lock.lock()
        let active = node
        lock.unlock()
        guard let active else { return ZeroTierError.notRunning }
        return active.deliverOutboundIPPacket(packet) ? nil : ZeroTierError.notRunning
    }

    func statusJSON() -> Data? {
        lock.lock()
        let active = node
        lock.unlock()
        guard let active else { return nil }
        return try? JSONSerialization.data(withJSONObject: active.statusSnapshot())
    }

    func stop() {
        lock.lock()
        generation &+= 1
        let active = node
        node = nil
        lock.unlock()
        active?.stop()
    }

    private func loadOrCreateIdentity(explicitSecret: String?, stateDir: String) throws -> ZTIdentity {
        if let secret = explicitSecret?.trimmingCharacters(in: .whitespacesAndNewlines), !secret.isEmpty {
            return try ZTIdentity.parse(secret)
        }
        let dirURL = URL(fileURLWithPath: stateDir, isDirectory: true)
        try? FileManager.default.createDirectory(at: dirURL, withIntermediateDirectories: true,
                                                 attributes: [.posixPermissions: 0o700])
        let fileURL = dirURL.appendingPathComponent("identity.secret")
        if let raw = try? String(contentsOf: fileURL, encoding: .utf8),
           let parsed = try? ZTIdentity.parse(raw), parsed.hasPrivate {
            return parsed
        }
        let created = try ZTIdentity.generate()
        if let secret = created.secretString {
            try? secret.write(to: fileURL, atomically: true, encoding: .utf8)
        }
        return created
    }

    private func loadMoonRoots(orbits: [[String: String]]?, stateDir: String) -> [ZTWorldRoot] {
        guard let orbits, !orbits.isEmpty else { return [] }
        let moonsDir = URL(fileURLWithPath: stateDir, isDirectory: true).appendingPathComponent("moons.d", isDirectory: true)
        var roots: [ZTWorldRoot] = []
        for entry in orbits {
            guard let worldID = (entry["world"] ?? entry["worldID"])?.lowercased(), !worldID.isEmpty else { continue }
            let moonFile = moonsDir.appendingPathComponent("\(worldID).moon")
            if let data = try? Data(contentsOf: moonFile),
               let (world, _) = try? ZTWorld.parseWorld(data),
               world.type == .moon {
                roots.append(contentsOf: world.roots)
            }
        }
        return roots
    }

    private func parseOrbitSeeds(orbits: [[String: String]]?) -> [(worldID: UInt64, seed: ZTAddress)] {
        guard let orbits, !orbits.isEmpty else { return [] }
        var out: [(UInt64, ZTAddress)] = []
        for entry in orbits {
            guard let wStr = (entry["world"] ?? entry["worldID"])?.lowercased(),
                  let wID = UInt64(wStr, radix: 16), wID != 0,
                  let sStr = entry["seed"]?.lowercased(),
                  let seed = ZTAddress(hex: sStr) else { continue }
            out.append((wID, seed))
        }
        return out
    }
}

enum ZeroTierError: LocalizedError {
    case invalidConfiguration
    case startFailed
    case notRunning

    var errorDescription: String? {
        switch self {
        case .invalidConfiguration: return "ZeroTier 配置无效"
        case .startFailed: return "ZeroTier 启动失败"
        case .notRunning: return "ZeroTier 没有运行"
        }
    }
}

extension ZeroTierEngine {
    convenience init(name: String) {
        self.init(name: name, transport: ZeroTierRuntime())
    }
}
