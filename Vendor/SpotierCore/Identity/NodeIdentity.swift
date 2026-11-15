import CryptoKit
import Foundation
import Security

/// 节点身份。
///
/// `peerID` **由公钥派生**（而不是由设备种子直接派生）：拿到一个 peer 的公钥
/// 就能验证它自称的 peerID。没有这个约束，任何知道网络密钥的人都能冒用别人
/// 的 peerID——中继转发、跨节点会话建立都会因此失去可信边界。
struct NodeIdentity: Equatable {
    var peerID: PeerID
    var hostname: String
    var virtualIPv4: String?
    var virtualIPv6: String?
    var publicKey: Data
    var privateKey: Data

    static func derive(
        network: NetworkSecret,
        deviceSeed: Data,
        hostname: String,
        virtualIPv4: String?,
        virtualIPv6: String?
    ) throws -> NodeIdentity {
        guard !deviceSeed.isEmpty else {
            throw NodeIdentityError.emptyDeviceSeed
        }

        let privateKeySeed = SHA256.hash(
            data: network.bindingMaterial + deviceSeed + Data("identity-key".utf8)
        )
        let privateKey = try Curve25519.KeyAgreement.PrivateKey(
            rawRepresentation: Data(privateKeySeed)
        )
        let publicKey = privateKey.publicKey.rawRepresentation

        return NodeIdentity(
            peerID: peerID(forPublicKey: publicKey, network: network),
            hostname: hostname,
            virtualIPv4: virtualIPv4,
            virtualIPv6: virtualIPv6,
            publicKey: publicKey,
            privateKey: privateKey.rawRepresentation
        )
    }

    /// peerID = SHA256(network binding || public key) 的前 8 字节。
    static func peerID(forPublicKey publicKey: Data, network: NetworkSecret) -> PeerID {
        let digest = SHA256.hash(
            data: Data("spotier.v2.peer-id".utf8)
                + network.bindingMaterial
                + publicKey
        )
        return PeerID(bytes: Data(digest))
    }
}

enum NodeIdentityError: Error, Equatable {
    case emptyDeviceSeed
}

struct DeviceSeedStore {
    static let filename = "spotier-device-seed.bin"

    private let directoryURL: URL
    private let fileManager: FileManager

    init(directoryURL: URL, fileManager: FileManager = .default) {
        self.directoryURL = directoryURL
        self.fileManager = fileManager
    }

    func loadOrCreate() throws -> Data {
        let fileURL = directoryURL.appendingPathComponent(Self.filename)
        if fileManager.fileExists(atPath: fileURL.path) {
            return try Data(contentsOf: fileURL)
        }

        if !fileManager.fileExists(atPath: directoryURL.path) {
            try fileManager.createDirectory(at: directoryURL, withIntermediateDirectories: true)
        }

        var bytes = [UInt8](repeating: 0, count: 32)
        let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        guard status == errSecSuccess else {
            throw DeviceSeedStoreError.randomGenerationFailed(status)
        }

        let seed = Data(bytes)
        try seed.write(to: fileURL, options: [.atomic])
        return seed
    }
}

enum DeviceSeedStoreError: Error, Equatable {
    case randomGenerationFailed(Int32)
}
