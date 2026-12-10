import CryptoKit
import Foundation

/// Tailscale 节点本地状态持久化（存放在 App Group 容器的 `tsnet/` 目录）。
///
/// 持久化内容：
/// - `machinePrivateKey`（32B X25519 私钥，用于 ts2021 控制面 Noise 认证）
/// - `nodePrivateKey`（32B X25519 私钥，用于 WireGuard 与 DERP 路由寻址）
/// - `discoPrivateKey`（32B X25519 私钥，用于 DISCO NaCl Box 端到端探测）
/// - `loggedIn` / `selfIPs` / `tailnet`
///
/// 同时维护 `tailscaled.state` 中的 `_current-profile` 标记，保持与 `macapp/TSManager.swift`
/// 中 `loggedIn` 逻辑的 100% 兼容，不需要改动宿主 App 的登录态检测。
final class TSStateStore: @unchecked Sendable {
    struct PersistedState: Codable {
        var machinePrivateHex: String
        var nodePrivateHex: String
        var discoPrivateHex: String
        var loggedIn: Bool
        var selfIPs: [String]
        var tailnet: String
        // TKA（tailnet lock）持久化：有序原始 CBOR AUM 链的十六进制
        // （genesis checkpoint 起）。可选字段保证旧状态文件缺失时解码为 nil。
        var tkaAUMChainHex: [String]? = nil
        // 本机 tailnet-lock Ed25519 私钥种子（32B）：节点密钥轮换后重签
        // NodeKeySignature 用。同样可选以兼容旧状态文件，缺失时首次访问生成。
        var networkLockPrivateHex: String? = nil
    }

    let stateDir: String
    private let lock = NSLock()
    private var state: PersistedState

    let machineKey: WGCrypto.KeyPair
    private var _nodeKey: WGCrypto.KeyPair
    let discoKey: WGCrypto.KeyPair

    var nodeKey: WGCrypto.KeyPair {
        lock.lock(); defer { lock.unlock() }
        return _nodeKey
    }

    init(stateDir: String) {
        self.stateDir = stateDir
        try? FileManager.default.createDirectory(
            atPath: stateDir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )

        let path = (stateDir as NSString).appendingPathComponent("native-ts-state.json")
        if let data = try? Data(contentsOf: URL(fileURLWithPath: path)),
           let loaded = try? JSONDecoder().decode(PersistedState.self, from: data),
           let mkBytes = WGCrypto.data(fromHex: loaded.machinePrivateHex),
           let nkBytes = WGCrypto.data(fromHex: loaded.nodePrivateHex),
           let dkBytes = WGCrypto.data(fromHex: loaded.discoPrivateHex),
           let mk = try? WGCrypto.KeyPair(privateKeyBytes: mkBytes),
           let nk = try? WGCrypto.KeyPair(privateKeyBytes: nkBytes),
           let dk = try? WGCrypto.KeyPair(privateKeyBytes: dkBytes) {
            self.state = loaded
            self.machineKey = mk
            self._nodeKey = nk
            self.discoKey = dk
        } else {
            let mk = WGCrypto.KeyPair.generate()
            let nk = WGCrypto.KeyPair.generate()
            let dk = WGCrypto.KeyPair.generate()
            self.machineKey = mk
            self._nodeKey = nk
            self.discoKey = dk
            self.state = PersistedState(
                machinePrivateHex: WGCrypto.hex(from: mk.privateKeyData),
                nodePrivateHex: WGCrypto.hex(from: nk.privateKeyData),
                discoPrivateHex: WGCrypto.hex(from: dk.privateKeyData),
                loggedIn: false,
                selfIPs: [],
                tailnet: ""
            )
            saveLocked()
        }
    }

    var machinePublicString: String { "mkey:\(WGCrypto.hex(from: machineKey.publicKey))" }
    var nodePublicString: String { "nodekey:\(WGCrypto.hex(from: nodeKey.publicKey))" }
    var discoPublicString: String { "discokey:\(WGCrypto.hex(from: discoKey.publicKey))" }

    var isLoggedIn: Bool {
        lock.lock(); defer { lock.unlock() }
        return state.loggedIn
    }

    var cachedSelfIPs: [String] {
        lock.lock(); defer { lock.unlock() }
        return state.selfIPs
    }

    var cachedTailnet: String {
        lock.lock(); defer { lock.unlock() }
        return state.tailnet
    }

    func markLoggedIn(selfIPs: [String], tailnet: String) {
        lock.lock()
        state.loggedIn = true
        if !selfIPs.isEmpty { state.selfIPs = selfIPs }
        if !tailnet.isEmpty { state.tailnet = tailnet }
        saveLocked()
        syncLegacyMarkerLocked(loggedIn: true)
        lock.unlock()
    }

    /// 只轮换 `nodeKey` 并落盘，登录态（machineKey 身份）不变：
    /// 控制面告知 NodeKeyExpired 时静默续期用，不需要重新 SSO。
    func rotateNodeKey() {
        lock.lock()
        let freshNode = WGCrypto.KeyPair.generate()
        _nodeKey = freshNode
        state.nodePrivateHex = WGCrypto.hex(from: freshNode.privateKeyData)
        saveLocked()
        lock.unlock()
    }

    /// 退出登录并轮换本地 `nodeKey`，确保下次登录必须重新完成 SSO 授权（支持换号）。
    func clearLogin() {
        lock.lock()
        let freshNode = WGCrypto.KeyPair.generate()
        _nodeKey = freshNode
        state.nodePrivateHex = WGCrypto.hex(from: freshNode.privateKeyData)
        state.loggedIn = false
        state.selfIPs = []
        state.tailnet = ""
        // 退出登录同时清除 TKA 链与本机 NL 密钥：换号后须重新 bootstrap，
        // 且旧 NL 私钥不得再用于为新账号的节点密钥签名。
        state.tkaAUMChainHex = nil
        state.networkLockPrivateHex = nil
        saveLocked()
        syncLegacyMarkerLocked(loggedIn: false)
        let cachePath = (stateDir as NSString).appendingPathComponent("native-ts-netmap-cache.json")
        try? FileManager.default.removeItem(atPath: cachePath)
        lock.unlock()
    }

    /// 已持久化的 TKA AUM 原始链（缺失/损坏视为未启用 TKA）。
    var tkaAUMChain: [Data] {
        lock.lock(); defer { lock.unlock() }
        guard let hexes = state.tkaAUMChainHex else { return [] }
        return hexes.compactMap { WGCrypto.data(fromHex: $0) }
    }

    func saveTKAAUMChain(_ chain: [Data]) {
        lock.lock()
        state.tkaAUMChainHex = chain.map { WGCrypto.hex(from: $0) }
        saveLocked()
        lock.unlock()
    }

    /// 本机 tailnet-lock Ed25519 私钥：旧状态文件缺字段（或已清除）时
    /// 首次访问生成并落盘；轮换 nodeKey 不轮换此密钥（对齐官方 persist）。
    var networkLockPrivateKey: Curve25519.Signing.PrivateKey {
        lock.lock(); defer { lock.unlock() }
        if let hex = state.networkLockPrivateHex,
           let seed = WGCrypto.data(fromHex: hex), seed.count == 32,
           let priv = try? Curve25519.Signing.PrivateKey(rawRepresentation: seed) {
            return priv
        }
        let fresh = Curve25519.Signing.PrivateKey()
        state.networkLockPrivateHex = WGCrypto.hex(from: fresh.rawRepresentation)
        saveLocked()
        return fresh
    }

    /// 对齐 key.TLPublic.MarshalText 的 "nlpub:<hex>" 形式。
    var networkLockPublicString: String {
        "nlpub:\(WGCrypto.hex(from: networkLockPrivateKey.publicKey.rawRepresentation))"
    }

    /// 本地 NetMap 缓存（对齐 Tailscale v1.104 netmapcache），加速启动并在控制面短暂不可达时保持连通。
    func saveNetMapCache(_ snapshot: TSControlClient.NetMapSnapshot) {
        let path = (stateDir as NSString).appendingPathComponent("native-ts-netmap-cache.json")
        guard let data = try? JSONEncoder().encode(snapshot) else { return }
        lock.lock()
        try? data.write(to: URL(fileURLWithPath: path), options: .atomic)
        try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: path)
        lock.unlock()
    }

    func loadNetMapCache() -> TSControlClient.NetMapSnapshot? {
        let path = (stateDir as NSString).appendingPathComponent("native-ts-netmap-cache.json")
        lock.lock()
        let data = try? Data(contentsOf: URL(fileURLWithPath: path))
        lock.unlock()
        guard let data else { return nil }
        return try? JSONDecoder().decode(TSControlClient.NetMapSnapshot.self, from: data)
    }

    private func saveLocked() {
        let path = (stateDir as NSString).appendingPathComponent("native-ts-state.json")
        if let data = try? JSONEncoder().encode(state) {
            try? data.write(to: URL(fileURLWithPath: path), options: .atomic)
            try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: path)
        }
    }

    /// 兼容 `macapp/TSManager.swift` 的 `loggedIn` 判定（检查 `tailscaled.state` 里的 `_current-profile`）。
    private func syncLegacyMarkerLocked(loggedIn: Bool) {
        let legacyPath = (stateDir as NSString).appendingPathComponent("tailscaled.state")
        if loggedIn {
            let marker: [String: Any] = ["_current-profile": "native"]
            if let data = try? JSONSerialization.data(withJSONObject: marker) {
                try? data.write(to: URL(fileURLWithPath: legacyPath), options: .atomic)
            }
        } else {
            try? FileManager.default.removeItem(atPath: legacyPath)
        }
    }
}

/// NaCl `crypto_box`（Curve25519 + HSalsa20 + XSalsa20-Poly1305），供 DERP `ClientInfo` 与 DISCO 报文加解密。
enum TSNaClBox {
    /// 计算共享对称密钥：`HSalsa20(X25519(myPriv, peerPub), zero16)`。
    static func sharedKey(myPrivate: WGCrypto.KeyPair, peerPublic: Data) throws -> Data {
        let ecdh = try myPrivate.sharedSecret(with: peerPublic)
        var subkey = [UInt8](repeating: 0, count: 32)
        let zero16 = [UInt8](repeating: 0, count: 16)
        ecdh.withUnsafeBytes { ePtr in
            native_hsalsa20(ePtr.bindMemory(to: UInt8.self).baseAddress!, zero16, &subkey)
        }
        return Data(subkey)
    }

    /// 加密：`out = tag(16B) || ciphertext`。
    static func seal(plaintext: Data, nonce24: Data, sharedKey: Data) -> Data {
        precondition(nonce24.count == 24 && sharedKey.count == 32)
        var out = [UInt8](repeating: 0, count: plaintext.count + 16)
        sharedKey.withUnsafeBytes { kPtr in
            nonce24.withUnsafeBytes { nPtr in
                plaintext.withUnsafeBytes { pPtr in
                    let pBase = pPtr.bindMemory(to: UInt8.self).baseAddress ?? UnsafePointer<UInt8>(bitPattern: 1)!
                    native_xsalsa20poly1305_seal(
                        kPtr.bindMemory(to: UInt8.self).baseAddress!,
                        nPtr.bindMemory(to: UInt8.self).baseAddress!,
                        pBase,
                        plaintext.count,
                        &out
                    )
                }
            }
        }
        return Data(out)
    }

    /// 解密：`ciphertextWithTag` 为 `tag(16B) || ciphertext`。
    static func open(ciphertextWithTag: Data, nonce24: Data, sharedKey: Data) -> Data? {
        guard ciphertextWithTag.count >= 16, nonce24.count == 24, sharedKey.count == 32 else {
            return nil
        }
        let plainLen = ciphertextWithTag.count - 16
        var out = [UInt8](repeating: 0, count: max(1, plainLen))
        let ok: Int32 = sharedKey.withUnsafeBytes { kPtr in
            nonce24.withUnsafeBytes { nPtr in
                ciphertextWithTag.withUnsafeBytes { cPtr in
                    native_xsalsa20poly1305_open(
                        kPtr.bindMemory(to: UInt8.self).baseAddress!,
                        nPtr.bindMemory(to: UInt8.self).baseAddress!,
                        cPtr.bindMemory(to: UInt8.self).baseAddress!,
                        ciphertextWithTag.count,
                        &out
                    )
                }
            }
        }
        guard ok == 1 else { return nil }
        return plainLen == 0 ? Data() : Data(out.prefix(plainLen))
    }
}
