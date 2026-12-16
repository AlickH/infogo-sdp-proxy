import CryptoKit
import Foundation
import Security

/// mihomo 的 JLS 客户端（`jls-opts`），AnyTLS 用它取代普通 TLS 建连。
///
/// 协议依据：`github.com/metacubex/mihomo@v1.19.34` 的 `transport/jls/jls.go`
/// `transport/jls/utls.go`，以及它依赖的 `github.com/metacubex/jls-tls`
/// （Go crypto/tls 的 JLS 分支，`jls.go` / `handshake_client_tls13.go` /
/// `handshake_server_tls13.go`）。JLS 不是一条独立隧道，而是「真 TLS 1.3 握手
/// + 用 ClientHello/ServerHello.random 承载认证」：
///
///   1. 客户端构造完整 TLS 1.3 ClientHello（本实现复用 RealityTLS 的 plain
///      引擎），把 random 32 字节清零后的**整条握手消息**（含 4 字节握手头）
///      作为 authData；
///   2. nonce = SHA256(username || authData)，key = SHA256(password || authData)，
///      seed = 16 字节随机，fakeRandom = AES-256-GCM-Seal(key, nonce, seed)
///      （16B 密文 + 16B tag = 32B），把 ClientHello.random 整体替换成
///      fakeRandom（`jls.go:jlsBuildFakeRandom`）；
///   3. 服务端对每个用户用同一 authData 派生 key/nonce 解开 ClientHello.random，
///      认证成功后把 ServerHello.random 换成同构的 fakeRandom
///      （`jls-tls/handshake_server_tls13.go:sendServerParameters`）。客户端用
///      自己的 username/password 解密 ServerHello.random 成功才算 JLS 认证通过
///      （`jls.go:authenticateJLSServerHello`）；
///   4. 认证通过后服务端证书是现场生成的自签伪装证书
///      （`jls.NewServerConfig` 随机 P-256），客户端跳过证书链与
///      CertificateVerify 校验，TLS Finished 仍逐字节校验
///      （`handshake_client.go` / `handshake_client_tls13.go` 的
///      jlsAuthenticated 分支）；
///   5. 记录层就是普通 TLS 1.3 记录层（不像 Restls/ShadowTLS 那样切裸字节流），
///      所以本文件只加一层薄薄的 ProxyStream 转发，TLS 状态机/记录层全部在
///      RealityTLS 里。
///
/// 客户端 SNI 必须等于服务端 `jls-config.sni`（未配置时是 `jls-config.dest`
/// 的主机名），否则服务端认证失败并回落伪装站点，客户端会以明确的
/// 「JLS 认证失败」报错。密码错、对端不是 JLS 同样明确失败，不静默降级成普通
/// TLS（mihomo 的 utls 路径在认证失败时会走 HTTP 伪装回退再报错，本实现是
/// 客户端侧，直接报错即可）。
///
/// `client-fingerprint`（uTLS 指纹）未实现：JLS 认证只和实际发出的
/// ClientHello 字节有关，与指纹无关；本实现的 ClientHello 是固定的 Chrome
/// 形态（与 REALITY/ShadowTLS/Restls 共用），AnyTLS 节点里的
/// `client-fingerprint` 仍按现有规则在注册期拒绝。

// MARK: - 选项解析（mihomo `jls-opts`）

/// JLS 客户端配置（字段与 mihomo `adapter/outbound.JLSOptions` 对齐）。
struct JLSClientOptions: Sendable, Equatable {
    /// 认证用户名（`JLSUsers.username`；服务端按它找 key）。
    let username: String
    /// 认证密码。
    let password: String

    struct Parsed {
        /// 不是 JLS 节点时为 nil。
        let options: JLSClientOptions?
        /// 非 nil = 该节点的 jls-opts 必须拒绝（注册与建连阶段都用）。
        let error: String?
    }

    /// 从节点配置解析。没有 `jls-opts`（或为空）返回 nil 配置、无错误。
    ///
    /// 与 mihomo 的唯一差异：mihomo 在 username/password **都为空**时把节点当
    /// 非 JLS（静默按普通 TLS 连），这里明确拒绝——写了 jls-opts 就不能降级。
    static func parse(config: [String: String],
                      maps: [String: [String: String]]) -> Parsed {
        guard let opts = maps["jls-opts"], !opts.isEmpty else {
            if config.bool("jls") {
                // mihomo 的字段是 jls-opts，平铺布尔开关没有语义；静默忽略
                // 会让节点按普通 TLS 连接。
                return Parsed(options: nil, error:
                    "jls 是平铺开关，不支持；请用 jls-opts（username/password）")
            }
            return Parsed(options: nil, error: nil)
        }
        let allowed: Set<String> = ["username", "password"]
        if let unknown = opts.keys.first(where: { !allowed.contains($0) }) {
            return Parsed(options: nil, error:
                "jls-opts 不支持字段「\(unknown)」（只有 username/password）")
        }
        let username = opts["username"] ?? ""
        let password = opts["password"] ?? ""
        // 与 mihomo `jls.NewConfig` 的校验顺序/错误一致。
        guard !username.isEmpty else {
            return Parsed(options: nil, error: "需要 username（JLS 认证用户名）")
        }
        guard !password.isEmpty else {
            return Parsed(options: nil, error: "需要 password（JLS 认证密码）")
        }
        return Parsed(options: JLSClientOptions(username: username, password: password),
                      error: nil)
    }
}

// MARK: - JLS 认证（AES-256-GCM 替换 ClientHello/ServerHello.random）

/// JLS 的 random 认证计算。与 `jls-tls/jls.go` 逐字节对齐：
///
///     authData = hello 握手消息（含 4 字节握手头）random 32 字节清零
///     nonce    = SHA256(username || authData)
///     key      = SHA256(password || authData)
///     random   = AES-256-GCM-Seal(key, nonce, seed16) = 32 字节
///
/// ClientHello 方向是我方生成 random，ServerHello 方向是解密校验。
enum JLSAuth {
    /// 握手消息头（类型 1 + 长度 3）后面是 legacy_version(2) + random(32)。
    static let helloRandomOffset = 4 + 2
    static let randomLength = 32
    static let seedLength = 16

    /// 生成 ClientHello 的 fakeRandom。
    static func clientHelloFakeRandom(authData: Data, username: String,
                                      password: String) -> Data? {
        while true {
            var seed = Data(count: seedLength)
            let status = seed.withUnsafeMutableBytes { buf in
                guard let base = buf.baseAddress else { return errSecParam }
                return SecRandomCopyBytes(kSecRandomDefault, seedLength, base)
            }
            guard status == errSecSuccess, seed.count == seedLength else { return nil }
            guard let sealed = seal(seed: seed, authData: authData,
                                    username: username, password: password),
                  sealed.count == randomLength else { return nil }
            // JLS v3 保留 TLS downgrade canary 与 HelloRetryRequest random 后缀，
            // 撞上就换一个 seed（与 Go `jlsBuildFakeRandom` 一致）。
            if !hasForbiddenRandomSuffix(sealed) { return sealed }
        }
    }

    /// 校验 ServerHello 的 fakeRandom。返回 true = JLS 认证通过。
    static func serverHelloAuthenticated(_ serverHello: Data, username: String,
                                         password: String) -> Bool {
        var message = [UInt8](serverHello)
        guard message.count >= helloRandomOffset + randomLength,
              message[0] == 0x02 else { return false }
        let randomOffset = helloRandomOffset
        let fakeRandom = Data(message[randomOffset..<(randomOffset + randomLength)])
        for index in randomOffset..<(randomOffset + randomLength) {
            message[index] = 0
        }
        guard let keyNonce = keyAndNonce(authData: Data(message),
                                         username: username, password: password),
              let opened = gcmOpen(key: keyNonce.key, nonce: keyNonce.nonce,
                                   ciphertext: fakeRandom) else {
            return false
        }
        return opened.count == seedLength
    }

    private static func seal(seed: Data, authData: Data, username: String,
                             password: String) -> Data? {
        guard let keyNonce = keyAndNonce(authData: authData, username: username,
                                         password: password) else { return nil }
        return gcmSeal(key: keyNonce.key, nonce: keyNonce.nonce, plaintext: seed)
    }

    private static func gcmSeal(key: Data, nonce: Data, plaintext: Data) -> Data? {
        guard key.count == 32, !nonce.isEmpty,
              let gcmNonce = try? AES.GCM.Nonce(data: nonce),
              let box = try? AES.GCM.seal(plaintext, using: SymmetricKey(data: key),
                                          nonce: gcmNonce) else {
            return nil
        }
        return box.ciphertext + box.tag
    }

    private static func gcmOpen(key: Data, nonce: Data, ciphertext: Data) -> Data? {
        guard key.count == 32, !nonce.isEmpty, ciphertext.count >= 16,
              let gcmNonce = try? AES.GCM.Nonce(data: nonce) else {
            return nil
        }
        let bodyCount = ciphertext.count - 16
        let ct = ciphertext.prefix(bodyCount)
        let tag = ciphertext.suffix(16)
        guard let box = try? AES.GCM.SealedBox(nonce: gcmNonce, ciphertext: ct, tag: tag) else {
            return nil
        }
        return try? AES.GCM.open(box, using: SymmetricKey(data: key))
    }

    private static func keyAndNonce(authData: Data, username: String,
                                    password: String) -> (key: Data, nonce: Data)? {
        let key = Data(SHA256.hash(data: Data(password.utf8) + authData))
        let nonce = Data(SHA256.hash(data: Data(username.utf8) + authData))
        guard key.count == 32, nonce.count == 32 else { return nil }
        return (key, nonce)
    }

    private static func hasForbiddenRandomSuffix(_ random: Data) -> Bool {
        guard random.count >= 8 else { return false }
        let suffix = Data(random.suffix(8))
        let tls12 = Data([0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01])  // "DOWNGRD\x01"
        let tls11 = Data([0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x00])  // "DOWNGRD\x00"
        let hrrSuffix = Data([0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c])
        return suffix == tls12 || suffix == tls11 || suffix == hrrSuffix
    }
}

// MARK: - 调试日志
//
// 协议层排障靠日志：认证失败时只看「握手失败」没法区分是密码、SNI 还是
// 对端不是 JLS。FLAME_JLS_LOG=/path 打开；NE/生产不设。
enum JLSLog {
    static let handle: FileHandle? = {
        guard let path = ProcessInfo.processInfo.environment["FLAME_JLS_LOG"],
              !path.isEmpty else { return nil }
        if !FileManager.default.fileExists(atPath: path) {
            FileManager.default.createFile(atPath: path, contents: nil)
        }
        guard let handle = FileHandle(forWritingAtPath: path) else { return nil }
        // 追加写：自检会多次启动探针进程，截断会把上一次的认证证据冲掉。
        handle.seekToEndOfFile()
        return handle
    }()

    static func write(_ message: String) {
        guard let handle else { return }
        let line = "[jls] " + message + "\n"
        if let data = line.data(using: .utf8) { handle.write(data) }
    }
}

// MARK: - 客户端流

/// JLS over TLS-1.3 的 `ProxyStream`。
///
/// TLS 握手与记录层全部复用 `RealityTLSStream` 的 plain 路径（只通过
/// ClientHello random / ServerHello 认证两个 additive hook 注入 JLS 差异），
/// 握手完成后这条流上就是普通 TLS 加密字节流，本类只做转发。
final class JLSStream: ProxyStream, @unchecked Sendable {
    private let tls: RealityTLSStream
    private let lock = NSLock()
    private var failure: Error?
    /// 建连期间没有外部强引用；自持到 whenReady 回调，避免 init 返回即被 ARC 释放。
    private var startupRetain: JLSStream?

    var onFailure: ((Error) -> Void)?

    /// 服务端 ServerHello.random（JLS 派生值）；握手完成前为 nil。
    /// 自检用来打印「线上确实发生了 JLS 认证」的证据。
    var serverRandom: Data? { tls.serverRandom }

    init(host: String, port: UInt16, sni: String, username: String, password: String,
         alpn: [String],
         completion: @escaping @Sendable (Result<JLSStream, Error>) -> Void) {
        JLSLog.write("connect \(host):\(port) sni=\(sni) alpn=\(alpn)")
        self.tls = RealityTLSStream(
            host: host, port: port, sni: sni, alpn: alpn,
            jlsClientHelloRandom: { authData in
                let fakeRandom = JLSAuth.clientHelloFakeRandom(
                    authData: authData, username: username, password: password)
                JLSLog.write("client hello authData=\(authData.count)B "
                    + "fakeRandom=\(fakeRandom?.count ?? 0)B")
                return fakeRandom
            },
            jlsServerHelloAuthenticator: { serverHello in
                let authenticated = JLSAuth.serverHelloAuthenticated(
                    serverHello, username: username, password: password)
                JLSLog.write("server hello auth=\(authenticated)")
                return authenticated
            })
        self.startupRetain = self
        tls.whenReady { [weak self] error in
            if let error {
                self?.startupRetain = nil
                completion(.failure(JLSStream.wrap(error, phase: "JLS TLS 握手")))
                return
            }
            guard let self else {
                completion(.failure(DialerError.transport("JLS 初始化对象已释放")))
                return
            }
            JLSLog.write("handshake ready serverRandom="
                + (self.serverRandom?.map { String(format: "%02x", $0) }.joined() ?? "nil"))
            self.startupRetain = nil
            completion(.success(self))
        }
        tls.failureHandler = { [weak self] error in
            self?.fail(JLSStream.wrap(error, phase: "JLS TLS 握手"))
        }
    }

    // MARK: - ProxyStream

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        tls.sendBytes(data) { error in
            completion(error.map {
                DialerError.transport("JLS 写入失败：\($0.localizedDescription)")
            })
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        tls.receiveMaximumLength(UInt(max(1, maximumLength)),
                                 completion: completion)
    }

    func finishSend() { tls.finishSend() }

    func cancel() { tls.cancel() }

    // MARK: - 失败处理

    private func fail(_ error: Error) {
        lock.lock()
        let first = failure == nil
        if first { failure = error }
        let handler = onFailure
        lock.unlock()
        if first { handler?(error) }
    }

    private static func wrap(_ error: Error, phase: String) -> Error {
        if let dialer = error as? DialerError { return dialer }
        return DialerError.transport("\(phase)：\(error.localizedDescription)")
    }
}
