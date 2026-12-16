import Foundation

/// SSH 原生拨号（libssh2，C）。
///
/// 配置与 mihomo 的 ssh 出站一致：
///   server / port / username / password / private-key /
///   private-key-passphrase / host-key / host-key-algorithms / skipVerify
///
/// host-key 默认必填；仅 `skipVerify=true` 显式放行空 host-key（并跳过公钥校验）。
///
/// 一条流对应一条独立的 SSH 会话：握手、认证后开一条 `direct-tcpip`
/// 通道，通道字节交给 `SSHClient` 的 I/O 线程。不共享会话是有意的——
/// 共享会话要在一个事件循环里多路复用多条通道，读窗口和背压会互相牵连；
/// 每条流一条会话在并发几十条连接时仍然可控，且每条流的失败互不影响。
final class SSHDialer: ProxyDialer, @unchecked Sendable {
    static var types: [String] { ["ssh"] }

    static func supports(config: [String: String],
                         maps: [String: [String: String]] = [:]) -> Bool {
        let server = config["server"]?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let port = UInt16(config["port"] ?? "") ?? 0
        let username = (config["username"] ?? config["user"] ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let password = config["password"] ?? ""
        let privateKey = (config["private-key"] ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return !server.isEmpty && port > 0 && !username.isEmpty
            && (!password.isEmpty || !privateKey.isEmpty)
    }

    private let server: String
    private let port: UInt16
    private let username: String
    private let password: String
    private let privateKey: String
    private let passphrase: String
    private let hostKeys: [String]
    private let hostKeyAlgorithms: [String]
    private let skipVerify: Bool

    init(name: String, config: [String: String],
         maps: [String: [String: String]] = [:]) {
        server = config["server"]?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        port = UInt16(config["port"] ?? "") ?? 0
        username = (config["username"] ?? config["user"] ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        password = config["password"] ?? ""
        privateKey = (config["private-key"] ?? "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        passphrase = config["private-key-passphrase"] ?? ""
        hostKeys = Self.splitList(config["host-key"])
        hostKeyAlgorithms = Self.splitList(config["host-key-algorithms"])
        skipVerify = config.bool("skipVerify")
    }

    /// 配置里的列表字段在界面/订阅里都是逗号分隔的字符串。
    static func splitList(_ value: String?) -> [String] {
        guard let value else { return [] }
        return value.split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    func connect(host: String, port targetPort: UInt16,
                 queue: DispatchQueue,
                 completion: @escaping @Sendable (Result<ProxyStream, Error>) -> Void) {
        guard !server.isEmpty else {
            completion(.failure(DialerError.badConfig("ssh 需要 server")))
            return
        }
        guard port > 0 else {
            completion(.failure(DialerError.badConfig("ssh 需要 port")))
            return
        }
        guard !username.isEmpty else {
            completion(.failure(DialerError.badConfig("ssh 需要 username")))
            return
        }
        guard !password.isEmpty || !privateKey.isEmpty else {
            completion(.failure(DialerError.badConfig("ssh 需要 password 或 private-key")))
            return
        }
        guard !hostKeys.isEmpty || skipVerify else {
            completion(.failure(DialerError.badConfig(
                "ssh 需要 host-key（服务端公钥）；确需跳过校验请在节点选项里显式开启 skipVerify")))
            return
        }

        let resolvedKey: String?
        if privateKey.isEmpty {
            resolvedKey = nil
        } else if privateKey.contains("PRIVATE KEY") {
            resolvedKey = privateKey
        } else {
            let path = NSString(string: privateKey).expandingTildeInPath
            do {
                resolvedKey = try String(contentsOfFile: path, encoding: .utf8)
            } catch {
                completion(.failure(DialerError.badConfig("ssh 无法读取 private-key 文件 \(privateKey)：\(error.localizedDescription)")))
                return
            }
        }

        let client = SSHClient(server: server, port: port, username: username,
                               password: password.isEmpty ? nil : password,
                               privateKey: resolvedKey,
                               passphrase: passphrase.isEmpty ? nil : passphrase,
                               hostKeys: hostKeys.isEmpty ? nil : hostKeys,
                               hostKeyAlgorithms: hostKeyAlgorithms.isEmpty ? nil : hostKeyAlgorithms,
                               skipVerify: skipVerify,
                               connectTimeout: 8)
        client.connect(toHost: host, port: targetPort) { [weak client] error in
            guard let client else {
                queue.async {
                    completion(.failure(DialerError.transport("SSH 连接已释放")))
                }
                return
            }
            queue.async {
                if let error {
                    completion(.failure(DialerError.transport(error.localizedDescription)))
                } else {
                    completion(.success(SSHProxyStream(client: client, queue: queue)))
                }
            }
        }
    }
}

/// 一条 SSH `direct-tcpip` 通道，对转发层暴露 ProxyStream。
final class SSHProxyStream: ProxyStream, @unchecked Sendable {
    private let client: SSHClient
    private let queue: DispatchQueue

    var onFailure: ((Error) -> Void)? {
        didSet {
            guard let onFailure else {
                client.onFailure = nil
                return
            }
            client.onFailure = { [weak self] error in
                guard let self else { return }
                self.queue.async { onFailure(error) }
            }
        }
    }

    init(client: SSHClient, queue: DispatchQueue) {
        self.client = client
        self.queue = queue
    }

    deinit {
        client.cancel()
    }

    func send(_ data: Data, completion: @escaping (Error?) -> Void) {
        client.send(data) { [queue] error in
            queue.async { completion(error) }
        }
    }

    func receive(maximumLength: Int,
                 completion: @escaping (Data?, Bool, Error?) -> Void) {
        client.receive(withMaximumLength: UInt(maximumLength)) { [queue] data, eof, error in
            queue.async { completion(data, eof, error) }
        }
    }

    func finishSend() {
        client.finishSend()
    }

    func cancel() {
        client.cancel()
    }
}
