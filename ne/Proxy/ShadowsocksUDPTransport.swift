import CryptoKit
import Foundation
import Network

/// Shadowsocks 经典 AEAD 的 UDP（SIP004）：
/// 每个包 = [salt][AEAD(ATYP+ADDR+PORT+payload)]，nonce 固定 12 字节 0。
final class ShadowsocksUDPTransport: UDPFlowTransport, @unchecked Sendable {
    private let connection: NWConnection
    private let queue: DispatchQueue
    private let method: ShadowsocksMethod
    private let masterKey: Data
    private let lock = NSLock()
    private let semaphore = DispatchSemaphore(value: 0)
    private var replies: [(Data, String)] = []
    private var closed = false

    init(server: String, port: UInt16, password: String,
         method: ShadowsocksMethod, queue: DispatchQueue) {
        self.method = method
        self.masterKey = ShadowsocksStream.masterKey(password: password,
                                                     keyLength: method.keyLength)
        self.queue = queue
        self.connection = NWConnection(
            host: NWEndpoint.Host(server),
            port: NWEndpoint.Port(rawValue: port)!,
            using: .udp)
        connection.start(queue: queue)
        readNext()
    }

    func send(_ payload: Data, host: String, port: UInt16) -> Error? {
        if isClosed { return nil }
        guard let address = SOCKS5Address.encode(host: host, port: port) else {
            return DialerError.badConfig("ss UDP 目标地址过长")
        }
        let salt = SSRandom.bytes(method.keyLength)
        let subkey = ShadowsocksStream.subkey(master: masterKey, salt: salt,
                                              length: method.keyLength)
        let nonce = Data(repeating: 0, count: 12)
        var plain = Data(address)
        plain.append(payload)
        do {
            let sealed = try method.cipher.seal(key: subkey, nonce: nonce, plaintext: plain)
            var packet = salt
            packet.append(sealed)
            connection.send(content: packet, completion: .contentProcessed { [weak self] error in
                if error != nil { self?.close() }
            })
            return nil
        } catch {
            return error
        }
    }

    func receive() -> (payload: Data, address: String)? {
        semaphore.wait()
        lock.lock(); defer { lock.unlock() }
        guard !replies.isEmpty else { return nil }
        return replies.removeFirst()
    }

    func close() {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        lock.unlock()
        connection.cancel()
        semaphore.signal()
    }

    private var isClosed: Bool {
        lock.lock(); defer { lock.unlock() }
        return closed
    }

    private func readNext() {
        if isClosed { return }
        connection.receiveMessage { [weak self] data, _, _, error in
            guard let self else { return }
            if error != nil {
                self.close()
                return
            }
            if let data, let reply = self.decrypt(data) {
                self.lock.lock()
                self.replies.append((reply.payload, reply.address))
                self.lock.unlock()
                self.semaphore.signal()
            }
            self.readNext()
        }
    }

    private func decrypt(_ packet: Data) -> (payload: Data, address: String)? {
        let saltLength = method.keyLength
        guard packet.count > saltLength else { return nil }
        let salt = packet.prefix(saltLength)
        let sealed = packet.dropFirst(saltLength)
        let subkey = ShadowsocksStream.subkey(master: masterKey, salt: Data(salt),
                                              length: method.keyLength)
        let nonce = Data(repeating: 0, count: 12)
        guard let plain = try? method.cipher.open(key: subkey, nonce: nonce,
                                                  sealed: Data(sealed)),
              let parsed = SOCKS5Address.decode(plain) else { return nil }
        let address = parsed.host.contains(":") ? "[\\(parsed.host)]:\\(parsed.port)"
                                                : "\\(parsed.host):\\(parsed.port)"
        return (parsed.payload, address)
    }
}
