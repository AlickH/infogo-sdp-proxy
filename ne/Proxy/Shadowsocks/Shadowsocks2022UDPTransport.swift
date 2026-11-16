import CryptoKit
import Foundation
import Network

/// Shadowsocks 2022（SIP022）的 UDP：
/// [AES-ECB(sessionID|packetID)][AEAD(主头 + 载荷)]
/// 会话子密钥 = BLAKE3 derive_key(PSK + sessionID)，nonce = 明文 separate header[4..16]。
final class Shadowsocks2022UDPTransport: UDPFlowTransport, @unchecked Sendable {
    private static let context = "shadowsocks 2022 session subkey"

    private let connection: NWConnection
    private let queue: DispatchQueue
    private let psk: Data
    private let method: Shadowsocks2022Method
    private let lock = NSLock()
    private let semaphore = DispatchSemaphore(value: 0)
    private var replies: [(Data, String)] = []
    private var closed = false
    private var sessionID = SSRandom.bytes(8)
    private var packetID: UInt64 = 0

    init(server: String, port: UInt16, psk: Data,
         method: Shadowsocks2022Method, queue: DispatchQueue) {
        self.psk = psk
        self.method = method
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
            return DialerError.badConfig("ss2022 UDP 目标地址过长")
        }
        lock.lock()
        let session = sessionID
        var header = session
        var counter = packetID
        packetID &+= 1
        lock.unlock()
        for shift in stride(from: 56, through: 0, by: -8) {
            header.append(UInt8((counter >> UInt64(shift)) & 0xff))
        }
        guard let encryptedHeader = AESECB.encryptBlock(key: psk, block: header) else {
            return DialerError.transport("ss2022 UDP 头加密失败")
        }
        let subkey = Shadowsocks2022Stream.deriveSubkey(psk: psk, salt: session,
                                                        length: method.keyLength)
        let nonce = header.subdata(in: 4..<16)

        var body = Data([0x00])
        ss2022UDPAppendUInt64(&body, UInt64(Date().timeIntervalSince1970))
        body.append(contentsOf: [0x00, 0x00])       // padding length = 0
        body.append(contentsOf: address)
        body.append(payload)
        do {
            let sealed = try method.cipher.seal(key: subkey, nonce: nonce, plaintext: body)
            var packet = encryptedHeader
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
            if error != nil { self.close(); return }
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
        guard packet.count > 16 else { return nil }
        let encryptedHeader = packet.prefix(16)
        let sealed = packet.dropFirst(16)
        guard let header = AESECB.decryptBlock(key: psk, block: Data(encryptedHeader)),
              header.count == 16 else { return nil }
        let serverSession = header.prefix(8)
        let subkey = Shadowsocks2022Stream.deriveSubkey(psk: psk, salt: Data(serverSession),
                                                        length: method.keyLength)
        let nonce = header.subdata(in: 4..<16)
        guard let body = try? method.cipher.open(key: subkey, nonce: nonce,
                                                 sealed: Data(sealed)),
              body.count >= 1 + 8 + 8 + 2 else { return nil }
        let bytes = [UInt8](body)
        guard bytes[0] == 0x01 else { return nil }  // server packet
        var offset = 1 + 8                    // type + timestamp
        let clientSession = Data(bytes[offset..<(offset + 8)])
        guard clientSession == sessionID else { return nil }
        offset += 8
        let paddingLength = Int(bytes[offset]) << 8 | Int(bytes[offset + 1])
        offset += 2 + paddingLength
        guard bytes.count >= offset, let parsed = SOCKS5Address.decode(Data(bytes[offset...])) else {
            return nil
        }
        let address = parsed.host.contains(":") ? "[\(parsed.host)]:\(parsed.port)"
                                                : "\(parsed.host):\(parsed.port)"
        return (parsed.payload, address)
    }
}

private func ss2022UDPAppendUInt64(_ data: inout Data, _ value: UInt64) {
    for shift in stride(from: 56, through: 0, by: -8) {
        data.append(UInt8((value >> UInt64(shift)) & 0xff))
    }
}
