import CommonCrypto
import Foundation

/// AES 单块 ECB 加密（VMess 的 authID、SS2022 的 EIH 都只用这一个操作）。
enum AESECB {
    static func encryptBlock(key: Data, block: Data) -> Data? {
        crypt(operation: kCCEncrypt, key: key, block: block)
    }

    static func decryptBlock(key: Data, block: Data) -> Data? {
        crypt(operation: kCCDecrypt, key: key, block: block)
    }

    private static func crypt(operation: Int, key: Data, block: Data) -> Data? {
        guard block.count == 16, key.count == 16 || key.count == 24 || key.count == 32 else {
            return nil
        }
        var out = Data(count: 16)
        let outCount = out.count
        var moved = 0
        let status = out.withUnsafeMutableBytes { outPtr in
            block.withUnsafeBytes { inPtr in
                key.withUnsafeBytes { keyPtr in
                    CCCrypt(CCOperation(operation),
                            CCAlgorithm(kCCAlgorithmAES),
                            CCOptions(kCCOptionECBMode),
                            keyPtr.baseAddress, key.count, nil,
                            inPtr.baseAddress, block.count,
                            outPtr.baseAddress, outCount,
                            &moved)
                }
            }
        }
        return status == kCCSuccess ? out : nil
    }
}

/// 持久化 AES-ECB 句柄（用于 SS2022 UDP 等每包加解密 16B 包头的场景），
/// 消除每次 `CCCrypt` 重建 key schedule 与堆分配。
final class AESECBCipher: @unchecked Sendable {
    private let lock = NSLock()
    private var encRef: CCCryptorRef?
    private var decRef: CCCryptorRef?

    init?(key: Data) {
        guard key.count == 16 || key.count == 24 || key.count == 32 else { return nil }
        var eRef: CCCryptorRef?
        var dRef: CCCryptorRef?
        let eStatus = key.withUnsafeBytes { kPtr in
            CCCryptorCreate(CCOperation(kCCEncrypt),
                            CCAlgorithm(kCCAlgorithmAES),
                            CCOptions(kCCOptionECBMode),
                            kPtr.baseAddress, key.count, nil,
                            &eRef)
        }
        let dStatus = key.withUnsafeBytes { kPtr in
            CCCryptorCreate(CCOperation(kCCDecrypt),
                            CCAlgorithm(kCCAlgorithmAES),
                            CCOptions(kCCOptionECBMode),
                            kPtr.baseAddress, key.count, nil,
                            &dRef)
        }
        guard eStatus == kCCSuccess, dStatus == kCCSuccess else {
            if let e = eRef { CCCryptorRelease(e) }
            if let d = dRef { CCCryptorRelease(d) }
            return nil
        }
        self.encRef = eRef
        self.decRef = dRef
    }

    deinit {
        if let e = encRef { CCCryptorRelease(e) }
        if let d = decRef { CCCryptorRelease(d) }
    }

    func encryptBlock(_ input: UnsafeRawPointer, into output: UnsafeMutableRawPointer) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard let ref = encRef else { return false }
        var moved = 0
        return CCCryptorUpdate(ref, input, 16, output, 16, &moved) == kCCSuccess && moved == 16
    }

    func decryptBlock(_ input: UnsafeRawPointer, into output: UnsafeMutableRawPointer) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard let ref = decRef else { return false }
        var moved = 0
        return CCCryptorUpdate(ref, input, 16, output, 16, &moved) == kCCSuccess && moved == 16
    }
}
