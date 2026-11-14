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
