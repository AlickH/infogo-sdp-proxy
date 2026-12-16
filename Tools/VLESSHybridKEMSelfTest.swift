import CryptoKit
import Foundation

/// VLESSHybridKEM 回归自检：ML-KEM-768 / X25519 混合密钥交换往返与失败清零。
private var passed = 0
private var failed = 0

private func check(_ condition: Bool, _ message: String) {
    if condition {
        passed += 1
        print("  [PASS] \(message)")
    } else {
        failed += 1
        print("  [FAIL] \(message)")
    }
}

private func testHybridKeyExchange() {
    print("=== 1. Hybrid X25519 + ML-KEM-768 往返 ===")
    var clientShare = [UInt8](repeating: 0, count: VLESS_HYBRID_CLIENT_SHARE_LEN)
    var handle: UnsafeMutableRawPointer?
    clientShare.withUnsafeMutableBufferPointer { buf in
        handle = vless_hybrid_client_keygen(buf.baseAddress, VLESS_HYBRID_CLIENT_SHARE_LEN)
    }
    guard let handle else {
        check(false, "client keygen 返回句柄")
        return
    }
    defer { vless_hybrid_client_free(handle) }
    check(true, "client keygen 成功（share=\(clientShare.count)B）")

    // 服务端：ML-KEM 封装 + X25519 密钥对。
    var serverShare = [UInt8](repeating: 0, count: VLESS_HYBRID_SERVER_SHARE_LEN)
    var mlkemSecret = [UInt8](repeating: 0, count: VLESS_MLKEM768_SECRET_LEN)
    let encapRC: Int32 = clientShare.withUnsafeBufferPointer { share in
        serverShare.withUnsafeMutableBufferPointer { server in
            mlkemSecret.withUnsafeMutableBufferPointer { secret in
                vless_mlkem768_encap(
                    share.baseAddress, VLESS_MLKEM768_PUBLIC_LEN,
                    server.baseAddress, VLESS_MLKEM768_CIPHERTEXT_LEN,
                    secret.baseAddress, VLESS_MLKEM768_SECRET_LEN
                )
            }
        }
    }
    check(encapRC == 0, "server ML-KEM-768 封装成功")

    let serverX25519 = Curve25519.KeyAgreement.PrivateKey()
    let serverX25519Pub = Array(serverX25519.publicKey.rawRepresentation)
    serverShare.replaceSubrange(
        VLESS_MLKEM768_CIPHERTEXT_LEN..<VLESS_HYBRID_SERVER_SHARE_LEN,
        with: serverX25519Pub
    )
    let clientX25519Pub = Array(clientShare[VLESS_MLKEM768_PUBLIC_LEN..<VLESS_HYBRID_CLIENT_SHARE_LEN])
    let expectedX25519: [UInt8] = {
        do {
            let peer = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: Data(clientX25519Pub))
            let shared = try serverX25519.sharedSecretFromKeyAgreement(with: peer)
            return shared.withUnsafeBytes { Array($0) }
        } catch {
            check(false, "测试侧 X25519 协商失败：\(error)")
            return []
        }
    }()
    let expectedShared = mlkemSecret + expectedX25519
    check(expectedShared.count == VLESS_HYBRID_SHARED_LEN, "期望共享密钥为 64B")

    var shared = [UInt8](repeating: 0, count: VLESS_HYBRID_SHARED_LEN)
    let sharedRC: Int32 = shared.withUnsafeMutableBufferPointer { out in
        serverShare.withUnsafeBufferPointer { server in
            vless_hybrid_client_shared(handle, server.baseAddress,
                                       VLESS_HYBRID_SERVER_SHARE_LEN,
                                       out.baseAddress, VLESS_HYBRID_SHARED_LEN)
        }
    }
    check(sharedRC == 0, "client 混合协商成功")
    check(shared == expectedShared, "共享密钥 = ML-KEM ss || X25519 ss")
}

private func testMLKEMRoundTrip() {
    print("=== 2. 独立 ML-KEM-768 密钥封装/解封 ===")
    var publicKey = [UInt8](repeating: 0, count: VLESS_MLKEM768_PUBLIC_LEN)
    var handle: UnsafeMutableRawPointer?
    publicKey.withUnsafeMutableBufferPointer { buf in
        handle = vless_mlkem768_keygen(buf.baseAddress, VLESS_MLKEM768_PUBLIC_LEN)
    }
    guard let handle else {
        check(false, "ML-KEM keygen 返回句柄")
        return
    }
    defer { vless_mlkem768_key_free(handle) }
    check(true, "ML-KEM keygen 成功（public=\(publicKey.count)B）")

    var ciphertext = [UInt8](repeating: 0, count: VLESS_MLKEM768_CIPHERTEXT_LEN)
    var secret = [UInt8](repeating: 0, count: VLESS_MLKEM768_SECRET_LEN)
    let encapRC: Int32 = publicKey.withUnsafeBufferPointer { pub in
        ciphertext.withUnsafeMutableBufferPointer { ct in
            secret.withUnsafeMutableBufferPointer { sec in
                vless_mlkem768_encap(pub.baseAddress, VLESS_MLKEM768_PUBLIC_LEN,
                                     ct.baseAddress, VLESS_MLKEM768_CIPHERTEXT_LEN,
                                     sec.baseAddress, VLESS_MLKEM768_SECRET_LEN)
            }
        }
    }
    check(encapRC == 0, "ML-KEM 封装成功")

    var decapSecret = [UInt8](repeating: 0, count: VLESS_MLKEM768_SECRET_LEN)
    let decapRC: Int32 = ciphertext.withUnsafeBufferPointer { ct in
        decapSecret.withUnsafeMutableBufferPointer { sec in
            vless_mlkem768_decap(handle, ct.baseAddress, VLESS_MLKEM768_CIPHERTEXT_LEN,
                                 sec.baseAddress, VLESS_MLKEM768_SECRET_LEN)
        }
    }
    check(decapRC == 0, "ML-KEM 解封成功")
    check(decapSecret == secret, "ML-KEM 封装/解封共享秘密一致")

    var badSecretOut = [UInt8](repeating: 0xAA, count: VLESS_MLKEM768_SECRET_LEN)
    let nilHandleRC: Int32 = ciphertext.withUnsafeBufferPointer { ct in
        badSecretOut.withUnsafeMutableBufferPointer { sec in
            vless_mlkem768_decap(nil, ct.baseAddress, VLESS_MLKEM768_CIPHERTEXT_LEN,
                                 sec.baseAddress, VLESS_MLKEM768_SECRET_LEN)
        }
    }
    check(nilHandleRC == -1
            && badSecretOut == [UInt8](repeating: 0, count: VLESS_MLKEM768_SECRET_LEN),
          "ML-KEM decap：handle=nil 返回 -1 且清零 secretOut")
}

private func testFailureClearing() {
    print("=== 3. 非法长度与失败清零 ===")
    // client keygen 非法长度。
    var tiny = [UInt8](repeating: 0, count: 8)
    tiny.withUnsafeMutableBufferPointer { buf in
        check(vless_hybrid_client_keygen(buf.baseAddress, 8) == nil,
              "hybrid keygen：shareOutLen 非法返回 nil")
    }
    var pubTiny = [UInt8](repeating: 0, count: 8)
    pubTiny.withUnsafeMutableBufferPointer { buf in
        check(vless_mlkem768_keygen(buf.baseAddress, 8) == nil,
              "ML-KEM keygen：publicKeyOutLen 非法返回 nil")
    }

    var clientShare = [UInt8](repeating: 0, count: VLESS_HYBRID_CLIENT_SHARE_LEN)
    var handle: UnsafeMutableRawPointer?
    clientShare.withUnsafeMutableBufferPointer { buf in
        handle = vless_hybrid_client_keygen(buf.baseAddress, VLESS_HYBRID_CLIENT_SHARE_LEN)
    }
    guard let handle else {
        check(false, "失败用例需要有效 hybrid 句柄")
        return
    }
    defer { vless_hybrid_client_free(handle) }

    // 服务端合法密文 + 全零 X25519 公钥（CryptoKit 拒绝）触发运行期失败。
    var serverShare = [UInt8](repeating: 0, count: VLESS_HYBRID_SERVER_SHARE_LEN)
    var mlkemSecret = [UInt8](repeating: 0, count: VLESS_MLKEM768_SECRET_LEN)
    let encapRC: Int32 = clientShare.withUnsafeBufferPointer { share in
        serverShare.withUnsafeMutableBufferPointer { server in
            mlkemSecret.withUnsafeMutableBufferPointer { sec in
                vless_mlkem768_encap(share.baseAddress, VLESS_MLKEM768_PUBLIC_LEN,
                                     server.baseAddress, VLESS_MLKEM768_CIPHERTEXT_LEN,
                                     sec.baseAddress, VLESS_MLKEM768_SECRET_LEN)
            }
        }
    }
    check(encapRC == 0, "失败用例：ML-KEM 封装准备成功")
    // serverShare[1088..<1120] 保持全零。
    var shared = [UInt8](repeating: 0xAA, count: VLESS_HYBRID_SHARED_LEN)
    let failRC: Int32 = shared.withUnsafeMutableBufferPointer { out in
        serverShare.withUnsafeBufferPointer { server in
            vless_hybrid_client_shared(handle, server.baseAddress,
                                       VLESS_HYBRID_SERVER_SHARE_LEN,
                                       out.baseAddress, VLESS_HYBRID_SHARED_LEN)
        }
    }
    check(failRC == -2 && shared == [UInt8](repeating: 0, count: VLESS_HYBRID_SHARED_LEN),
          "client shared：X25519 协商失败时返回 -2 并清零已写入的 64B 输出")

    // 输入长度非法：返回 -1，输出保持清零。
    var invalidShare = [UInt8](repeating: 0xAA, count: VLESS_HYBRID_SHARED_LEN)
    let shortLenRC: Int32 = invalidShare.withUnsafeMutableBufferPointer { out in
        serverShare.withUnsafeBufferPointer { server in
            vless_hybrid_client_shared(handle, server.baseAddress,
                                       VLESS_HYBRID_SERVER_SHARE_LEN - 1,
                                       out.baseAddress, VLESS_HYBRID_SHARED_LEN)
        }
    }
    check(shortLenRC == -1 && invalidShare == [UInt8](repeating: 0, count: VLESS_HYBRID_SHARED_LEN),
          "client shared：serverShare 长度非法返回 -1 且输出清零")

    var nilHandleShare = [UInt8](repeating: 0xAA, count: VLESS_HYBRID_SHARED_LEN)
    let nilHandleRC: Int32 = nilHandleShare.withUnsafeMutableBufferPointer { out in
        serverShare.withUnsafeBufferPointer { server in
            vless_hybrid_client_shared(nil, server.baseAddress,
                                       VLESS_HYBRID_SERVER_SHARE_LEN,
                                       out.baseAddress, VLESS_HYBRID_SHARED_LEN)
        }
    }
    check(nilHandleRC == -1 && nilHandleShare == [UInt8](repeating: 0, count: VLESS_HYBRID_SHARED_LEN),
          "client shared：句柄为空返回 -1 且输出清零")

    // encap 输入长度非法：两个输出缓冲区都清零。
    var ciphertext = [UInt8](repeating: 0xAA, count: VLESS_MLKEM768_CIPHERTEXT_LEN)
    var secret = [UInt8](repeating: 0xAA, count: VLESS_MLKEM768_SECRET_LEN)
    let invalidPubRC: Int32 = clientShare.withUnsafeBufferPointer { share in
        ciphertext.withUnsafeMutableBufferPointer { ct in
            secret.withUnsafeMutableBufferPointer { sec in
                vless_mlkem768_encap(share.baseAddress, VLESS_MLKEM768_PUBLIC_LEN - 1,
                                     ct.baseAddress, VLESS_MLKEM768_CIPHERTEXT_LEN,
                                     sec.baseAddress, VLESS_MLKEM768_SECRET_LEN)
            }
        }
    }
    check(invalidPubRC == -1
            && ciphertext == [UInt8](repeating: 0, count: VLESS_MLKEM768_CIPHERTEXT_LEN)
            && secret == [UInt8](repeating: 0, count: VLESS_MLKEM768_SECRET_LEN),
          "ML-KEM encap：publicKeyLen 非法返回 -1 且清零密文与共享秘密输出")

    var nilPubCiphertext = [UInt8](repeating: 0xAA, count: VLESS_MLKEM768_CIPHERTEXT_LEN)
    var nilPubSecret = [UInt8](repeating: 0xAA, count: VLESS_MLKEM768_SECRET_LEN)
    let nilPubRC: Int32 = nilPubCiphertext.withUnsafeMutableBufferPointer { ct in
        nilPubSecret.withUnsafeMutableBufferPointer { sec in
            vless_mlkem768_encap(nil, VLESS_MLKEM768_PUBLIC_LEN,
                                 ct.baseAddress, VLESS_MLKEM768_CIPHERTEXT_LEN,
                                 sec.baseAddress, VLESS_MLKEM768_SECRET_LEN)
        }
    }
    check(nilPubRC == -1
            && nilPubCiphertext == [UInt8](repeating: 0, count: VLESS_MLKEM768_CIPHERTEXT_LEN)
            && nilPubSecret == [UInt8](repeating: 0, count: VLESS_MLKEM768_SECRET_LEN),
          "ML-KEM encap：publicKey=nil 返回 -1 且清零输出")

    // decap 非法参数：返回 -1 且已声明长度正确的 secretOut 被清零。
    var decapOut = [UInt8](repeating: 0xAA, count: VLESS_MLKEM768_SECRET_LEN)
    let badDecapRC: Int32 = serverShare.withUnsafeBufferPointer { share in
        decapOut.withUnsafeMutableBufferPointer { out in
            vless_mlkem768_decap(handle, share.baseAddress,
                                 VLESS_MLKEM768_CIPHERTEXT_LEN - 1,
                                 out.baseAddress, VLESS_MLKEM768_SECRET_LEN)
        }
    }
    check(badDecapRC == -1
            && decapOut == [UInt8](repeating: 0, count: VLESS_MLKEM768_SECRET_LEN),
          "ML-KEM decap：ciphertextLen 非法返回 -1 且清零 secretOut")

    var nilCiphertextOut = [UInt8](repeating: 0xAA, count: VLESS_MLKEM768_SECRET_LEN)
    let nilCiphertextRC: Int32 = nilCiphertextOut.withUnsafeMutableBufferPointer { out in
        vless_mlkem768_decap(handle, nil,
                             VLESS_MLKEM768_CIPHERTEXT_LEN,
                             out.baseAddress, VLESS_MLKEM768_SECRET_LEN)
    }
    check(nilCiphertextRC == -1
            && nilCiphertextOut == [UInt8](repeating: 0, count: VLESS_MLKEM768_SECRET_LEN),
          "ML-KEM decap：ciphertext=nil 返回 -1 且清零 secretOut")
}

@main
struct VLESSHybridKEMSelfTest {
    static func main() {
        testHybridKeyExchange()
        testMLKEMRoundTrip()
        testFailureClearing()
        print("\n总计: \(passed) passed, \(failed) failed")
        if failed > 0 { exit(1) }
    }
}
