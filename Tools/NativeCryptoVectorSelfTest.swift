import Foundation

/// NativeCrypto 回归自检：RFC / libsodium 参考向量 + 参数校验与失败清零。
///
/// 向量来源：
///   - HChaCha20：draft-irtf-cfrg-xchacha（并与 libsodium 核对）
///   - ChaCha20 / Poly1305：RFC 8439 §2.4.2 / §2.5.2
///   - HSalsa20 / Salsa20(8/12/20) / XSalsa20-Poly1305 / Poly1305 边界长度：
///     由本机 libsodium 独立实现生成后固化在用例中。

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

private func bytes(hex: String) -> [UInt8] {
    var result: [UInt8] = []
    var index = hex.startIndex
    while index < hex.endIndex {
        let next = hex.index(index, offsetBy: 2)
        guard let value = UInt8(hex[index..<next], radix: 16) else { return [] }
        result.append(value)
        index = next
    }
    return result
}

private func hex(_ bytes: [UInt8]) -> String {
    bytes.map { String(format: "%02x", $0) }.joined()
}

private func hchacha20(key: [UInt8], nonce16: [UInt8]) -> [UInt8] {
    var out = [UInt8](repeating: 0, count: 32)
    key.withUnsafeBufferPointer { k in
        nonce16.withUnsafeBufferPointer { n in
            native_hchacha20(k.baseAddress, n.baseAddress, &out)
        }
    }
    return out
}

private func hsalsa20(key: [UInt8], nonce16: [UInt8]) -> [UInt8] {
    var out = [UInt8](repeating: 0, count: 32)
    key.withUnsafeBufferPointer { k in
        nonce16.withUnsafeBufferPointer { n in
            native_hsalsa20(k.baseAddress, n.baseAddress, &out)
        }
    }
    return out
}

private func chacha20XOR(
    key: [UInt8], nonce12: [UInt8], counter: UInt32,
    input: [UInt8]
) -> [UInt8] {
    var out = [UInt8](repeating: 0, count: input.count)
    key.withUnsafeBufferPointer { k in
        nonce12.withUnsafeBufferPointer { n in
            input.withUnsafeBufferPointer { p in
                native_chacha20_xor(k.baseAddress, n.baseAddress, counter,
                                    p.baseAddress, &out, input.count)
            }
        }
    }
    return out
}

private func salsa20XOR(
    key: [UInt8], nonce8: [UInt8], counter: UInt64, rounds: Int32,
    input: [UInt8]
) -> [UInt8] {
    var out = [UInt8](repeating: 0, count: input.count)
    key.withUnsafeBufferPointer { k in
        nonce8.withUnsafeBufferPointer { n in
            input.withUnsafeBufferPointer { p in
                native_salsa20_xor(k.baseAddress, n.baseAddress, counter, rounds,
                                   p.baseAddress, &out, input.count)
            }
        }
    }
    return out
}

private func poly1305(key: [UInt8], message: [UInt8]) -> [UInt8] {
    var tag = [UInt8](repeating: 0, count: 16)
    key.withUnsafeBufferPointer { k in
        message.withUnsafeBufferPointer { m in
            native_poly1305_mac(k.baseAddress, m.baseAddress, message.count, &tag)
        }
    }
    return tag
}

private func seal(
    key: [UInt8], nonce24: [UInt8],
    plaintext: [UInt8]?, advertisedLength: Int
) -> [UInt8] {
    var out = [UInt8](repeating: 0, count: advertisedLength + 16)
    key.withUnsafeBufferPointer { k in
        nonce24.withUnsafeBufferPointer { n in
            if let plaintext {
                plaintext.withUnsafeBufferPointer { p in
                    native_xsalsa20poly1305_seal(
                        k.baseAddress, n.baseAddress, p.baseAddress,
                        advertisedLength, &out
                    )
                }
            } else {
                native_xsalsa20poly1305_seal(
                    k.baseAddress, n.baseAddress, nil, advertisedLength, &out
                )
            }
        }
    }
    return out
}

private func testReferenceVectors() {
    print("=== 1. RFC / libsodium 参考向量 ===")
    let key = Array(UInt8(0)..<UInt8(32))

    // HChaCha20（draft-irtf-cfrg-xchacha / libsodium crypto_core_hchacha20）
    let hchacha = hchacha20(key: key, nonce16: bytes(hex: "000000090000004a0000000031415927"))
    check(hex(hchacha) == "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc",
          "HChaCha20 RFC 向量一致")

    // HSalsa20（libsodium crypto_core_hsalsa20）
    let hsalsa = hsalsa20(key: key, nonce16: bytes(hex: "000000090000004a0000000031415927"))
    check(hex(hsalsa) == "5d0d6cdafa367060701f5394cee5c80b5f9e3a573409b45592cf2c258680f9ae",
          "HSalsa20 libsodium 向量一致")

    // ChaCha20 RFC 8439 §2.4.2（2 个块）
    let chachaKey = bytes(hex: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
    let chachaNonce = bytes(hex: "000000000000004a00000000")
    let sunscreen = Array("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.".utf8)
    let chachaCT = chacha20XOR(key: chachaKey, nonce12: chachaNonce, counter: 1, input: sunscreen)
    check(hex(chachaCT) == "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab77937365af90bbf74a35be6b40b8eedf2785e42874d",
          "ChaCha20 RFC 8439 §2.4.2 向量一致")

    // Salsa20/8、/12、/20，counter=3，多块（libsodium core/stream 参考）
    let salsaKey = key
    let salsaNonce = bytes(hex: "000000090000004a")
    let salsaPlain = bytes(hex: "54686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f672e2054686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a7920646f672e2054686520717569636b2062726f776e20666f78206a756d7073206f76657220746865206c617a")
    let salsaVectors: [(Int32, String)] = [
        (8, "74d7d5868e8214419931f49a6724f54abca923c03db047c523b9a979f75af4190d15f219b18a36f3b71c6076c608b696520e928843805a8f5a3c3996d70070039e614b5e091dabf46f38e964a38f743e9220f6881584332dd5c3ba3133b40f87da5592f9f4a94cfcd95462c86c138694a401744f613b8d134fc0e91fc1680118"),
        (12, "7f9af1840bd77d2d36e499f9a584ce07560a8f63d0cae092aaf927bedfbce1e1c4e126e0db5d16247e677f97b91546870b0b2713d4218fb48f37e7f1ff393eb59cab314968e4ff1b85f31e3f23cbb12efe500ca8a01d52d82977a08564098c45839cefc689d9e94091207301616ba0a539da640c8325bfdd4536787a5861a198"),
        (20, "434f953a27b57c2be45d0b5421e2015867ea3d1c2059d1a4c262b9135cb53c534f0115a3292181ea2915bd886b7d6bd4853bb7917544c6a5207a3e50540709e40e743fe3e1730ba786c02b3dbcbbf0a03f53363e9f462d868c997a4e179b212b41bb86b33adbf417f988455c42d4fd877593df0bb2f5259d25b509c3501dfd30"),
    ]
    for (rounds, expected) in salsaVectors {
        let ct = salsa20XOR(key: salsaKey, nonce8: salsaNonce, counter: 3, rounds: rounds,
                            input: salsaPlain)
        check(hex(ct) == expected, "Salsa20/\(rounds) libsodium 向量一致（counter=3，多块）")
    }

    // Poly1305 RFC 8439 §2.5.2
    let polyKey = bytes(hex: "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
    let polyMsg = Array("Cryptographic Forum Research Group".utf8)
    check(hex(poly1305(key: polyKey, message: polyMsg)) == "a8061dc1305136c6c22b8baf0c0127a9",
          "Poly1305 RFC 8439 §2.5.2 向量一致")

    // Poly1305 边界长度（libsodium crypto_onetimeauth）
    let boundaryKey = key
    let boundaryMsg = Array(UInt8(0)..<UInt8(64))
    let polyVectors: [(Int, String)] = [
        (0, "101112131415161718191a1b1c1d1e1f"),
        (1, "1f11131517191b1d1f21232527292b2d"),
        (15, "5305236ca07fc93d9ca416b23664fa50"),
        (16, "a2291a363def0b53845fa4126a6ad364"),
        (17, "f735c97f7308fd79222447fe76a96872"),
        (31, "7c57daa799d3d38243034a4af1f6ed2b"),
        (32, "e4a30dc29abba238e086b49b2916f440"),
        (33, "45b320cbeff5d7b485f3487c4d74dadd"),
        (64, "ec478e3080abb4e797340d66c9cbc65a"),
    ]
    for (length, expected) in polyVectors {
        check(hex(poly1305(key: boundaryKey, message: Array(boundaryMsg[0..<length]))) == expected,
              "Poly1305 长度 \(length) 边界向量一致")
    }

    // XSalsa20-Poly1305（libsodium crypto_secretbox_easy）
    let boxKey = key
    let boxNonce = bytes(hex: "000000090000004a00000000314159270000000000000000")
    let boxPlain = Array("hello tailscale disco and zerotier".utf8)
    let sealed = seal(key: boxKey, nonce24: boxNonce, plaintext: boxPlain,
                      advertisedLength: boxPlain.count)
    check(hex(sealed) == "53a83d04adb29d7833b52cb6369c7e16c4add6abccc3cbb2c3bbf95386728f0146f495756a92157f644111c29163ad09e37d",
          "XSalsa20-Poly1305 libsodium 向量一致")
    let emptySealed = seal(key: boxKey, nonce24: boxNonce, plaintext: nil,
                           advertisedLength: 0)
    check(hex(emptySealed) == "7b9d3557c5c974b7c7057625bece9334",
          "XSalsa20-Poly1305 空消息（plaintext=nil, len=0）与 libsodium 一致")

    var opened = [UInt8](repeating: 0, count: boxPlain.count)
    let openedOK: Int32 = boxKey.withUnsafeBufferPointer { k in
        boxNonce.withUnsafeBufferPointer { n in
            sealed.withUnsafeBufferPointer { s in
                native_xsalsa20poly1305_open(
                    k.baseAddress, n.baseAddress, s.baseAddress,
                    sealed.count, &opened
                )
            }
        }
    }
    check(openedOK == 1 && opened == boxPlain, "XSalsa20-Poly1305 open 还原明文")
}

private func testRoundTripsAndAliasing() {
    print("=== 2. 多块往返与原地加密 ===")
    let key = Array(UInt8(0)..<UInt8(32))
    let nonce12 = bytes(hex: "000102030405060708090a0b")
    let nonce8 = bytes(hex: "0102030405060708")
    let message = (0..<130).map { UInt8(truncatingIfNeeded: ($0 * 53 + 11) & 0xFF) }

    // ChaCha20 多块（2 块 + 2B）就地往返。
    let ct = chacha20XOR(key: key, nonce12: nonce12, counter: 7, input: message)
    let chachaBack = chacha20XOR(key: key, nonce12: nonce12, counter: 7, input: ct)
    check(chachaBack == message && ct != message, "ChaCha20 多块加解密往返一致")
    var inPlace = message
    let messageCount = message.count
    key.withUnsafeBufferPointer { k in
        nonce12.withUnsafeBufferPointer { n in
            inPlace.withUnsafeMutableBufferPointer { p in
                native_chacha20_xor(k.baseAddress, n.baseAddress, 7,
                                    p.baseAddress, p.baseAddress, messageCount)
            }
        }
    }
    check(inPlace == ct, "ChaCha20 inBuf == outBuf 原地加密与分离缓冲一致")

    for rounds: Int32 in [8, 12, 20] {
        let sct = salsa20XOR(key: key, nonce8: nonce8, counter: 5, rounds: rounds,
                             input: message)
        let sback = salsa20XOR(key: key, nonce8: nonce8, counter: 5, rounds: rounds,
                               input: sct)
        check(sback == message && sct != message, "Salsa20/\(rounds) 多块加解密往返一致")
        var salsaInPlace = message
        key.withUnsafeBufferPointer { k in
            nonce8.withUnsafeBufferPointer { n in
                salsaInPlace.withUnsafeMutableBufferPointer { p in
                    native_salsa20_xor(k.baseAddress, n.baseAddress, 5, rounds,
                                       p.baseAddress, p.baseAddress, messageCount)
                }
            }
        }
        check(salsaInPlace == sct, "Salsa20/\(rounds) inBuf == outBuf 与分离缓冲一致")
    }
}

private func testInvalidInputs() {
    print("=== 3. 非法参数与失败清零 ===")
    let key = Array(UInt8(0)..<UInt8(32))
    let nonce8 = bytes(hex: "0102030405060708")
    let input = (0..<80).map { UInt8($0) }

    for rounds: Int32 in [-12, 0, 1, 4, 7, 10, 16, 21, 32] {
        var out = [UInt8](repeating: 0xA5, count: input.count)
        key.withUnsafeBufferPointer { k in
            nonce8.withUnsafeBufferPointer { n in
                input.withUnsafeBufferPointer { p in
                    native_salsa20_xor(k.baseAddress, n.baseAddress, 0, rounds,
                                       p.baseAddress, &out, input.count)
                }
            }
        }
        check(out == [UInt8](repeating: 0xA5, count: input.count),
              "Salsa20 非法 rounds=\(rounds) 不写入输出")
    }
    var inPlace = input
    let inputCount = input.count
    key.withUnsafeBufferPointer { k in
        nonce8.withUnsafeBufferPointer { n in
            inPlace.withUnsafeMutableBufferPointer { p in
                native_salsa20_xor(k.baseAddress, n.baseAddress, 0, 10,
                                   p.baseAddress, p.baseAddress, inputCount)
            }
        }
    }
    check(inPlace == input, "Salsa20 非法 rounds 原地调用不修改缓冲")

    // len > 0 && plaintext == nil：拒绝并清零输出（len + 16）。
    let nonce24 = bytes(hex: "000000090000004a00000000314159270000000000000000")
    let outLen = 32 + 16
    var rejected = [UInt8](repeating: 0x5A, count: outLen)
    key.withUnsafeBufferPointer { k in
        nonce24.withUnsafeBufferPointer { n in
            native_xsalsa20poly1305_seal(k.baseAddress, n.baseAddress, nil, 32, &rejected)
        }
    }
    check(rejected == [UInt8](repeating: 0, count: outLen),
          "seal：len>0 且 plaintext=nil 被拒绝并清零输出")

    var keyless = [UInt8](repeating: 0x5A, count: outLen)
    let plain = (0..<32).map { UInt8($0) }
    nonce24.withUnsafeBufferPointer { n in
        plain.withUnsafeBufferPointer { p in
            native_xsalsa20poly1305_seal(nil, n.baseAddress, p.baseAddress, 32, &keyless)
        }
    }
    check(keyless == [UInt8](repeating: 0, count: outLen),
          "seal：key=nil 失败时清零输出")

    var nonceless = [UInt8](repeating: 0x5A, count: outLen)
    key.withUnsafeBufferPointer { k in
        plain.withUnsafeBufferPointer { p in
            native_xsalsa20poly1305_seal(k.baseAddress, nil, p.baseAddress, 32, &nonceless)
        }
    }
    check(nonceless == [UInt8](repeating: 0, count: outLen),
          "seal：nonce=nil 失败时清零输出")

    // len 接近 Int.max：len + 16 不得溢出 trap，输出缓冲保持不变。
    var hugeLenOut = [UInt8](repeating: 0x5A, count: outLen)
    key.withUnsafeBufferPointer { k in
        nonce24.withUnsafeBufferPointer { n in
            native_xsalsa20poly1305_seal(k.baseAddress, n.baseAddress, nil, Int.max, &hugeLenOut)
        }
    }
    check(hugeLenOut == [UInt8](repeating: 0x5A, count: outLen),
          "seal：len=Int.max 被上限拦截且不溢出")

    // Poly1305：len>0 且 msg=nil 失败清零 tag；len=0 且 msg=nil 仍是合法空消息。
    var nilMsgTag = [UInt8](repeating: 0xA5, count: 16)
    key.withUnsafeBufferPointer { k in
        native_poly1305_mac(k.baseAddress, nil, 3, &nilMsgTag)
    }
    check(nilMsgTag == [UInt8](repeating: 0, count: 16),
          "poly1305：len>0 且 msg=nil 时清零输出 tag")
    var emptyMsgTag = [UInt8](repeating: 0xA5, count: 16)
    key.withUnsafeBufferPointer { k in
        native_poly1305_mac(k.baseAddress, nil, 0, &emptyMsgTag)
    }
    check(hex(emptyMsgTag) == "101112131415161718191a1b1c1d1e1f",
          "poly1305：len=0 且 msg=nil 与空消息向量一致")

    // len=0 且 plaintext=nil 是合法空消息，已在上方向量与 libsodium 核对。
    var zeroLen = [UInt8](repeating: 0x5A, count: 16)
    key.withUnsafeBufferPointer { k in
        nonce24.withUnsafeBufferPointer { n in
            native_xsalsa20poly1305_seal(k.baseAddress, n.baseAddress, nil, 0, &zeroLen)
        }
    }
    check(hex(zeroLen) == "7b9d3557c5c974b7c7057625bece9334",
          "seal：len=0 且 plaintext=nil 合法并生成空消息 tag")
}

@main
struct NativeCryptoVectorSelfTest {
    static func main() {
        testReferenceVectors()
        testRoundTripsAndAliasing()
        testInvalidInputs()
        print("\n总计: \(passed) passed, \(failed) failed")
        if failed > 0 { exit(1) }
    }
}
