import CryptoKit
import Foundation

/// VLESS Encryption (VL-1) 的纯 Swift ML-KEM-768 / X25519 混合密钥交换实现。
///
/// 替代原 `VLESSHybridKEM.mm`（BoringSSL C++ 桥接），直接使用 macOS 26+
/// CryptoKit 原生 `MLKEM768` 与 `Curve25519.KeyAgreement`：
///   - client share = ML-KEM-768 公钥(1184) || X25519 公钥(32)   = 1216
///   - server share = ML-KEM-768 密文(1088) || X25519 公钥(32)   = 1120
///   - shared       = ML-KEM ss(32) || X25519 ss(32)             = 64

let VLESS_HYBRID_CLIENT_SHARE_LEN = 1216
let VLESS_HYBRID_SERVER_SHARE_LEN = 1120
let VLESS_HYBRID_SHARED_LEN = 64
let VLESS_MLKEM768_PUBLIC_LEN = 1184
let VLESS_MLKEM768_CIPHERTEXT_LEN = 1088
let VLESS_MLKEM768_SECRET_LEN = 32

private final class VLESSHybridClientBox {
    let mlkemPrivate: MLKEM768.PrivateKey
    let x25519Private: Curve25519.KeyAgreement.PrivateKey

    init() throws {
        self.mlkemPrivate = try MLKEM768.PrivateKey()
        self.x25519Private = Curve25519.KeyAgreement.PrivateKey()
    }
}

private final class VLESSMLKEM768Box {
    let privateKey: MLKEM768.PrivateKey

    init() throws {
        self.privateKey = try MLKEM768.PrivateKey()
    }
}

func vless_hybrid_client_keygen(
    _ shareOut: UnsafeMutablePointer<UInt8>?,
    _ shareOutLen: Int
) -> UnsafeMutableRawPointer? {
    guard let shareOut, shareOutLen == VLESS_HYBRID_CLIENT_SHARE_LEN else {
        return nil
    }
    guard let box = try? VLESSHybridClientBox() else {
        return nil
    }
    let mlkemPub = box.mlkemPrivate.publicKey.rawRepresentation
    let x25519Pub = box.x25519Private.publicKey.rawRepresentation
    guard mlkemPub.count == VLESS_MLKEM768_PUBLIC_LEN, x25519Pub.count == 32 else {
        return nil
    }
    mlkemPub.copyBytes(to: shareOut, count: VLESS_MLKEM768_PUBLIC_LEN)
    x25519Pub.copyBytes(to: shareOut.advanced(by: VLESS_MLKEM768_PUBLIC_LEN), count: 32)
    return Unmanaged.passRetained(box).toOpaque()
}

func vless_hybrid_client_shared(
    _ handle: UnsafeMutableRawPointer?,
    _ serverShare: UnsafePointer<UInt8>?,
    _ serverShareLen: Int,
    _ sharedOut: UnsafeMutablePointer<UInt8>?,
    _ sharedOutLen: Int
) -> Int32 {
    guard let sharedOut, sharedOutLen == VLESS_HYBRID_SHARED_LEN else {
        return -1
    }
    memset(sharedOut, 0, VLESS_HYBRID_SHARED_LEN)
    guard let handle, let serverShare,
          serverShareLen == VLESS_HYBRID_SERVER_SHARE_LEN else {
        return -1
    }
    let box = Unmanaged<VLESSHybridClientBox>.fromOpaque(handle).takeUnretainedValue()
    let ciphertext = Data(bytes: serverShare, count: VLESS_MLKEM768_CIPHERTEXT_LEN)
    let peerX25519Data = Data(
        bytes: serverShare.advanced(by: VLESS_MLKEM768_CIPHERTEXT_LEN),
        count: 32
    )
    do {
        let mlkemSS = try box.mlkemPrivate.decapsulate(ciphertext)
        let peerX25519 = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerX25519Data)
        let x25519SS = try box.x25519Private.sharedSecretFromKeyAgreement(with: peerX25519)
        let ok = mlkemSS.withUnsafeBytes { mlkemRaw -> Bool in
            x25519SS.withUnsafeBytes { x25519Raw -> Bool in
                guard mlkemRaw.count == 32, x25519Raw.count == 32,
                      let mlkemBase = mlkemRaw.baseAddress,
                      let x25519Base = x25519Raw.baseAddress else {
                    return false
                }
                _ = memcpy(sharedOut, mlkemBase, 32)
                _ = memcpy(sharedOut.advanced(by: 32), x25519Base, 32)
                return true
            }
        }
        guard ok else {
            memset(sharedOut, 0, VLESS_HYBRID_SHARED_LEN)
            return -2
        }
        return 0
    } catch {
        memset(sharedOut, 0, VLESS_HYBRID_SHARED_LEN)
        return -2
    }
}

func vless_hybrid_client_free(_ handle: UnsafeMutableRawPointer?) {
    guard let handle else { return }
    Unmanaged<VLESSHybridClientBox>.fromOpaque(handle).release()
}

func vless_mlkem768_encap(
    _ publicKey: UnsafePointer<UInt8>?,
    _ publicKeyLen: Int,
    _ ciphertextOut: UnsafeMutablePointer<UInt8>?,
    _ ciphertextLen: Int,
    _ secretOut: UnsafeMutablePointer<UInt8>?,
    _ secretLen: Int
) -> Int32 {
    if let ciphertextOut, ciphertextLen == VLESS_MLKEM768_CIPHERTEXT_LEN {
        memset(ciphertextOut, 0, VLESS_MLKEM768_CIPHERTEXT_LEN)
    }
    if let secretOut, secretLen == VLESS_MLKEM768_SECRET_LEN {
        memset(secretOut, 0, VLESS_MLKEM768_SECRET_LEN)
    }
    guard let publicKey, let ciphertextOut, let secretOut,
          publicKeyLen == VLESS_MLKEM768_PUBLIC_LEN,
          ciphertextLen == VLESS_MLKEM768_CIPHERTEXT_LEN,
          secretLen == VLESS_MLKEM768_SECRET_LEN
    else {
        return -1
    }
    do {
        let pubData = Data(bytes: publicKey, count: publicKeyLen)
        let parsed = try MLKEM768.PublicKey(rawRepresentation: pubData)
        let result = try parsed.encapsulate()
        let ok = result.sharedSecret.withUnsafeBytes { raw -> Bool in
            guard result.encapsulated.count == VLESS_MLKEM768_CIPHERTEXT_LEN,
                  raw.count == VLESS_MLKEM768_SECRET_LEN,
                  let base = raw.baseAddress else {
                return false
            }
            result.encapsulated.copyBytes(to: ciphertextOut, count: VLESS_MLKEM768_CIPHERTEXT_LEN)
            _ = memcpy(secretOut, base, VLESS_MLKEM768_SECRET_LEN)
            return true
        }
        guard ok else {
            memset(ciphertextOut, 0, VLESS_MLKEM768_CIPHERTEXT_LEN)
            memset(secretOut, 0, VLESS_MLKEM768_SECRET_LEN)
            return -2
        }
        return 0
    } catch {
        memset(ciphertextOut, 0, VLESS_MLKEM768_CIPHERTEXT_LEN)
        memset(secretOut, 0, VLESS_MLKEM768_SECRET_LEN)
        return -2
    }
}

func vless_mlkem768_keygen(
    _ publicKeyOut: UnsafeMutablePointer<UInt8>?,
    _ publicKeyOutLen: Int
) -> UnsafeMutableRawPointer? {
    guard let publicKeyOut, publicKeyOutLen == VLESS_MLKEM768_PUBLIC_LEN else {
        return nil
    }
    guard let box = try? VLESSMLKEM768Box() else {
        return nil
    }
    let pub = box.privateKey.publicKey.rawRepresentation
    guard pub.count == VLESS_MLKEM768_PUBLIC_LEN else {
        return nil
    }
    pub.copyBytes(to: publicKeyOut, count: VLESS_MLKEM768_PUBLIC_LEN)
    return Unmanaged.passRetained(box).toOpaque()
}

func vless_mlkem768_decap(
    _ handle: UnsafeMutableRawPointer?,
    _ ciphertext: UnsafePointer<UInt8>?,
    _ ciphertextLen: Int,
    _ secretOut: UnsafeMutablePointer<UInt8>?,
    _ secretLen: Int
) -> Int32 {
    if let secretOut, secretLen == VLESS_MLKEM768_SECRET_LEN {
        memset(secretOut, 0, VLESS_MLKEM768_SECRET_LEN)
    }
    guard let handle, let ciphertext, let secretOut,
          ciphertextLen == VLESS_MLKEM768_CIPHERTEXT_LEN,
          secretLen == VLESS_MLKEM768_SECRET_LEN
    else {
        return -1
    }
    let box = Unmanaged<VLESSMLKEM768Box>.fromOpaque(handle).takeUnretainedValue()
    do {
        let ctData = Data(bytes: ciphertext, count: ciphertextLen)
        let ss = try box.privateKey.decapsulate(ctData)
        var ok = true
        ss.withUnsafeBytes { raw in
            if raw.count == VLESS_MLKEM768_SECRET_LEN, let base = raw.baseAddress {
                memcpy(secretOut, base, VLESS_MLKEM768_SECRET_LEN)
            } else {
                ok = false
            }
        }
        if !ok {
            memset(secretOut, 0, VLESS_MLKEM768_SECRET_LEN)
            return -2
        }
        return 0
    } catch {
        memset(secretOut, 0, VLESS_MLKEM768_SECRET_LEN)
        return -2
    }
}

func vless_mlkem768_key_free(_ handle: UnsafeMutableRawPointer?) {
    guard let handle else { return }
    Unmanaged<VLESSMLKEM768Box>.fromOpaque(handle).release()
}
