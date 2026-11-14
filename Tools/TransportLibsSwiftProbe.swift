import Foundation
import SDPTransport

let tcp2 = ngtcp2_version(0)!
let http3 = nghttp3_version(0)!
let http2 = nghttp2_version(0)!
print("ngtcp2  \(String(cString: tcp2.pointee.version_str))")
print("nghttp3 \(String(cString: http3.pointee.version_str))")
print("nghttp2 \(String(cString: http2.pointee.version_str))")
print("BoringSSL EVP_sha256 \(EVP_sha256() != nil ? "ok" : "nil")")
