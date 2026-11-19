import Foundation

/// BLAKE3 自检：官方 test_vectors.json 的样例（取前 32 字节）+ SS2022 的子密钥向量。
///
/// 输入按官方约定生成：第 i 个字节 = i % 251。
/// 退出码 0 = 全过。
setvbuf(stdout, nil, _IONBF, 0)

let officialKeyMaterialPattern = 251

func pattern(_ n: Int) -> [UInt8] {
    (0..<n).map { UInt8($0 % officialKeyMaterialPattern) }
}

func hex(_ bytes: [UInt8]) -> String {
    bytes.map { String(format: "%02x", $0) }.joined()
}

let officialContext = "BLAKE3 2019-12-27 16:29:52 test vectors context"

/// (输入长度, 官方 hash 前 32 字节, 官方 derive_key 前 32 字节)
let cases: [(Int, String, String)] = [
    (0, "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262", "2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d"),
    (1, "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213", "b3e2e340a117a499c6cf2398a19ee0d29cca2bb7404c73063382693bf66cb06c"),
    (63, "e9bc37a594daad83be9470df7f7b3798297c3d834ce80ba85d6e207627b7db7b", "b6451e30b953c206e34644c6803724e9d2725e0893039cfc49584f991f451af3"),
    (64, "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98", "a5c4a7053fa86b64746d4bb688d06ad1f02a18fce9afd3e818fefaa7126bf73e"),
    (65, "de1e5fa0be70df6d2be8fffd0e99ceaa8eb6e8c93a63f2d8d1c30ecb6b263dee", "51fd05c3c1cfbc8ed67d139ad76f5cf8236cd2acd26627a30c104dfd9d3ff8a8"),
    (1023, "10108970eeda3eb932baac1428c7a2163b0e924c9a9e25b35bba72b28f70bd11", "74a16c1c3d44368a86e1ca6df64be6a2f64cce8f09220787450722d85725dea5"),
    (1024, "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7", "7356cd7720d5b66b6d0697eb3177d9f8d73a4a5c5e968896eb6a689684302706"),
    (1025, "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444", "effaa245f065fbf82ac186839a249707c3bddf6d3fdda22d1b95a3c970379bcb"),
    (2048, "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a", "7b2945cb4fef70885cc5d78a87bf6f6207dd901ff239201351ffac04e1088a23"),
    (3072, "b98cb0ff3623be03326b373de6b9095218513e64f1ee2edd2525c7ad1e5cffd2", "050df97f8c2ead654d9bb3ab8c9178edcd902a32f8495949feadcc1e0480c46b"),
    (4096, "015094013f57a5277b59d8475c0501042c0b642e531b0a1c8f58d2163229e969", "1e0d7f3db8c414c97c6307cbda6cd27ac3b030949da8e23be1a1a924ad2f25b9"),
    (8192, "aae792484c8efe4f19e2ca7d371d8c467ffb10748d8a5a1ae579948f718a2a63", "ad01d7ae4ad059b0d33baa3c01319dcf8088094d0359e5fd45d6aeaa8b2d0c3d"),
]

var failures = 0
func check(_ name: String, _ got: String, _ want: String) {
    if got == want {
        print("PASS \(name)")
    } else {
        failures += 1
        print("FAIL \(name)\n  got  \(got)\n  want \(want)")
    }
}

for (n, wantHash, wantDerive) in cases {
    check("hash(\(n))", hex(Blake3.hash(pattern(n))), wantHash)
    check("derive_key(\(n))", hex(Blake3.deriveKey(context: officialContext,
                                                    material: pattern(n))), wantDerive)
}

/// 官方 test_vectors.json 的 keyed_hash（key = "whats the Elvish word for friend"，
/// 与官方一致；Restls 的记录层 MAC/掩码就是 keyed_hash 模式）。
/// 只取官方输出的前 32 字节（BLAKE3 默认 32 字节输出）。
let officialKeyedKey = Array("whats the Elvish word for friend".utf8)
let keyedCases: [(Int, String)] = [
    (0, "92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26"),
    (1, "6d7878dfff2f485635d39013278ae14f1454b8c0a3a2d34bc1ab38228a80c95b"),
    (63, "bb1eb5d4afa793c1ebdd9fb08def6c36d10096986ae0cfe148cd101170ce37ae"),
    (64, "ba8ced36f327700d213f120b1a207a3b8c04330528586f414d09f2f7d9ccb7e6"),
    (65, "c0a4edefa2d2accb9277c371ac12fcdbb52988a86edc54f0716e1591b4326e72"),
    (1023, "c951ecdf03288d0fcc96ee3413563d8a6d3589547f2c2fb36d9786470f1b9d6e"),
    (1024, "75c46f6f3d9eb4f55ecaaee480db732e6c2105546f1e675003687c31719c7ba4"),
    (1025, "357dc55de0c7e382c900fd6e320acc04146be01db6a8ce7210b7189bd664ea69"),
    (2048, "879cf1fa2ea0e79126cb1063617a05b6ad9d0b696d0d757cf053439f60a99dd1"),
    (4096, "befc660aea2f1718884cd8deb9902811d332f4fc4a38cf7c7300d597a081bfc0"),
    (8192, "dc9637c8845a770b4cbf76b8daec0eebf7dc2eac11498517f08d44c8fc00d58a"),
]

for (n, want) in keyedCases {
    check("keyed_hash(\(n))", hex(Blake3.keyed(key: officialKeyedKey, data: pattern(n))), want)
}

// SS2022：PSK = 0..31，salt = 32..63，context 固定
let psk = Array(0..<32).map { UInt8($0) }
let salt = Array(32..<64).map { UInt8($0) }
check("ss2022 subkey",
      hex(Blake3.deriveKey(context: "shadowsocks 2022 session subkey",
                           material: psk + salt)),
      "374fca03e4dae7f998fd7e59c1edfcc8e3197f4db1c19ca1671be3b66a92ddda")

// SS2022 AES-128：同样的 derive_key，但只取前 16 字节作为 AES-128 密钥
let psk128 = Array(0..<16).map { UInt8($0) }
let salt128 = Array(16..<32).map { UInt8($0) }
check("ss2022 subkey (aes-128, 16B)",
      hex(Array(Blake3.deriveKey(context: "shadowsocks 2022 session subkey",
                                 material: psk128 + salt128).prefix(16))),
      "bc32fb8d5205f7b84f9691dfb9f04ff3")

print(failures == 0 ? "全部通过" : "\(failures) 项失败")
exit(failures == 0 ? 0 : 1)
