# SwiftQUIC（阶段 1 + 阶段 2 + 原生拨号器接入）

用 **BoringSSL 做 TLS 1.3 握手与加密原语 + Swift 自己实现 QUIC v1 传输层**，
替代 ngtcp2。阶段 1 完成 1-RTT 握手 + 双向流；阶段 2 完成 DATAGRAM →
拥塞控制（Brutal）→ 0-RTT → Key Update → 连接迁移。阶段 3 把 TUIC v5、
Hysteria2、Hysteria v1 与 ShadowQuic 切到本栈：

- TUIC：`quic-stack=swift`（默认）/ `network`（Network.framework 的 QUIC）；
- Hysteria2 / Hysteria v1：只使用 SwiftQUIC；`HysteriaQUICC.mm` 只剩包连接层
  obfs，ngtcp2 路径已删除；
- ShadowQuic：QUIC 传输 + 自写 JLS。

ShadowQuic 也已切到本栈：QUIC 传输用 SwiftQUICConnection，JLS 用自写的
TLS 1.3 握手提供者（`QUICJLSHandshakeProvider`），不再有 ngtcp2 调用。
MASQUE 同样已切到本栈，并补齐了 HTTP/3 客户端（`QUICH3.swift`）与
`network: h2` 的 HTTP/2 客户端（`HTTP2Client.swift`），MASQUE 相关代码里
不再有 ngtcp2 / nghttp3 / nghttp2 调用。Hysteria2 与 Hysteria v1 也都已
切到本栈，`ne/Proxy` 里 `ngtcp2_` 引用清零。

## 目录

```
ne/Proxy/SwiftQUIC/
  QUICVarint.swift            varint、读写游标、区间集合
  QUICCrypto.swift            HKDF-Expand-Label、Initial 密钥、AEAD、头保护
  QUICCongestionControl.swift NewReno / CUBIC / BBR / Brutal 可插拔拥塞控制 + pacing
  QUICSessionCache.swift      TLS session ticket + transport params 缓存
  QUICPacket.swift            长/短包头、包号编解码、头保护、AEAD 保护
  QUICFrames.swift            QUIC v1 帧编解码
  QUICTransportParameters.swift  transport parameters 编解码与校验
  QUICTLSBridge.h/.mm         BoringSSL SSL_set_quic_method 桥 + 原语
  QUICHandshake.swift         可插拔握手协议 + BoringSSL 默认提供者
  QUICJLSHandshake.swift      ShadowQuic JLS：自写 TLS 1.3 客户端（QUIC 形态）
  QUICPlaintextHandshake.swift EasyTier quic:// 的明文握手（裸 transport params）
  QUICPlaintextServer.swift   plaintext QUIC 服务端：单 UDP 端口按 DCID 解复用
  QUICConnection.swift        UDP 传输、状态机、ACK、丢包恢复、流控、qlog、服务端模式
  QUICDatagram.swift          RFC 9221 DATAGRAM 端点（与流分离）
  QUICStream.swift            ProxyStream 兼容的双向流句柄
  QUICHuffman.swift           HPACK/QPACK 共用的 Huffman 解码 + 前缀整数
  QUICH3QPACK.swift           QPACK 静态表 + literal 编解码
  QUICH3.swift                HTTP/3：控制流、SETTINGS、请求流、DATAGRAM
Tools/SwiftQUICSelfTest.swift 自检客户端
Tools/SwiftQUICEchoServer/    aioquic 回显服务端（流 + DATAGRAM）+ UDP 丢包代理
scripts/run-swift-quic-selftest.sh
```

`ne/bridge.h` 只新增了一行 `#import "Proxy/SwiftQUIC/QUICTLSBridge.h"`，
让 Swift 目标能调用桥接函数。桥接头本身不包含任何 `<openssl/*.h>`，
BoringSSL 类型全部留在 `.mm` 内，避免污染现有 Swift/C 代码。

## 握手提供者（QUICHandshakeProvider）

连接层不直接持有 BoringSSL 的 `SSL`，只依赖 `QUICHandshakeProvider`
（`QUICHandshake.swift`）：提供者产出/消费 CRYPTO 字节，按加密级别交回
traffic secret、对端 transport parameters、ALPN 和证书信息。默认实现
`QUICBoringSSLHandshakeProvider` 就是原来的 BoringSSL 路径；配置
`Configuration.handshakeProvider` 可整体替换 TLS 状态机。

### BoringSSL 提供者（QUIC 回调）

`QUICTLSBridge.mm` 用 `SSL_set_quic_method` 注册 BoringSSL 的
`SSL_QUIC_METHOD`：

| 回调 | 本实现 |
| --- | --- |
| `set_read_secret` / `set_write_secret` | 把 traffic secret 与 cipher id 交给 Swift；Swift 用 HKDF 派生 `quic key` / `quic iv` / `quic hp` |
| `add_handshake_data` | 按加密级别追加到 CRYPTO 发送缓冲 |
| `flush_flight` | 标记当前 flight 结束（Swift 在每次 TLS 调用返回后统一发包） |
| `send_alert` | 记录并打日志 |

数据流：

1. 客户端随机生成 SCID / 初始 DCID，按 RFC 9001 §5.2 自己派生 Initial
   读写密钥（不能等 TLS）。
2. `SSL_set_quic_transport_params` 写入本端参数（`initial_source_connection_id`
   等于 SCID），`SSL_do_handshake` 产出 ClientHello。
3. ClientHello 按 900 字节切成 CRYPTO 帧，分装 Initial 包，每个数据报补齐
   到 1200 字节。
4. 收到服务端 Initial 后去头保护、解密、把 CRYPTO 喂给
   `SSL_provide_quic_data` 再驱动 `SSL_do_handshake`；BoringSSL 在回调里
   安装 Handshake 密钥。
5. 收到服务端 Handshake flight 后生成客户端 Finished，安装 1-RTT 密钥，
   握手完成。
6. 校验服务端 transport parameters 后进入 connected；收到 `HANDSHAKE_DONE`
   丢弃 Handshake 密钥。

transport parameters 校验（客户端侧）：

- 必须存在 `original_destination_connection_id`，且等于第一次 Initial 的 DCID；
- `initial_source_connection_id` 必须等于服务端第一个 Initial 的 SCID；
- 有 Retry 时 `retry_source_connection_id` 必须等于 Retry 的 SCID；
- `max_udp_payload_size >= 1200`、`ack_delay_exponent <= 20`、
  `max_ack_delay < 2^14`、`active_connection_id_limit >= 2`、CID 长度 <= 20；
- 重复参数按协议错误处理，未知参数忽略。

证书校验走 `SSL_CTX_set_custom_verify`：把 BoringSSL 的整条证书链转成
`SecCertificate`，用 `SecPolicyCreateSSL` + `SecTrustEvaluateWithError` 校验。
`insecure: true` 时跳过（自检用自签证书）。客户端认证通过
`Configuration.clientCertificateChainDER` / `clientPrivateKeyDER` 装载
（`SSL_CTX_use_certificate` / `SSL_CTX_use_PrivateKey`）；非空的
`pinnedServerPublicKeyDER` 会在握手完成后比对 leaf 证书的 SPKI（DER），
不一致按握手失败处理。

### JLS 提供者（ShadowQuic）

`QUICJLSHandshakeProvider`（`QUICJLSHandshake.swift`）不经过 BoringSSL 的
`SSL` 状态机，因为 JLS 必须替换 ClientHello.random，而 BoringSSL 不暴露
注入点。它按 TLS 1.3 自己构造 ClientHello、做 X25519 + HKDF 密钥调度、
校验 EncryptedExtensions/Certificate/CertificateVerify/Finished，并把
traffic secret 按 QUIC 的 0/2/3 级别交回连接层。与 `metacubex/jls-tls`
的 `pkg/jls` 对齐：

```
authData = ClientHello（含 4 字节握手头）random 32B 清零
nonce    = SHA256(username || authData)
key      = SHA256(password || authData)
seed     = 原始 random 的前 16 字节
random   = AES-256-GCM-Seal(key, nonce(32B), seed(16B))
```

ServerHello.random 用同一算法反向解密，成功即 JLS 认证通过；通过后与 Go
客户端一致跳过伪装证书链校验，但 CertificateVerify 仍用 BoringSSL 的
X509/EVP 校验。JLS 未通过时退回普通证书链校验（BoringSSL X509 解析 →
系统 SecTrust）。只支持 `TLS_AES_128_GCM_SHA256` + X25519；1-RTT 与
PSK 会话恢复/0-RTT 都已实现，HelloRetryRequest 与客户端证书仍明确报错。

## plaintext QUIC（EasyTier `quic://`）

官方 EasyTier v2.6.4 的 `quic://` 传输用 `quinn-plaintext 0.3.0`，不是 RFC 9001
的 TLS QUIC：没有 ALPN，CRYPTO 帧里是裸 transport parameters，载荷不加密，
包尾 8 字节是 SeaHash(header+payload) 完整性 tag，且不做头保护。`SwiftQUIC`
用 `Configuration.plaintext = true` 打开这条模式；默认（TLS）路径不受影响。

```swift
var config = SwiftQUICConnection.Configuration(alpn: [])
config.plaintext = true
let connection = SwiftQUICConnection(host: "127.0.0.1", port: 21250,
                                     configuration: config)
```

- **握手**：`QUICPlaintextHandshakeProvider`。客户端在 Initial CRYPTO
  （level 0）写本端 TP；服务端收到客户端 TP 后，在 Handshake CRYPTO（level 2）
  写本端 TP；双方解析到对端 TP 即握手完成。服务端 TP 额外带
  `original_destination_connection_id`，客户端不带（RFC 9000 §18.2）。
- **包保护**：`QUICPacketProtection.plaintext()`。不加密、`sample_size = 0`
  （首字节与包号都明文），`tag_len = 8`。Initial/Handshake/1-RTT 共用同一组
  明文密钥（`PlaintextSession` 的 `initial_keys` / `next_1rtt_keys` 都返回它）。
- **SeaHash**：`QUICSeaHasher` 按 `seahash 4.1.0` 的流式 `SeaHasher` 逐字节复刻，
  包括 Rust `Hash for [u8]` 先写 `usize` 长度前缀（小端 8 字节）再写字节的
  语义，以及 8/16/24/32 字节分块路径。用同一 crate 生成的向量（含
  `header.hash(); payload.hash()` 的完整 tag）做了逐值校验。
- **Key Phase**：quinn 在发出随机 10..1000 个 1-RTT 包后会翻转 Key Phase。
  plaintext 的“密钥更新”没有密码学意义（再给一份相同的明文密钥），所以接收侧
  按包头实际字节校验 SeaHash，不把 Key Phase 当作密钥选择条件；否则会丢弃
  对端翻转后的所有包。
- **Initial 补齐**：`padTo` 按 `Length` 字段的 varint 长度解出唯一可行 padding，
  保证数据报恰好等于 `maxDatagramSize`（默认 1200）。EasyTier 的
  `EndpointConfig.max_udp_payload_size(1200)` 会把 quinn 的接收缓冲限制为
  1200 字节；补齐算法如果不把 varint 从 1 字节涨到 2 字节算进去，会得到
  1201 字节的 Initial，对端截断后 tag 校验失败、握手永远不完成。
- **服务端**：`QUICPlaintextServer` 在一个 UDP 端口上按 DCID 解复用多条连接
  （quinn 的 endpoint 池会复用本地端口，重连后同一四元组上可能有新连接）。
  服务端连接共享监听器的路径（`QUICPath.ownsTransport = false`），关闭时不能
  取消它。服务端收到客户端对 Handshake flight 的 ACK 后才进入 established 并
  发 `HANDSHAKE_DONE`；如果提前发，客户端会先丢弃 Handshake 密钥与待发 ACK，
  服务端就会一直重传 Handshake 包。
- 不提供 ALPN、证书、0-RTT、DATAGRAM、连接迁移；EasyTier 的 `quic://`
  不使用这些能力。

## 包层与帧层

包层（`QUICPacket.swift`）：

- QUIC v1 长包头：Initial / 0-RTT / Handshake / Retry / Version Negotiation；
- 短包头（1-RTT）；
- varint 长度字段、4 字节包号（接收端按实际 PN 长度解码）；
- 头保护：AES-128/256-ECB、ChaCha20；plaintext 模式下 `sample_size = 0`
  （不做头保护，首字节/包号明文）；
- AEAD：AES-128-GCM、AES-256-GCM、ChaCha20-Poly1305；plaintext 模式下
  不加密，包尾 8 字节是 SeaHash tag；
- Retry 完整性标签（固定 key/nonce 的 AES-128-GCM）。

帧层（`QUICFrames.swift`）已实现：

`PADDING`、`PING`、`ACK`（含范围）、`RESET_STREAM`、`STOP_SENDING`、
`CRYPTO`、`NEW_TOKEN`、`STREAM`（OFF/LEN/FIN 全组合）、`MAX_DATA`、
`MAX_STREAM_DATA`、`MAX_STREAMS`、`DATA_BLOCKED`、`STREAM_DATA_BLOCKED`、
`STREAMS_BLOCKED`、`NEW_CONNECTION_ID`、`RETIRE_CONNECTION_ID`、
`PATH_CHALLENGE`、`PATH_RESPONSE`、`CONNECTION_CLOSE`（0x1c/0x1d）、
`HANDSHAKE_DONE`、`DATAGRAM`（0x30/0x31）。

## 连接层

`SwiftQUICConnection` 在内部串行队列上跑完整状态机：

- 独立包号空间：Initial / Handshake / Application；
- ACK 立即发送（ACK-only 包不进在途字节数）；ACK 帧按范围压缩；
- RTT：RFC 9002 的 `latest_rtt` / `smoothed_rtt` / `rttvar`，含
  `ack_delay_exponent` 与 `max_ack_delay`；
- 丢包恢复：包阈值 3、时间阈值 9/8 RTT、PTO（指数退避），按 sent packet
  里记录的帧精确重传 CRYPTO/STREAM，控制帧按最新值重发；
- 拥塞控制：可插拔接口 `QUICCongestionControl`，内置 NewReno、CUBIC、BBR 与 Brutal；
  Brutal 按配置速率做 token bucket pacing，`cwnd = 2 × BDP / ackRate`；
- 流控：连接级 + 流级收发窗口，接收侧按消费量补发 `MAX_DATA` /
  `MAX_STREAM_DATA`，发送侧受对端窗口限制；
- 双向流：STREAM 数据按 offset 重组，FIN 半关闭，`RESET_STREAM` /
  `STOP_SENDING` 映射为 `ProxyStream` 的失败；
- Retry / Version Negotiation：校验后重建 TLS 与 Initial 密钥重试；
- Key Update：按 RFC 9001 §6 派生下一个 traffic secret 并切换 Key Phase，
  保留上一阶段读密钥处理乱序包；header protection key 不随更新变化；
- 连接 ID：向对端签发本端 CID（NEW_CONNECTION_ID）、接受对端 CID、
  RETIRE_CONNECTION_ID 与 `retire_prior_to`，支持主动轮换；
- 连接迁移：新建本地 UDP 路径 → PATH_CHALLENGE/PATH_RESPONSE 验证 →
  切到新 CID/新路径 → 服务端反向验证；服务端 disable_active_migration
  时拒绝迁移；
- 空闲超时、握手超时、`CONNECTION_CLOSE` 收发；
- qlog（JSON lines）：`transport:packet_sent/received`、
  `recovery:packet_lost`、`recovery:metrics_updated`、
  `recovery:loss_timer_expired`、`connectivity:*`。

## 接口

```swift
var config = SwiftQUICConnection.Configuration(alpn: ["h3"])
config.serverName = "example.com"   // 可为 nil（IP）
config.insecure = false
config.qlogPath = "/tmp/quic.qlog"

let connection = SwiftQUICConnection(host: "1.2.3.4", port: 443,
                                     configuration: config)
connection.start { result in /* 握手完成 / 失败 */ }

let stream = connection.openStream()   // SwiftQUICStream: ProxyStream
stream.send(data) { error in ... }
stream.receive(maximumLength: 65536) { data, eof, error in ... }
stream.finishSend()
```

- `SwiftQUICStream` 实现 `ProxyStream`，现有转发层可以像使用
  `QUICProxyStream` 一样使用它；`onFailure` 也会在连接失败时触发。
- 所有状态和回调都在 `connection.queue` 上执行，与现有原生客户端的
  “内部串行队列”约定一致。
- 命名带 `SwiftQUIC` 前缀，避免遮蔽 Network.framework 已有的
  `QUICStream`（`ProxyTransport.swift` / `TUICDialer.swift` 用的是系统类型）。

### DATAGRAM（RFC 9221）

```swift
let datagrams = connection.openDatagramTransport()
datagrams.maxDatagramSize          // 对端 max_datagram_frame_size 推出的载荷上限
datagrams.send(data) { error in ... }
datagrams.receive { data, error in ... }
```

- 与流完全分离：独立 API、独立接收队列，不占流 offset、不参与流控；
- 不可靠：`recovery:packet_lost` 时直接丢弃，不重传；但仍占在途字节、
  受拥塞窗口限制；
- 本端在 transport parameters 里发送 `max_datagram_frame_size = 65535`，
  发送侧按对端 TP 计算上限（`min(对端 TP - 帧头, UDP 载荷上限)`），超限
  直接返回错误；对端未启用时返回明确错误而不是静默丢弃；
- 接收端在无等待者时缓存最近 64 条，超出丢弃最旧的；连接关闭时把在途
  `receive` 以错误唤醒。

### 拥塞控制（NewReno / CUBIC / BBR / Brutal）

```swift
var config = SwiftQUICConnection.Configuration(alpn: ["h3"])
config.congestionControl = .brutal   // 默认 .newReno；可选 .cubic / .bbr
config.brutalTXRate = 20_000_000     // bit/s，客户端发往服务端
config.brutalRXRate = 100_000_000    // bit/s，服务端发往客户端（对称配置）
```

- `QUICCongestionControl` 只暴露窗口、pacing 放行时间与 ack/loss/RTT/PTO
  事件；发送路径不区分算法；
- CUBIC（RFC 9438）：慢启动同 NewReno；拥塞避免按 `W(t)=C·MSS·(t-K)^3+W_max`
  增长（C=0.4，beta=0.7），并与 Reno 友好估计取较大值。不做 pacing。
  适用 MASQUE / ShadowQUIC 的 `congestion-controller=cubic`；本机 SwiftQUIC
  自检用 `QUIC_TEST_CC=cubic` 跑过 1-RTT 双向回显与迁移用例。
- BBRv1（draft-cardwell-iccrg-bbr-congestion-control）：50ms ACK 批量采样
  投递速率，10s 窗口取最大带宽与最小 RTT；Startup(2.885) → Drain →
  ProbeBW(1.25/0.75/1…) → 每 10s 一次 ProbeRTT（200ms、窗口 4×MSS）；
  丢包不减窗，pacing = 最大带宽 × 增益。适用 MASQUE / ShadowQUIC 的
  `congestion-controller=bbr`；`Tools/BBRSelfTest` 13 项状态机自检，
  `QUIC_TEST_CC=bbr` 本机吞吐约 7.3MiB/s。边界：没有 ECN、没有 BBRv2 的
  loss/ECN 响应、没有 per-packet 投递速率采样；`bbr_meta_v1/v2` 明确拒绝。
- NewReno：初始窗口 12000 字节，慢启动/拥塞避免，一次拥塞事件（同一 RTT）
  只减半一次；PTO 也会减窗；
- Brutal（Hysteria2 算法）：发送速率固定为 `txRate`，丢包不改变速率与窗口；
  窗口取 `2 × txRate × smoothedRTT / ackRate`，初始 RTT 未知时用 10240 字节；
  pacing 是 token bucket（最大突发 `max(4ms × 速率, 10 × MSS)`）；
  ackRate 用 5 个 1 秒槽位统计 `ack / (ack + loss)`，样本少于 50 个包时
  视为 1，低于 0.8 时钳到 0.8，实际 pacing 速率 = `txRate / ackRate`；
- `cc=brutal` 且 `tx` 速率为 0 时连接直接报配置错误；`rx` 速率只用于配置
  对称性，发送侧不使用；
- 统计与 qlog 增加 `cc` / `pacing_rate` / `ack_rate`。

### 0-RTT 与会话恢复

```swift
var config = SwiftQUICConnection.Configuration(alpn: ["h3"])
// 内存池；传 directory 时落盘（App Group 容器或沙盒受保护目录）
let cache = QUICSessionCache(directory: appGroupURL)
config.sessionCache = cache
config.enableEarlyData = true
```

- BoringSSL 侧：`SSL_CTX_sess_set_new_cb` 收 NewSessionTicket，
  `SSL_SESSION_to_bytes` 序列化后交给缓存；下次 `SSL_SESSION_from_bytes`
  + `SSL_set_session`，并调用 `SSL_set_early_data_enabled`。
  （这一版 BoringSSL 没有 `SSL_set_quic_early_data_enabled`，QUIC 模式
  使用通用的 `SSL_set_early_data_enabled`；Key Phase 与 0-RTT 密钥仍由
  QUIC 层从 traffic secret 派生。）
- 缓存按 `host|port|alpn|SNI` 索引，同时保存 ticket 与**签发时的服务端
  transport parameters**；0-RTT 发包用缓存 TP 做流控，因为真实 TP 要到
  EncryptedExtensions 才到。
- 0-RTT 数据走 CRYPTO level 1 的写密钥，QUIC 层用 0-RTT 长头包发送；
  收到 ServerHello（安装 Handshake 读密钥）后立即停止 0-RTT，剩余数据
  等 1-RTT 密钥。
- 服务端拒绝 0-RTT 时：丢弃已发的 0-RTT 包、清空 application ACK 状态、
  把 STREAM 区间排回重传队列，调用 `SSL_reset_early_data_reject` 后
  继续握手，同一连接内以 1-RTT 重发，不断连。
- 服务端接受 0-RTT 时按 RFC 9000 §7.4.1 校验新 TP 没有降低缓存的
  `initial_max_data` / `initial_max_stream_data_bidi_remote` /
  `initial_max_streams_bidi` / `active_connection_id_limit`。
- 安全边界：0-RTT 数据可被重放，调用方只能放幂等请求（例如 Hysteria2
  的 UDP 需要自己保证）；API 不替调用方判断。
- JLS 提供者（ShadowQuic）没有 BoringSSL 的会话对象，PSK 恢复由自写握手
  完成：
  - ClientHello 带 `pre_shared_key`（identity 就是上次的 ticket），只有票
    里带 `max_early_data_size` 且打开了 `zero-rtt` 时才再加 `early_data`；
  - binder 对「random 已替换成 JLS 派生值、binders 向量截断掉」的整条
    ClientHello 计算（RFC 8446 §4.2.11.2）；JLS 认证数据按 binders 全 0
    计算，所以必须先做 random 替换再算 binder；
  - `client_early_traffic_secret` 用带真实 binder 的 ClientHello transcript
    派生；密钥在 ClientHello 发出前交给连接层，连接层用它发 0-RTT 包；
  - NewSessionTicket 由提供者解析，PSK = `Expand-Label(resumption_master_secret,
    "resumption", ticket_nonce)`；ticket、PSK、ticket_age_add、username、
    ALPN 打包成不透明 blob 存进同一个 `QUICSessionCache`；
  - 恢复的握手没有证书链，因此要求 ServerHello.random 通过 JLS 校验；
  - EE 缺少 `early_data` 时通知连接层按 1-RTT 重发；TLS 握手本身不回退重启
    （`resetEarlyDataReject()` 只清拒绝标记，`start()` 不重建 ClientHello）。

### Key Update（RFC 9001 §6）

```swift
config.keyUpdateInterval = 300      // 可选：握手确认后每 300 秒自动更新
connection.initiateKeyUpdate()      // 也可以手动触发
```

- 新 secret = `HKDF-Expand-Label(secret, "quic ku", "", Hash.length)`，再由
  它派生 key/iv；**header protection key 沿用旧值**（§6.3），密钥轮换只改
  packet protection；
- 发送：翻转 Key Phase 位，立刻用新密钥；旧阶段的包不再发送，丢失的按
  1-RTT/新阶段重传；
- 接收：依次尝试当前、下一、上一阶段的读密钥（头保护 key 相同，用 Key
  Phase 位区分），收到新阶段包后提升读密钥并保留上一阶段处理乱序包；
- 只有握手确认（`HANDSHAKE_DONE`）后、且上一次更新已被 ACK 才允许再次
  发起；
- 与 aioquic / quic-go 的「双向同步」行为兼容：收到对端 Key Phase 变化时，
  如果自己当前阶段还是旧的，会同步发起一次写方向更新；
- qlog：`connectivity:key_update`（direction=read/write）与
  `connectivity:key_update_confirmed`。

### 连接迁移与 CID 轮换

```swift
connection.migrateToNewPath(timeout: 5) { result in ... }  // 新本地 UDP 路径
connection.rotateConnectionID()                            // 主动换一个对端 CID
```

- 客户端在握手完成后把本端 CID 池补到 4 个（初始 1 个 + 新签发 3 个，
  受对端 `active_connection_id_limit` 限制）。RFC 9000 §9.5 要求每条路径使用独立
  CID：没有本端备用 CID 时，aioquic 服务端无法在新路径上回 PATH_RESPONSE，
  迁移验证会超时；
- `NEW_CONNECTION_ID` 的 CID 长度非法、同一序列号内容不一致按协议错误处理；
  重复序列号（丢包重传导致的重复帧）按幂等忽略 —— 重复帧不增加活跃 CID 数，
  把它当成超限会让一条正常的连接反复断开。真正超过本端
  `active_connection_id_limit` 时只忽略该 CID（降级，不断连）；
  `retire_prior_to` 推进时先按它退休旧序列（再算活跃数），然后切换到合法 CID 并
  RETIRE 当前序列；已退休/已过期的序列迟到或重传时只回 RETIRE，不占活跃名额；
- 迁移流程：创建新的 NWConnection（系统分配新源端口）→ 用对端
  NEW_CONNECTION_ID 里的下一个 CID 发 PATH_CHALLENGE（0.5 秒重试，最多
  3 次）→ 收到匹配的 PATH_RESPONSE 后切换 active 路径、RETIRE 旧 CID、
  在新路径发 PING 触发服务端验证；旧路径保留接收乱序包；
- 服务端 TP `disable_active_migration=true` 时 `migrateToNewPath` 立刻
  返回错误，连接继续使用旧路径；
- PATH_RESPONSE 与对端 PATH_CHALLENGE 都走收到它的那条路径；
- qlog：`connectivity:path_migration_started/completed/validation_failed`、
  `transport:connection_id_rotated`、`transport:local_connection_id_issued`。

### 与现有 ngtcp2 栈的对应关系

| ngtcp2 / 现有封装 | SwiftQUIC |
| --- | --- |
| `ngtcp2_conn_client_new` + connect | `SwiftQUICConnection.start` |
| `ngtcp2_conn_open_bidi_stream` | `openStream()`（返回 `SwiftQUICStream`） |
| `ngtcp2_conn_writev_stream` | `SwiftQUICStream.send` |
| `ngtcp2_conn_read_stream` / 回调 | `receive(maximumLength:completion:)` |
| `ngtcp2_conn_shutdown_stream_write` | `finishSend()` |
| `ngtcp2_conn_shutdown_stream` | `cancel()` |
| `ngtcp2_conn_get_conn_stat` | `statistics()` |
| ngtcp2 + nghttp3 的 h3 层 | 阶段 1 不提供 h3，只提供裸流 |

## 接入原生拨号器（阶段 3）

为了让 TUIC/Hysteria2 在不改协议层的前提下复用本栈，新增了四个能力：

| 能力 | 实现 | 用途 |
| --- | --- | --- |
| `openUnidirectionalStream()` | 客户端单向流（id % 4 == 2），发送窗口取对端 `initial_max_stream_data_uni` | TUIC 的 Authenticate/Disconnect、HTTP/3 控制流 |
| `exportKeyingMaterial(label:context:length:)` | BoringSSL `SSL_export_keying_material` | TUIC v5 的 token（label=UUID，context=口令） |
| `Configuration.packetTransform` | UDP 包连接层 `encode/decode` 钩子 | Hysteria2 的 salamander/gecko（QUIC 无感知） |
| `migrateToNewPath(port:timeout:completion:)` | 迁移路径可指定服务端端口 | Hysteria2 端口跳跃 |
| `onPeerStream` / `takePeerUnidirectionalStream()` | 对端发起的双向/单向流投递与拉取，含 MAX_STREAMS 回收 | HTTP/3 的服务端控制流、QPACK 流、ShadowQuic UDP 下行流 |
| `Configuration.clientCertificateChainDER` / `clientPrivateKeyDER` | BoringSSL 客户端证书（SEC1/PKCS8） | MASQUE 的 mTLS |
| `Configuration.pinnedServerPublicKeyDER` | 握手后比对 leaf SPKI | MASQUE 的服务端公钥 pin |
| `Configuration.keepAliveInterval` / `setKeepAliveInterval(_:)` | 空闲 PING（按收发活动刷新 idle 计时） | ShadowQuic keep-alive |

### TUIC v5

`TUICSwiftCore` 用一条 `SwiftQUICConnection`（ALPN h3）复用给所有 TCP/UDP：

- SNI 走 `Configuration.serverName`（`SSL_set_tlsext_host_name`），与
  `server` 解耦；`sni` 未配时域名用 server、IP 字面量不发 SNI。旧
  Network.framework 路径只能在 `sni == server` 时工作；
- 认证：单向流 `[0x05,0x00][uuid][token]`，token 由 exporter 派生；
  TCP 仍是双向流上的 `[0x05,0x01][地址]`；
- UDP associate 走 `SwiftQUICDatagramTransport`，Packet 帧的
  assoc/pkt/frag 头与旧实现逐字节一致；
- 10 秒心跳 datagram、断线后同一节点重连一次、连接复用逻辑与旧实现一致。

验证：本机 sing-box 1.14.4 TUIC inbound（TCP + UDP echo，自签证书），
`scripts/run-tuic-udp-selftest.sh` 对两种栈各跑 TCP 64B/64KB/1MB 与 UDP：

| 栈 | 64B | 64KB | 1MB | UDP |
| --- | --- | --- | --- | --- |
| SwiftQUIC | 0.019–0.027s | 0.010–0.012s | 0.18–0.23s | PASS |
| Network.framework | 0.012–0.013s | 0.002s | 0.011–0.012s | PASS |

本机回环下 SwiftQUIC 的 1MB 吞吐约 4.3–5.7 MiB/s（与阶段 1 自检的 NewReno
吞吐一致）；QUIC 握手/认证首次连接约 10–20ms。SNI 的设置路径由
`SSL_set_tlsext_host_name` 保证，`scripts/run-swift-quic-selftest.sh` 用
aioquic 服务端（host=127.0.0.1、serverName=localhost）在服务端日志观测到
`SNI localhost`，线上证明 ClientHello 真的带了配置的 SNI（与 TUIC/Hysteria2
走同一条 SwiftQUIC TLS 路径）。

### Hysteria2

`Hysteria2SwiftClient` 保留原协议层，只换 QUIC 传输：

- 认证：最小 HTTP/3。控制单向流发 `type=0x00 + SETTINGS`，请求双向流
  发一个 HEADERS 帧（QPACK 静态表、不做 Huffman）：`:method POST`、
  `:scheme https`、`:authority hysteria`、`:path /auth`、
  `hysteria-auth` / `hysteria-cc-rx` / `hysteria-padding`；响应用静态表
  解码 `:status=233`、`hysteria-udp`、`hysteria-cc-rx`。quic-go 的
  QPACK 编码器不用动态表，但值一律 Huffman 编码，所以本实现带 RFC 7541
  Appendix B 的解码表；
- TCP：每条连接一条双向流，首帧 `0x401 + varint(addrLen) + addr +
  varint(paddingLen) + padding`，读 TCPResponse 后透传裸字节；
- UDP：DATAGRAM 上的 udpMessage（sessionID/packetID/fragID/fragCount/
  地址/数据），超过对端 datagram 上限时按 1191 字节分片；
- 混淆：`Configuration.packetTransform` 直接复用 `HysteriaQUICC.mm` 的
  `HQObfsCodec`（salamander/gecko），QUIC 层只看到明文 UDP 包；
- 端口跳跃：`migrateToNewPath(port:)` 换本地源端口 + 目标端口，用
  PATH_CHALLENGE/RESPONSE 验证后切换连接；
- 发送侧 Brutal：`up` → `brutalTXRate = up × 8`（bit/s），`down` 写进
  `Hysteria-CC-RX` 供服务端下行使用；没有配 `up` 时回退 NewReno。

验证：本机 hysteria2 2.14.0 服务端，`scripts/run-hysteria-native-selftest.sh`：

- plain / salamander / gecko / gecko（min 512, max 1200）+ 端口跳跃
  （5s 一跳、等 12s 后同连接再拨）：TCP 64B、1MB 与 UDP echo 全部一致；
- Brutal 固定速率 `up=20 Mbps`：qlog 实际发送 2.24–2.30 MiB/s，目标
  2.38 MiB/s；`recovery:metrics_updated` 的 `pacing_rate=2500000 B/s`
  （2.38 MiB/s）、`cc=brutal`；1MB 上传 0.43–0.44s（SENDRATE 2.26–2.30 MiB/s，偏差来自握手后首包与最后的 ACK）；
- 同配置不配 `up`（NewReno）：qlog 实际发送 7.76–8.62 MiB/s、1MB 0.18s；
- 服务端日志 `client connected ... "tx": 12500000` 对应客户端声明
  `down=100 Mbps` 的服务端下行 Brutal 速率。

Hysteria2 的 1MB 上传稳定在 20 Mbps 附近，是因为 Brutal 按配置速率
pacing；同样的本机回环用 NewReno 可以到 8.6 MiB/s，说明瓶颈不是协议层。

### Hysteria v1

`Hysteria1SwiftClient` 把 v1 的整个连接层搬到 SwiftQUIC，`HysteriaQUICC.mm`
只保留 XPlus/wechat 的包连接层 codec：

- 控制流：客户端第一条双向流写 `u8 version=3 | u64 sendBPS | u64 recvBPS |
  u16 authLen | auth`，读 `u8 ok | u64 sendBPS | u64 recvBPS | u16 msgLen |
  msg`；ok=0 是认证失败，控制超时 10s；
- TCP：每条连接一条双向流，写 `u8 UDP=0 | u16 hostLen | host | u16 port`，
  读 serverResponse 后透传裸字节；`fast-open` 时请求写完就返回，首个
  receive 再消费 serverResponse；
- UDP：开双向流写 `u8 UDP=1` 拿 sessionID，载荷走 DATAGRAM 的 udpMessage
  （sessionID/host/port/msgID/fragID/fragCount/dataLen/数据），超过 1200
  字节按 msgID 分片；
- 混淆：`Configuration.packetTransform` 复用 `HysteriaQUICC.mm` 的
  `HQObfsCodec`（xplus / wechat，wechat+obfs 是头之后再做 XPlus）；
- 端口跳跃：官方 v1 服务端（apernet/quic-go fork）声明
  `disable_active_migration`，不能走 PATH_CHALLENGE。SwiftQUIC 新增
  `switchUDPPath(port:keepPreviousFor:)`：同一连接、同一 packet number
  空间，只换发送用的 `NWConnection`；旧路径保留一个跳跃周期继续读迟到包；
- 速率：`up`/`down` 写进 clientHello，发送侧用 SwiftQUIC 的 Brutal
  （`brutalTXRate = up × 8`），服务端在 serverHello 里回的上限会记日志。

验证：本机官方 hysteria v1.3.5 服务端，`scripts/run-hysteria-native-selftest.sh`：
plain / xplus / wechat / wechat+xplus 的 TCP 64B+1MB 与 UDP echo 全部一致；
端口跳跃 8s 一跳、等 10s 后在同一 QUIC 连接上再拨 1MB 一致，服务端日志
可见源端口从旧 socket 换到新 socket；faketcp 配置明确报错。

### ShadowQuic

`ShadowQUICDialer` 直接用 `SwiftQUICConnection` + `QUICJLSHandshakeProvider`
（`ShadowQUICClient.swift`），删除了 `ShadowQUICC.mm` 的 ngtcp2 实现：

- 认证：JLS 的 ClientHello/ServerHello random；证书链只在 JLS 未通过时校验；
- TCP：双向流首字节 `0x01` + SOCKS5 地址，之后裸 TCP；
- UDP：`0x04` 控制流写「目标地址 + u16 id」，数据用客户端单向流
  `u16 id` 头 + 每包 `u16 len + payload`；服务端为每个目标新开的单向流
  通过 `onPeerStream` 按 id 分发；
- keep-alive：`keep-alive-interval`（毫秒）直接设成 SwiftQUIC 的空闲 PING
  间隔；0 关闭；
- Brutal：`up`/`down` 成对出现时（`"20 Mbps"` / `"100 Mbps"`，也支持
  `"12.5 MB/s"`、`"1 Gbps"`，纯数字按 Mbps）映射成 SwiftQUIC 的
  `.brutal`——`up` → `brutalTXRate`、`down` → `brutalRXRate`；
  `congestion-controller` 只接受 `newreno` / `cubic` / `bbr` / `brutal`，其它值（bbr_meta
  等）由 `supports()` 明确交回 Go，不静默降级；
- 0-RTT：`zero-rtt: true` 打开 JLS 会话恢复。NewSessionTicket 的
  ticket+PSK 经 `QUICSessionCache` 落盘到 App Group
  （`shadowquic-sessions/`，自检用 `SDP_SHADOWQUIC_SESSION_DIR`）；下一次
  连接在握手完成前就开流，CONNECT 请求与数据走 0-RTT 包。服务端拒绝早
  数据时连接层丢弃 0-RTT 包、把 STREAM 区间排回重传，切到 1-RTT 重发。

验证（`scripts/run-shadowquic-selftest.sh`、`scripts/run-shadowquic-udp-selftest.sh`）：

- 本机 Go JLS 服务端日志 `CONN jls=2 user="alice"`，确认服务端完成 JLS
  认证；错误口令的握手被服务端拒绝；
- TCP 64KB 与 1MB 回显逐字节一致；
- UDP 32/1200/8192B 回显逐字节一致，同一连接 TCP 64KB 回归通过；
- 3 秒空闲窗口内客户端 UDP 数据报：`keep-alive-interval` 关闭时 0 个，
  500ms 时 7 个（约 6 次 PING + ACK），空闲后回显仍正常；
- Brutal：`up=20 Mbps` 时 1MB 上传 `cc=brutal`、`pacing_rate=2500000 B/s`、
  耗时 0.43s（2.31 MiB/s），同载荷 NewReno 0.06s；UDP 中继上
  `up=8 Mbps` 的 32×8192B 连续发送 `pacing_rate=1000000 B/s`，中继日志
  0.274s 转发 276775B（0.964 MiB/s）；
- 0-RTT（`scripts/run-shadowquic-zerortt-selftest.sh`，Go JLS 服务端
  `-allow-0rtt` + 固定 `-ticket-key`）：同一客户端进程连两次，第二次
  `resumed=1 offered=1 accepted=1 rejected=0 early_bytes=8200`，服务端日志
  `0rtt=true resumed=true`；换一个「同 ticket key、`Allow0RTT=false`」的
  服务端：`resumed=1 accepted=0 rejected=1`，数据按 1-RTT 重发且回显一致；
  换 ticket key（PSK 不可用）：`resumed=0 offered=1 rejected=1`，完整握手
  后回显一致。

## 已验证范围

自检环境：macOS arm64，本机 aioquic 回显服务端（`--alpn echo`，非 h3），
自签 P-256 证书，`insecure = true`。

```
./scripts/run-swift-quic-selftest.sh
```

覆盖：

1. RFC 9001 Appendix A 的 Initial 密钥向量（client/server key、iv、hp）。
2. 真实 QUIC 1-RTT 握手，TLS 1.3，协商到 `TLS_AES_256_GCM_SHA384`
   （cipher id `0x1302`），ALPN `echo`。
3. 同一连接上两条客户端发起的双向流：
   - 1 KB 回显逐字节一致；
   - 64 KB 回显逐字节一致；
   - `finishSend` 后收到服务端 FIN。
4. DATAGRAM（RFC 9221）：
   - 4 条边长 1 / 17 / 512 / 1100 字节的数据报逐字节回显；
   - 连续 32 条数据报保持消息边界与顺序；
   - 超过对端 `max_datagram_frame_size` 的载荷被拒绝；
   - 一条 4 KB 流的回显在途时同时收发 DATAGRAM，流数据仍逐字节一致。
5. Retry 路径（`RETRY=1`）：服务端返回 Retry，客户端校验完整性标签、
   换 DCID、重建 Initial 密钥后完成握手与同样两条流。
6. 拥塞控制对比（`./scripts/run-swift-quic-selftest.sh`）：
   - NewReno 2 MiB 回显约 5.7–7.4 MiB/s（本机回环波动）；
   - Brutal `tx=20 Mbit/s`（2.38 MiB/s）实测发送速率 2.24–2.28 MiB/s，
     明显低于 NewReno，证明 pacing 生效且贴近配置速率；
   - 10% UDP 丢包 + 2ms 延迟下 Brutal 发送速率仍有 2.18–2.52 MiB/s
     （ackRate 补偿到 0.90），并确认出现丢包/PTO；应用层回显完成时间会
     被 aioquic 服务端自己的 NewReno 恢复拖慢，因此固定速率以 qlog 的
     `SENDRATE`（客户端实际发送流数据的速率）为准。
7. 0-RTT / 会话恢复（`EARLY=1`，默认开启）：
   - 第一条连接收到 NewSessionTicket（aioquic 服务端日志
     `TICKET stored ... max_early_data=4294967295`）；
   - 缓存条目写入 App Group 式目录，用新的 `QUICSessionCache` 实例可读回；
   - 第二条连接 `SSL_session_reused=1`，在握手完成前用 0-RTT 发出 8192
     字节，服务端回显逐字节一致；`early_bytes=8192 accepted=1`；
   - 服务端恢复会话但拒绝 0-RTT（`--reject-early-data`，
     `TICKET hit` 后去掉 max_early_data）时，客户端 `early_rejected=1`，
     同一连接回退到 1-RTT 重发，8192 字节回显仍一致。
8. Key Update（`KEYUPDATE=1`，默认开启）：
   - 客户端主动 `initiateKeyUpdate`，然后继续 8 KB → 64 KB → 16 KB 回显；
   - aioquic 服务端在回显 32 KB 后 `request_key_update` 主动更新；
   - 结果 `write=2 read=2`，三段回显逐字节一致；切换到上一阶段/新阶段的
     在途包会按新阶段重传（本次统计 lost=31，全部恢复）。
9. 连接迁移与 CID 轮换（`MIGRATION=1`，默认开启）：
   - 客户端从新源端口创建路径，PATH_CHALLENGE/RESPONSE 验证后完成迁移
     （`migrations=1 cid_rotations=2`），迁移前 16 KB、迁移后 32 KB 回显
     逐字节一致；
   - 服务端日志出现 `MIGRATION new client path ('127.0.0.1', ...)`，证明
     新路径被服务端观察到；
   - 主动 `rotateConnectionID` 后再回显 32 KB 一致；
   - 服务端设置 `disable_active_migration` 时迁移被拒绝，旧路径 16 KB
     回显仍一致。
10. 丢包恢复：
   - `LOSS=1 DROP=0.05`：4 次丢包，全部恢复；
   - `LOSS=1 DROP=0.10 DELAY=3`：10 次丢包、2 次 PTO，1 KB/64 KB 回显
     仍逐字节一致。

一次普通运行的统计（`STATS` 行）：

```
packets_sent=106 packets_received=72 bytes_sent=74013 bytes_received=70293
lost=0 pto=0 srtt=3.0ms cwnd=83300 inflight=105 alpns=echo cipher=0x1302
```

10% 丢包运行的一次统计（丢包随机，每次数字不同）：

```
packets_sent=107 packets_received=92 bytes_sent=85835 bytes_received=71054
lost=10 pto=2 srtt=7.1ms cwnd=4134 inflight=105 alpns=echo cipher=0x1302
```

对应 qlog 事件计数：

```
connectivity:handshake_completed 1
connectivity:handshake_confirmed 1
recovery:packet_lost 10
recovery:loss_timer_expired 2
transport:packet_sent 107
transport:packet_received 93
```

构建：按仓库约定手工维护 pbxproj（未跑 xcodegen），新增源文件已加入
`SDPNE` target 的 Sources 与 SwiftQUIC group。Release 构建命令：

```
xcodebuild build -project SDP.xcodeproj -scheme SDP -configuration Release \
  CONFIGURATION_BUILD_DIR="$PWD/build/swift-quic" \
  CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO
```

## HTTP/3 客户端（MASQUE）

`QUICH3.swift` 直接构建在 `SwiftQUICConnection` 之上，不改 QUIC 层：

- 连接建立后打开三条客户端单向流：control（0x00，首帧 SETTINGS）、
  QPACK encoder（0x02）、QPACK decoder（0x03）；
- 读取服务端 control 流（type 0x00）的 SETTINGS / GOAWAY（通过
  `onPeerStream` 交付的服务端单向流），SETTINGS 到达前不开请求；
- QPACK 只支持静态表与 literal（indexed / name reference / literal name），
  不做动态表（SETTINGS 里 `QPACK_MAX_TABLE_CAPACITY=0`），Huffman 只解不压；
- 请求流：HEADERS + DATA（分块直出，不等整帧）；响应头解析 `:status`
  与 `capsule-protocol`；
- `SETTINGS_H3_DATAGRAM=1` 协商后支持 HTTP Datagram：载荷 =
  Quarter Stream ID(varint) + 应用数据；单帧上限 1200 字节（RFC 9297 的
  H3 datagram 不能分片），CONNECT-UDP 超限时退回 capsule；
- 不实现 PUSH、优先级、WebTransport、动态 QPACK 表。

MASQUE 侧（`ne/Proxy/MASQUECore.swift`、`MASQUETransport.swift`）：

- CONNECT（TCP）、CONNECT-UDP（RFC 9298）、CONNECT-IP（RFC 9484）都在
  请求流上实现，capsule / 地址 / 路由状态机与传输无关；
- 客户端证书（EC 自签）与 SPKI pin 走 `Configuration` 的
  `clientPrivateKeyDER` / `clientCertificateChainDER` /
  `pinnedServerPublicKeyDER`；证书由 `HTTP2TLS.mm` 的 BoringSSL 代码生成；
- QUIC keep-alive 用 `Configuration.keepAliveInterval = 20`（与旧 ngtcp2
  栈的 `keep_alive_timeout` 一致），避免空闲 CONNECT-IP 隧道被 NAT/空闲
  计时器回收；
- `network: h2` 是独立的最小 HTTP/2 客户端（`HTTP2Client.swift`）：
  HPACK 静态表 + literal（解码含动态表与 Huffman）、HEADERS/CONTINUATION/
  DATA/WINDOW_UPDATE/SETTINGS/PING/RST_STREAM/GOAWAY、RFC 8441 扩展
  CONNECT（`:protocol=connect-udp`）与 Cloudflare 的
  `cf-connect-proto: cf-connect-ip`。TLS 由 `HTTP2TLS.mm`（BoringSSL）
  在 TCP 上完成，客户端证书与 pin 语义和 H3 相同。

验证：`scripts/run-masque-selftest.sh`（aioquic）与
`scripts/run-masque-h2-selftest.sh`（hyper-h2）全部 PASS，覆盖 CONNECT
1MB、CONNECT-UDP 100B/2000B/32B/20000B、CONNECT-IP v4/v6 与地址/路由、
h2 双流 CONNECT-UDP 32/1200/8192B、负向 pin 与未开扩展 CONNECT。

## 未实现 / 已知边界（阶段 2+）

- **0-RTT 的其他边界**：DATAGRAM 不在 0-RTT 阶段发送（握手完成后才允许
  调用 `openDatagramTransport().send`）；ticket 过期/服务端不认 ticket 时
  退回完整握手（未单独造测试场景）。
- **ECN / PMTU 发现**：拥塞控制已可插拔并有 Brutal pacing，但没有 ECN、
  没有 PMTU 发现，UDP 载荷固定按 1200 字节。
- **DATAGRAM 的丢包行为**：只在无丢包的本机回显下验证了收发、边界与流
  分离；丢包代理下 DATAGRAM 会被丢弃（符合不可靠语义），没有做「丢包率与
  丢弃计数」的自动化断言。
- **服务端主动开的流**：本栈通过 `onPeerStream` /
  `takePeerUnidirectionalStream()` 交付（`d72cc33`），并按 MAX_STREAMS
  回收配额；TUIC 与 Hysteria2 不消费服务端发起的流，ShadowQuic 用
  `onPeerStream` 分发 UDP 下行流。
- **HTTP/3**：MASQUE 用的完整 H3 客户端已落地（控制流/SETTINGS/GOAWAY、
  QPACK 静态表、请求流 HEADERS+DATA、H3 datagram）；不做 PUSH、优先级、
  动态 QPACK 表与 WebTransport。Hysteria2 认证仍用独立的极简 H3
  （`Hysteria2H3.swift`）。
- **服务端模式**：只实现客户端。
- **stateless reset / preferred address / NEW_TOKEN 使用**：未实现；
  RETIRE_CONNECTION_ID 与 NEW_CONNECTION_ID 已实现。
- **证书校验的线上验证**：代码用 SecTrust 校验链与主机名，但自检用自签
  证书走 `insecure`；尚未对公网 CA 证书做自动化验证。MASQUE 的客户端
  证书与 SPKI pin 已由 aioquic 自检做正/负向验证（含 pin 不匹配必须拒绝）。
- **JLS 的边界**：只做 1-RTT（AES-128-GCM-SHA256 + X25519），没有 0-RTT、
  HelloRetryRequest、客户端证书与会话恢复；这些路径都会在握手前明确报错。
- **多路径**：CID 池已实现，迁移时新旧路径短暂并存；没有同时使用多条
  路径传输（ECMP / multipath QUIC）。
- 依赖：只有 BoringSSL，来自 `Vendor/SDPTransport.xcframework`。该框架已
  用 `TRANSPORT_LIBS=boringssl` 重打，只含 libssl.a + libcrypto.a 与
  `openssl/` 头，不再包含 ngtcp2/nghttp3/nghttp2。

## 后续切换建议

1. （已完成）Hysteria v1 已迁到 SwiftQUIC：控制流/TCP/UDP、XPlus/wechat
   与端口跳跃都在 Swift 侧，`HysteriaQUICC.mm` 只剩包连接层 obfs；
2. 评估 stateless reset、preferred address、NEW_TOKEN；
3. MASQUE 的 h3/h2 与 Hysteria2 / Hysteria v1 都已脱离 ngtcp2/nghttp3；
   `Vendor/SDPTransport` 已只保留 BoringSSL，ngtcp2/nghttp3/nghttp2 的
   静态库与头文件都已从框架移除。
