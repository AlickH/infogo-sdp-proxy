# EasyTier 线级互通（Swift 实现）

`Vendor/SpotierCore` 原来是一套**自有线协议**（`spotier.v2.*` 域名派生、32 字节
帧头、自定义控制消息），与官方 EasyTier 节点不能互通。本文记录把它替换为
**官方 EasyTier v2.6.x 线协议** 的实现、验证方法与边界。

目标对端：官方 **v2.6.4**（GitHub 最新 release，`easytier-core 2.6.4-8428a89d`）。
源码对照：`github.com/EasyTier/EasyTier` 标签 `v2.6.4`。
客户端能力补齐改造（ET1–ET4）见 [EASYTIER-CLIENT-REMEDIATION.md](EASYTIER-CLIENT-REMEDIATION.md)。
二期进阶计划（切网复位、KCP Window Scale、QUIC P2P、Secure Mode 补齐、TCP 打洞 / UPnP）见 [ROADMAP-PHASE2-REMEDIATION.md](ROADMAP-PHASE2-REMEDIATION.md)。

## 1. 对齐的 wire 细节

| 层 | 官方实现 | Swift 实现 |
| --- | --- | --- |
| TCP 隧道帧 | `FramedReader`：4 字节小端长度 + ZCPacket，`max_packet_size=2000` | `ETTCPSocket.readPacket/writePacket` |
| UDP 隧道帧 | 8 字节 header（`conn_id u32 LE, msg_type u8, padding u8, len u16 LE`）+ ZCPacket；`Syn`/`Sack` 建连，`Data` 承载；单包上限 2000 | `ETUDPSocket` / `ETUDPListener` |
| WebSocket 隧道帧 | `tunnel/websocket.rs`：HTTP/1.1 Upgrade，之后每条**二进制消息承载整个 ZCPacket**（16 字节 peer header + payload，无 4 字节长度前缀）；`wss://` 用 rustls，服务端每次启动生成自签 localhost 证书，客户端跳过证书校验 | `ETWebSocketTunnel`、`ETWebSocketListener`；`wss://` 的 TLS 在 `ETTLSStream`（Network.framework，现场生成自签 P-256 证书，SNI 固定 `localhost`） |
| QUIC 隧道帧 | `tunnel/quic.rs`：`quinn-plaintext 0.3.0`（不是 TLS QUIC），一条双向流上复用 TCP 的 4 字节小端长度帧；无 ALPN，CRYPTO 里是裸 transport parameters，载荷不加密、包尾 8 字节 SeaHash tag、无头保护 | `ETQUICTunnel`、`ETQUICListener`，底层是 `SwiftQUICConnection(plaintext: true)` / `QUICPlaintextServer`（见 `docs/SWIFT-QUIC.md`） |
| WireGuard 隧道帧 | `tunnel/wireguard.rs` 的内部模式（`WgType::InternalUse`）：WireGuard 数据报里是 **20 字节假 IPv4 头 + 完整 ZCPacket**；IPv4 头的 `total_len` 等于实际 buffer 长度（legacy AES-GCM 的 28 字节 AEAD 尾也计入），TTL=64、proto=0、地址全 0；接收侧按 IPv4 总长度截断再剥 20 字节 | `ETWGTunnel` 的 `wrapIPPacket` / `unwrapIPPacket` |
| `wg://` 握手与数据面 | `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`（boringtun-easytier 0.6.1）：双方静态密钥都来自 `generate_digest_from_str(network_name, network_secret)`，因此 my/peer 密钥是同一对；psk 为空（全 0）；initiation/response 148/92 字节，`mac1` 是 keyed BLAKE2s-128，`mac2` 全 0；transport `type=4`、`receiver index u32 LE \| counter u64 LE \| ChaCha20-Poly1305`，nonce=`0u32 \| counter u64 LE` | `ETBLAKE2s`（RFC 7693 + HMAC）、`ETWGHandshake`、`ETWGSession`（`ETWireGuard.swift`） |
| ZCPacket 头 | 16 字节小端：`from u32, to u32, type u8, flags u8, forward_counter u8, reserved u8, len u32` | `ETPeerHeader` |
| 包类型 | `Data=1, HandShake=2, Ping=4, Pong=5, RpcReq=8, RpcResp=9, KcpSrc=11, KcpDst=12` | `ETPacketType` |
| KCP 代理包 | `KcpSrc=11`（源→目的）/ `KcpDst=12`（目的→源），载荷 = 14 字节 `KcpPacketHeader`（`conv u32, src_session_id u32, dst_session_id u32, flag u8, rsv u8`）+ KCP 段；`src/dst_session_id` 是双方 peer id，flag 为 SYN/ACK/FIN/DATA/RST/PING/PONG。SYN 的 payload 是 `KcpConnData{src=1, dst=4}`（`common.SocketAddr`） | `ETKCPPacket`、`ETKCPConnFSM`、`ETKCPProxy` |
| KCP ARQ | `kcp-sys` 内嵌 skywind3000/KCP（子模块 commit `7f98058`），`KcpConfig::new_turbo`：`mtu=1200, sndwnd=1024, rcvwnd=1024, nodelay=1, interval=10`（`kcp_proxy` 的 factory 改成 5）, `resend=2, nc=1`，并固定 `stream=1` | `ETKCP`（逐行移植 `ikcp.c`） |
| KCP 能力协商 | `RoutePeerInfo.feature_flag`（field 11）的 `PeerFeatureFlag.kcp_input=3` / `no_relay_kcp=4`；源节点只在目的 peer 声明 `kcp_input` 且下一跳未声明 `no_relay_kcp` 时接管 TCP SYN | `ETProto.PeerFeatureFlag`、`ETWireEngine.allowsKCPTo` |
| 握手 | `HandshakeRequest` protobuf：`magic=0xd1e1a5e1, version=1, my_peer_id, network_name, network_secret_digest` | `ETProto.HandshakeRequest` |
| 网络密钥 | Rust `DefaultHasher`（SipHash-1-3，key=0）派生 32B digest 与 16B AES key | `ETSipHash13`、`ETNetworkSecrets` |
| 数据面加密 | `PeerManager` 层 AES-128-GCM：`ciphertext || tag(16) || nonce(12)`，无 AAD，flags bit0=ENCRYPTED | `ETNetworkCrypto` |
| 心跳 | `Ping=4`（小端 seq 8B）/ `Pong=5`，**不加密**，在 PeerConn 层回包 | `ETPeerLink.sendPing/handle` |
| RPC | `RpcPacket{from,to,transaction_id,descriptor,body,is_request,...}` + `RpcRequest/RpcResponse` | `ETProto.RpcPacket` 等 |
| OSPF | `OspfRouteRpc/SyncRouteInfo`，descriptor：domain=network name、`proto_name=service_name="OspfRouteRpc"`、method 1 | `ETWireEngine.handleRPCRequest/sendSync` |
| 路由信息 | `RoutePeerInfo{peer_id, inst_id, ipv4_addr(Ipv4Addr), proxy_cidrs, hostname, version, network_length, peer_route_id, ...}` | `ETProto.RoutePeerInfo` |
| 连接拓扑 | `RouteConnBitmap{peer_ids: [PeerIdVersion], bitmap}`（bit 序 `row*n+col`） | `ETWireEngine.connBitmap` |
| secure mode 握手 | `Noise_XX_25519_ChaChaPoly_SHA256`，prologue `easytier-peerconn-noise`；`PeerConnNoiseMsg1/2/3`（wire 类型 13/14/15，不加密） | `ETNoiseXXHandshake`、`ETSecureHandshake` |
| secure mode 鉴权 | `role_hint=1`（同名网络）+ `secret_proof_32 = HMAC-SHA256(network_secret, "easytier secret proof" + handshake_hash)`；msg3 带 `network_secret_digest` | `ETHMAC.secretProof`、`ETSecureHandshake` |
| secure mode 数据面 | `PeerSession` / `SecureDatagramSession`：HKDF-SHA256 按 epoch/方向派生流量密钥，AEAD 尾 `ciphertext \|\| tag \|\| nonce`，nonce=`epoch(BE32) \|\| seq(BE64)`，256 位重放窗口 | `ETSecureSession` |
| secure mode relay 握手 | `relay_peer_map.rs`：`RelayHandshake=20` / `RelayHandshakeAck=21`（不加密），`Noise_IK_25519_ChaChaPoly_SHA256`，prologue `easytier-relay-noise`，内层 `RelayNoiseMsg1/2Pb`；会话按 peer 共享（Join/Sync/Create + root key/generation/epoch），中继只按 `to_peer_id` 转发密文 | `ETNoiseIKHandshake`、`ETSecureSessionStore`、`ETRelayPeerMap` |
| relay 静态公钥 | `RoutePeerInfo.noise_static_pubkey`（field 18），OSPF 同步随路由带到所有节点 | `ETProto.RoutePeerInfo.noiseStaticPublicKey` |
| NAT 类型探测 | STUN Binding（RFC 5389）+ 三种 `CHANGE-REQUEST` 组合，按官方 `nat_type_udp` 规则分类；`StunInfo` 写进 `RoutePeerInfo.udp_nat_type` | `NATDetector`（复用）、`ETWireEngine.startNATDetection` |
| 地址候选交换 | `DirectConnectorRpc.GetIpList`：`public_ipv4`、`interface_ipv4s`、`listeners`（内网监听 + mapped-listeners） | `ETDirectConnector.ipList` |
| 直连拨号 | 对端 listeners 逐个拨号，UDP 优先；UDP 先请对端从 listener 端口回打一个洞包再 `Syn/Sack` | `ETDirectConnector.attempt` |
| peer center | `PeerCenterRpc.ReportPeers` / `GetGlobalPeerMap`；v2.6.4 只交换“直连 peer 的延迟”，不交换监听地址 | `ETPeerCenter` |
| UDP 打洞协调 | `UdpHolePunchRpc`：`SelectPunchListener`、`SendPunchPacketCone`、`SendPunchPacketHardSym`、`SendPunchPacketEasySym`、`SendPunchPacketBothEasySym`（方法号 1–5） | `ETUDPHolePunchServer/Client` |
| 打洞包 | UDP tunnel header：`conn_id=tid u32`、`msg_type`（`HolePunch=5`、`V4HolePunch=6`）、`len=16`，body 16 字节随机；listener 收到 `V4HolePunch`（仅 loopback）时从该端口向 body 中的 `ipv4+port(LE16)` 回 `HolePunch` | `ETUDPFrame.makeHolePunch`、`ETUDPSocket`/`ETUDPTransport` |
| 直连提升 | 打洞/拨号成功后建普通 peer conn，OSPF route cost 置 1，数据按 `next_hop_peer_id == peer` 直接发送 | `ETWireEngine.addLink`、`applyPeerInfos` |

两个容易踩的坑（已在代码里注释）：

1. **`PeerManagerHeader.len` 不是线上 payload 长度**。官方的 AES-GCM 加密会在
   payload 末尾追加 28 字节 tag+nonce，但不会更新 `len`；所以收包必须以
   **TCP 帧长度** 为准取 payload，否则解密必然 `InvalidTag`。
2. **`RoutePeerInfo.ipv4_addr` 是 `common.Ipv4Addr`（只有 `addr` 字段）**，
   不是 `Ipv4Inet`；前缀长度在 `RoutePeerInfo.network_length`。按 Ipv4Inet
   编码会让官方 prost 返回 `ProstDecodeError`。
3. **`PeerCenterRpc` 在 v2.6.4 里只传直连延迟**。`PeerInfoForGlobalMap` 的
   `direct_peers` 只有 `latency_ms`；监听地址/映射地址分别通过
   `DirectConnectorRpc.GetIpList` 与 `UdpHolePunchRpc.SelectPunchListener`
   交换。本实现按这个真实语义对齐，没有把候选地址塞进 peer center。
4. **RPC 方法号从 1 开始**。官方代码生成器把 `method_index` 设为
   `idx + 1`；`UdpHolePunchRpc.SelectPunchListener` 是 1，`GetIpList` 是 1，
   `ReportPeers` 是 1（不是 0）。

## 2. 实现结构

```
Vendor/SpotierCore/EasyTierWire/
  ETWireProtocol.swift       SipHash、网络密钥、AES-GCM、ZCPacket、protobuf、官方消息
  ETTCPSocket.swift          TCP 连接/监听、帧读写（2000 字节上限）
  ETWebSocket.swift          ws/wss：HTTP Upgrade + RFC 6455 二进制帧承载 ZCPacket
  ETQUICTransport.swift      quic://：SwiftQUIC plaintext QUIC + 4 字节 LE 帧
  ETWireGuard.swift           wg:// 的 Noise IK 握手、transport AEAD、重放窗口与计时器
  ETBLAKE2s.swift            BLAKE2s-256 / HMAC-BLAKE2s / keyed BLAKE2s-128（WireGuard mac1）
  ETWGTunnel.swift           wg:// 监听器/拨号，假 IPv4 头，按远端地址解复用隧道
  ETTLSStream.swift          wss 的 TLS 字节流（Network.framework）+ 自签证书身份
  ETUDPSocket.swift          UDP 连接/监听、Syn/Sack 建连、按 conn_id 解复用
  ETPeerLink.swift           握手（legacy/secure）、Ping/Pong、加密收发、RPC
  ETNoise.swift              Noise_XX / Noise_IK 状态机（snow 兼容）+ HMAC/HKDF 原语
  ETSecureHandshake.swift    secure mode 的 Noise 消息与 secret proof 校验
  ETRelayHandshake.swift     secure mode 的 relay 数据面：Noise_IK 握手、会话表、缓冲、密文转发
  ETSecureSession.swift      peer session 数据面 AEAD、epoch、重放窗口
  ETUDPSession.swift         共享 UDPSocket 上的 UDP 隧道解复用（打洞复用同一端口）
  ETDirectConnector.swift    DirectConnectorRpc 服务端 + 候选地址直连拨号
  ETUDPHolePunch.swift       UdpHolePunchRpc 服务端/客户端、打洞包、对称 NAT 多端口
  ETPeerCenter.swift         PeerCenterRpc 客户端周期任务 + center 服务端
  ETKCP.swift                KCP ARQ 核心（官方 kcp-sys/ikcp.c 的逐行移植）
  ETKCPEndpoint.swift        KCP 会话层：14 字节会话头、SYN/SYN-ACK/ACK|DATA FSM、PING/PONG、conv 表
  ETKCPProxy.swift           KCP 代理：源侧 TCP 终结（SYN-ACK/ACK/窗口/重传/FIN）、目的侧拨真实 TCP、KcpConnData、能力协商
  ETWireEngine.swift         节点：路由表、OSPF 同步、数据转发、NAT、P2P 调度、KCP 代理接入、running_info
```

`ne/Merged/EasyTierEngine.swift` 仍然实现 `TunnelEngine`，只是内核从
`MeshEngine`（自有协议）换成了 `ETWireEngine`；`Profile.Proxy.schema` 未改动。

## 3. 验证（不启动 SDP 的 VPN/NE）

```bash
EASYTIER_CORE=/path/to/easytier-core ./scripts/run-easytier-wire-interop.sh
```

脚本做的事：

1. `swiftc` 编译 `Vendor/SpotierCore` + `Tools/EasyTierWireInteropTest.swift`；
2. 起官方节点：`easytier-core --no-tun -i 10.144.144.1/24 -n 127.0.0.1/32 --network-name wire-interop --network-secret wire-secret -l tcp://0.0.0.0:11220`；
3. 起两个 Swift 节点（`10.144.144.2`、`10.144.144.3`），都 TCP 连官方节点；
4. A 向 B 发 ICMP Echo，并向 B 的 `UDP:9999` 服务发数据报；B 在用户态回包；
5. 断言 A 收到 ICMP 与 UDP 回包，并打印官方 `easytier-cli route`。

P2P 直连 / NAT 打洞用专门的脚本验证（官方 relay + 两个 Swift 节点）：

```bash
EASYTIER_CORE=/path/to/easytier-core ./scripts/run-easytier-wire-p2p-interop.sh
```

脚本内含一个最小 STUN 服务器（`scripts/easytier-stun-server.py`，两个本地
端口模拟两个 STUN server），跑三个场景：

1. **DirectConnector 场景**：两个 Swift 节点都监听 `udp://`。A 通过 relay
   向 B 发 `GetIpList`，拿到 `udp://0.0.0.0:<port>` 后展开为实际地址并拨号，
   建立直连 UDP peer link；官方 `route` 显示 DIRECT，`peer-center` 能看到两个
   Swift 节点互为 direct。
2. **UDP 打洞场景**：两个 Swift 节点都**不监听**。`GetIpList` 没有候选，于是
   走 `UdpHolePunchRpc`：A 请 B `SelectPunchListener`（B 现场创建打洞 socket
   并用 STUN 得到 `mapped=ip:port`）→ A 从新 socket 向 B 的 mapped 地址发
   `HolePunch` 并请 B `SendPunchPacketCone` 回打 → A 收到打洞包后从**同一个
   socket** 发 `Syn` → B 的打洞监听 accept，直连建立。
3. **回退场景**：双方都不监听、也不配 STUN，打洞不可用；断言日志明确写出
   `未配置 STUN` / `回退中继转发`，且 ICMP 仍经 relay 互通。

每个场景在直连建立后杀掉官方 relay 进程，两个节点的 ICMP 仍继续互通
（日志里的 `repliesAfterRelayDown`），证明数据面已经切到 P2P 而不是继续走中继。
打洞/直连失败时引擎会打印 `P2P：... 回退中继转发；Ns 后重试`，不会静默退回。

secure mode（Noise_XX）用另一个脚本验证：

```bash
EASYTIER_CORE=/path/to/easytier-core ./scripts/run-easytier-wire-secure-interop.sh
```

脚本做的事：官方节点加 `--secure-mode` 起在 `tcp://127.0.0.1:21220`；两个
Swift 节点都以 `secureMode: true` 启动，B 连官方、A 同时连官方与 B；然后
断言 A/B 之间的双向 ICMP/UDP、官方 `route` 里的 `DIRECT`，以及错误
network secret / 空 secret 被拒绝。

WebSocket 传输用另一个脚本验证（`ws://` 与 `wss://` 都覆盖）：

```bash
EASYTIER_CORE=/path/to/easytier-core ./scripts/run-easytier-wire-ws-interop.sh
```

脚本跑三个场景：官方 `-l ws://127.0.0.1:21240` 监听、两个 Swift 节点
（一个再监听 `ws://`）接入，断言 ICMP/UDP 与官方 `tunnel=ws`；Swift 监听
`ws://`、官方用 `-p ws://` 接入，断言官方日志 `tunnel_type: "ws"` 且经官方
子网代理的 UDP 服务可访问；再以 `wss://` 重跑官方监听 + Swift 双向接入
（官方自签证书 + Swift 现场生成的自签证书互认）。

QUIC 传输用另一个脚本验证（两个方向）：

```bash
EASYTIER_CORE=/path/to/easytier-core ./scripts/run-easytier-wire-quic-interop.sh
```

脚本跑两个场景：官方 `-l quic://127.0.0.1:21250` 监听、两个 Swift 节点以
`quic://` 接入，断言官方 `easytier-cli peer` 的 tunnel 列是 `quic` 且双向
ICMP/UDP:9999 通；再让 Swift 监听 `quic://0.0.0.0:23025`、官方用
`-p quic://127.0.0.1:23025` 接入，断言官方日志 `tunnel_type: "quic"` 且经官方
子网代理的 UDP 服务可用。

WireGuard 传输用另一个脚本验证（三个场景）：

```bash
EASYTIER_CORE=/path/to/easytier-core ./scripts/run-easytier-wire-wg-interop.sh
```

脚本跑三个场景：

1. 官方 `-l wg://127.0.0.1:21270` 监听、两个 Swift 节点以 `wg://` 接入
   （都不监听），断言官方 `easytier-cli peer` 的 tunnel 列是 `wg`、A 的
   ICMP 与 UDP:9999 服务往返正常。
2. Swift 监听 `wg://0.0.0.0:23020`、官方用
   `--no-listener -p wg://127.0.0.1:23020` 接入，断言官方日志
   `tunnel_type: "wg"` 且 Swift 侧经官方子网代理的 UDP 服务可用。
3. 官方只监听 TCP 作 relay，Swift B 监听 `wg://0.0.0.0:23030`，A 只连
   relay；断言 A 通过 `DirectConnectorRpc` 拿到 B 的
   `wg://0.0.0.0:23030`、展开为实际地址后建立直连，日志为
   `P2P：wg 直连成功 peer=... via wg://...` 与
   `已切到直连（cost=1，后续数据不再经 relay）`。

secure mode 的 relay 数据面（两个 Swift 节点都不监听、强制经官方节点中继）
用另一个脚本验证：

```bash
EASYTIER_CORE=/path/to/easytier-core ./scripts/run-easytier-wire-relay-interop.sh
```

脚本跑两个场景：

1. 官方 `--secure-mode` 节点监听 `tcp://127.0.0.1:21250`，两个 Swift 节点都
   以 secure mode 接入并**不监听**（listener 传 `-`）。A 向 B 发 ICMP/UDP 时
   A 先和 B 做 `RelayHandshake`（Noise_IK），握手期间的数据包会缓冲，会话建立
   后补发；官方节点只按 `to_peer_id` 转发密文。
2. 再用一个**官方 secure 节点**（`--no-listener`、`-n 127.0.0.1/32`）作
   relay 会话的 responder：Swift A 经官方中继向它发 UDP，双方用 Noise_IK
   建会话，官方节点解密后 NAT 到主机 UDP:9999。这一场景用 snow 的 responder
   校验了 Swift 的 Noise_IK 是否逐字节兼容（ICMP 不是官方子网代理的服务，
   脚本只断言 UDP 回包）。

KCP 代理（官方 `--enable-kcp-proxy` 的 TCP-over-KCP，不是 transport）用另一个
脚本验证：

```bash
EASYTIER_CORE=/path/to/easytier-core ./scripts/run-easytier-wire-kcp-proxy-interop.sh
```

脚本覆盖四个场景（不需要 TUN，也不启动 SDP 的 VPN/NE）：

1. **Swift↔Swift**：官方节点只做中继；Swift B 的 KCP 目的侧把
   `KcpConnData.dst` 映射到本机 `127.0.0.1:<echo>` 并拨真实 TCP；Swift A
   开启 KCP 代理，向 B 的虚拟 IP 发 120KB TCP 流，回显逐字节一致。
2. **官方节点作 KCP 目的端**：官方 `--enable-kcp-proxy -n 127.0.0.1/32` 导出
   本机 TCP 服务，Swift A 的 SYN 被 KCP 代理接管，KCP 流由官方 `kcp-sys`
   接受、解析 `KcpConnData` 后拨 `127.0.0.1:9998` —— 验证会话头、FSM、
   KCP 段与 `KcpConnData` 都与官方逐字节互通。
3. **回退路径**：官方节点加 `--disable-kcp-input`（feature flag
   `kcp_input=false`），Swift A 侧的 `allowsKCPTo` 判定不支持并打印
   `目的 peer=... 不支持 KCP，回退 TCP`，TCP 传输仍然完成（`kcpFlows=0`）。
4. **丢包对比**：官方节点做中继/目的端，A 与官方之间插入
   `scripts/kcp_lossy_udp.py`（8% 丢包 + 0~10ms 抖动，前 4 秒 warmup 保证
   peer 链路先握手）。同一笔 120KB TCP 传输分别开/关 A 的 KCP 代理：多次
   运行中开启 157–379ms、KCP 重传 47–49 次、TCP 层 0 次重传；关闭
   4167–5664ms、TCP 层 105–111 次重传。两轮目的端相同（官方 TcpProxy），
   只有 KCP 一个变量。

注意：官方节点的 KCP 源侧（`KcpSrc` 的发送端）需要 TUN 里的本地 TCP 包触发，
本机没有 root 权限创建 utun，因此「官方开启 KCP、Swift 未开启」的反向回退
只能用场景 3 的对称逻辑验证（`kcp_input` 的检查代码路径相同）；官方源侧
`--enable-kcp-proxy` 的行为没有端到端跑过。

UDP 传输用另一个脚本验证（官方只开 `udp://` 监听）：

```bash
EASYTIER_CORE=/path/to/easytier-core ./scripts/run-easytier-wire-udp-interop.sh
```

脚本起本机 UDP:9999 与 TCP:9998 服务；官方节点只监听
`udp://127.0.0.1:21230` 并导出 `127.0.0.1/32`；Swift B 用 `udp://` 连官方并
监听 `udp://0.0.0.0:23013`，Swift A 用 `udp://` 连官方与 B。A 向 B 发
ICMP/UDP，并通过对官方子网代理的裸 TCP 握手（SYN/SYN-ACK/ACK + 数据）
访问 `127.0.0.1:9998`。

已实测结果（2026-11-15，官方 2.6.4-8428a89d）：

- 官方 `easytier-cli peer` 能看到两个 Swift 节点，`route` 里有
  `10.144.144.2/24`、`10.144.144.3/24`，next hop 为 `DIRECT`；
- Swift A 发出的 ICMP 与 UDP 数据报经官方节点转发到 B，B 的回包再经官方节点
  回到 A（**双向**，官方节点在数据路径上）；
- 两个 Swift 节点都能从官方节点的 OSPF 同步里学到对方的虚拟 IP；
- **TCP 直连也已验证**：A 额外 dial B 的 TCP listener，B 侧出现 inbound
  链接，A 的路由表优先走直连（不经官方节点）；
- **访问官方节点侧服务也已验证**：官方节点用 `-n 127.0.0.1/32` 导出子网代理，
  Swift 节点把目的为 `127.0.0.1:9999` 的 UDP 包发给官方节点，官方节点 NAT 到
  主机 loopback 上的 UDP echo，回包从 `10.144.144.1` 回到 Swift 节点。
- **UDP 传输已实测**：官方节点只监听 `udp://127.0.0.1:21230`，两个 Swift
  节点通过 `udp://` 接入（`easytier-cli peer` 的 tunnel 列显示 `udp`），
  A/B 之间还建立了直连 UDP 隧道；双向 ICMP、UDP:9999 服务、以及经官方
  子网代理的 TCP:9998 服务（裸 TCP 握手 + 数据）都通，官方 `route` 显示
  `DIRECT`。
- **WebSocket 已实测**（`run-easytier-wire-ws-interop.sh`，2026-11-15，官方
  2.6.4-8428a89d）：官方 `-l ws://127.0.0.1:21240` 时两个 Swift 节点以
  `ws://` 接入（`easytier-cli peer` 的 tunnel 列显示 `ws`），A 还直连 B 的
  `ws://` 监听；ICMP 与 UDP:9999 服务往返正常。反过来 Swift 监听
  `ws://0.0.0.0:23024`、官方 `-p ws://...` 接入时，官方侧日志
  `tunnel_type: "ws"` 且经官方子网代理的 UDP 服务可用。`wss://` 同样双向
  验证：官方 `-l wss://127.0.0.1:21242`（rustls 自签证书）与 Swift 现场
  生成的自签证书互认，A/B 的 `tunnel=wss` 且 ICMP/UDP 正常。
- **secure mode 的 relay 数据面已实测**
  （`run-easytier-wire-relay-interop.sh`，2026-11-15，官方 2.6.4-8428a89d）：
  官方节点 `--secure-mode` 监听 TCP 作中继，两个 Swift 节点都以 secure mode
  接入且**不监听**（B 日志 `没有可用的 listener（对端未监听）`，证明没有
  直连）。A 侧先出现 `relay 会话建立 peer=... action=create generation=1`，
  握手期间缓冲了 2 个数据包并 `relay 会话建立后发送缓冲数据包`；B 侧出现
  `relay 会话应答 peer=...(action=create)`；随后双向 ICMP 与 UDP:9999 服务
  全部通（results: sent=10 replies=9 udpReplies=5），P2P 尝试失败后持续
  回退中继。另用官方 secure 节点作 responder（`--no-listener` 且经官方中继
  连接），Swift 侧 `relay 会话建立 peer=... action=create` 后连续收到 4 个
  经官方加密的 UDP 回包（`udpReplies=4`），证明 Noise_IK 与 snow 的
  responder 逐字节兼容，且两个方向的数据面 AEAD 都对得上。
- **secure mode 已实测**：官方 `--secure-mode` 节点与两个 Swift Secure 节点
  完成 Noise_XX（官方侧 `new peer connection added`，Swift 侧打印 Noise 静态
  公钥），A/B 直连链路上的双向 ICMP 与 UDP 服务都通；官方 `easytier-cli route`
  对两个 Swift 节点显示 `DIRECT`。错误 secret 时 Swift 侧报
  `服务端 network secret proof 校验失败`，空 secret 报
  `secure mode 需要 network secret`，均未建立连接。
- **QUIC 已实测**（`run-easytier-wire-quic-interop.sh`，2026-11-15，官方
  2.6.4-8428a89d）：官方 `-l quic://127.0.0.1:21250` 时两个 Swift 节点以
  `quic://` 接入，`easytier-cli peer` 的 tunnel 列两行都是 `quic`，A 的
  `results: sent=8 replies=7 udpReplies=4`（ICMP 与 UDP:9999 往返）；反过来
  Swift 监听 `quic://0.0.0.0:23025`、官方 `-p quic://127.0.0.1:23025`
  接入时，官方日志 `tunnel_type: "quic"`，Swift 侧 `链路建立 ... (inbound)`，
  经官方子网代理的 UDP 回包 `udpReplies=2`；服务端 Handshake 包零重传。
- **WireGuard 已实测**（`run-easytier-wire-wg-interop.sh`，2026-11-16，官方
  2.6.4-8428a89d）：官方 `-l wg://127.0.0.1:21270` 时两个 Swift 节点以
  `wg://` 接入，`easytier-cli peer` 的 tunnel 列两行都是 `wg`，官方日志每条
  `PeerConnInfo` 的 `tunnel_type: "wg"`；A 的
  `results: sent=8 replies=7 udpReplies=4`，官方 `route` 对两个 Swift 节点
  显示 `DIRECT`。反过来 Swift 监听 `wg://0.0.0.0:23020`、官方
  `--no-listener -p wg://127.0.0.1:23020` 接入时，Swift 侧
  `链路建立 peer=... wg://...` 并收到经官方子网代理的 UDP 回包
  （`udpReplies=2`）。另测了官方只监听 TCP、Swift B 监听 `wg://` 的 P2P
  场景（脚本第三个场景）：A 通过 `DirectConnectorRpc` 拿到 B 的
  `wg://0.0.0.0:23030`，展开为 `wg://127.0.0.1:23030` 后建立直连并打印
  `P2P：wg 直连成功 ... 已切到直连`，后续 ICMP/UDP 不再经官方 relay。

- **P2P 直连与 UDP 打洞已实测**（`run-easytier-wire-p2p-interop.sh`，
  2026-11-15，官方 2.6.4-8428a89d）：
  - DirectConnector 场景（双方监听 `udp://`）：官方 `route` 对两个 Swift 节点
    显示 `DIRECT`，`easytier-cli peer-center` 显示三个节点两两 direct；直连
    建立后杀掉官方 relay，A/B 的 ICMP 仍持续，`repliesAfterRelayDown` 均为
    107。
  - 打洞场景（双方都不监听）：日志先出现
    `没有可用的 listener（对端未监听）`，随后 `创建打洞监听
    mapped=127.0.0.1:<port>`、`UDP 打洞（cone↔cone）成功`，`peer-center`
    同样显示 A↔B direct；杀 relay 后 `repliesAfterRelayDown` 均为 111。
  - 回退场景（无 listener、无 STUN）：日志出现
    `未配置 STUN，跳过 UDP 打洞`、`回退中继转发；5s 后重试`，数据仍经 relay
    互通（replies=48），证明失败路径不静默且保持可用。
  - 连接建立前后的路由代价：直连链路 cost=1；`running_info` 的
    `next_hop_peer_id` 指向对端本身（不再指向 relay）。

- **KCP 代理已实测**（`run-easytier-wire-kcp-proxy-interop.sh`，2026-11-16，
  官方 2.6.4-8428a89d）：Swift↔Swift 120KB TCP 经 KCP 17ms 完成；官方作
  KCP 目的端 12ms 完成（KcpSrc/KcpDst 与 kcp-sys 互通）；官方
  `--disable-kcp-input` 时 Swift 源打印回退日志并回退普通 TCP（2.0s 完成，
  `kcpFlows=0`）；8% 丢包 + 抖动下 KCP 开启 157–379ms / KCP 重传 47–49 次 /
  TCP 层 0 次重传，关闭 KCP 时 4167–5664ms / TCP 层 105–111 次重传。Release 构建
  （`CODE_SIGNING_ALLOWED=NO`，`CONFIGURATION_BUILD_DIR=build/et-kcpproxy`）
  通过。

## 4. 未实现 / 未验证

- **已于 2026-11-27 补齐（ET5–ET9 全部完成）**：
  - **ET5 切网/唤醒统一复位**：`ETWireEngine.resetForNetworkChange()` 接入 `TunnelEngine` 协议并在 `MergedProvider.resetNetworkState` 中统一触发，关闭旧链路、清空 NAT 缓存与 P2P 退避并立刻重拨。
  - **ET6 KCP 代理源侧 TCP Window Scale（RFC 7323）**：`ETKCPProxy` 解析 SYN WScale、SYN-ACK 协商回复（SYN/SYN-ACK 本身窗口不缩放），客户端支持时接收窗提至 1 MiB、`appWindow` 扩展为 `UInt32` 突破 64 KB 吞吐瓶颈。
  - **ET7 `DirectConnector` 补 `quic://` 直连**：候选优先级 `udp > quic > wg > tcp > ws/wss`。
  - **ET8 Secure Mode 补齐**：Noise_XX 直连握手接入 `ETSecureSessionStore` 的 Join/Sync/Create（双向同时互拨保持一致 generation 零解密失败）、`ETWireEngine.tick()` 每 10s 清理超过 30s 空闲的非直连 relay session、支持 `trustedPeerPublicKeys` 公钥 Pin 与无 secret 的 SharedNode/Credential 模式。
  - **ET9 NAT 穿透增强**：`NATPortMapper` 实现 RFC 6886 NAT-PMP 与 UPnP IGD SSDP/SOAP（启动/切网异步映射 UDP/TCP 端口写入 `configuredMappedListeners`，每 30 分钟续期、停机释放）；`ETTCPHolePunchServer`/`Client` 按官方 v2.6.4 `TcpHolePunchRpc/ExchangeMappedAddr`（method 1）实现 `SO_REUSEADDR`+`SO_REUSEPORT` TCP 同时打开并接入 `ETWireEngine.attemptP2P`。

### 传输支持范围

| 传输 / 功能 | 本项目 | 官方 | 说明 |
| --- | --- | --- | --- |
| `tcp://` | ✅ | ✅ | 已与官方 v2.6.4 双向互通 |
| `udp://` | ✅ | ✅ | 已与官方互通（Syn/Sack 建连、按 conn_id 解复用） |
| `ws://` / `wss://` | ✅ | ✅ | 已与官方互通；wss 用 Network.framework TLS，服务端现场自签 P-256 证书（与官方 rustls + rcgen 行为一致） |
| `quic://` | ✅ | ✅ | 官方用 `quinn-plaintext`，不是 TLS QUIC；本项目用 SwiftQUIC 的 plaintext 模式对齐（见下） |
| `wg://` | ✅ | ✅ | 已与官方 v2.6.4 双向互通（`run-easytier-wire-wg-interop.sh`）：官方监听 + Swift 接入、Swift 监听 + 官方 `-p`、以及 P2P 直连都验证过。实现的是官方 `tunnel/wireguard.rs` 的内部模式（Noise IK + 假 IPv4 头 + ZCPacket）；官方的 WireGuard **VPN portal**（`--vpn-portal`，外部客户端模式）没有实现 |
| `faketcp` | ❌ 未实现 | ✅ 官方 transport | 官方按平台提供 BPF（Linux / macOS）与 WinDivert（Windows）后端；依赖原始套接字/BPF 权限，跨平台兼容性与实际可用性需按版本与系统验证，macOS 存在已报告的 faketcp 连接问题。本项目未实现，配置里遇到时明确报错 |
| KCP（代理） | ✅ 已实现 | ✅ 非 transport | 官方通过 `--enable-kcp-proxy` 把虚拟网内的 **TCP 流**代理成 KCP；本项目按 `gateway/kcp_proxy.rs` 实现会话层、源侧 TCP 终结与目的侧拨号（`ETKCP.swift`/`ETKCPEndpoint.swift`/`ETKCPProxy.swift`），已验证与官方 kcp-sys 互通。`--disable-kcp-input` = 拒绝别的节点经 KCP 代理向本节点发 TCP 流（仍可发起），`--disable-relay-kcp` = 不替别人转发 KCP 段。它不是 `tcp://`/`udp://` 那样的 peer/listener transport |
- **QUIC 传输已实现**（`quic://`，`ETQUICTransport.swift` + SwiftQUIC
  `Configuration.plaintext`）。官方 v2.6.4 的 `easytier/Cargo.toml` 用
  `quinn-plaintext = 0.3.0`（feature `quic`），`tunnel/quic.rs` 里服务端/
  客户端分别是 `quinn_plaintext::server_config()` / `client_config()`；
  整个 `easytier/src` 没有 ALPN 设置。所以 `quic://` 不是 RFC 9001 的
  TLS QUIC：CRYPTO 帧里是**裸 transport parameters**，`PacketKey::tag_len()
  = 8` 且 tag 是 SeaHash(header+payload)，`HeaderKey::sample_size() = 0`。
  Swift 侧实现要点（详见 `docs/SWIFT-QUIC.md`）：
  - `QUICPlaintextHandshakeProvider` 只交换 TP，`QUICPacketProtection.plaintext()`
    用 SeaHash 8 字节 tag、不做头保护；
  - quinn 会在随机 10..1000 个 1-RTT 包后翻转 Key Phase，plaintext 接收侧
    按包头实际字节校验 tag、忽略 Key Phase，否则会把对端翻转后的包全丢掉；
  - Initial 数据报要精确补齐到 1200（Length varint 跨 63 会多 1 字节；
    官方 endpoint 的 `max_udp_payload_size(1200)` 会截断 1201 字节的包）；
  - `QUICPlaintextServer` 单 UDP 端口按 DCID 解复用多条连接；服务端要等
    客户端 ACK 完 Handshake flight 再发 `HANDSHAKE_DONE`，否则客户端会先
    丢弃 Handshake 密钥和待发 ACK，服务端永远收不到 ACK。
  - 边界：未实现 QUIC Retry / 0-RTT / DATAGRAM / 连接迁移（官方 `quic://`
    也不用这些）；服务端一次只把对端发起的**双向流**交给上层的 EasyTier
    帧层（`tunnel/quic.rs` 每条连接只用一条 bidi 流）；P2P 的
    `DirectConnector` 已支持对端 `quic://` listener 直连（ET7）。
- **KCP 代理的边界**：
  - 源节点用一个**最小 TCP 终结栈**（20/24/28 字节头 + MSS 与 RFC 7323 Window Scale，无 SACK/时间戳）代替官方的 smoltcp；MSS 固定 1200（虚拟 MTU 1380）。
    顺序数据、ACK、缩放窗口（1 MiB）、FIN/RST、超时重传已覆盖，但没有拥塞控制、
    keepalive、URG 等。
  - 目的节点只把「目标 == 本机虚拟 IP」映射到 `127.0.0.1`；官方的
    `CidrSet` 子网映射（代理整个子网到真实地址）未实现，本项目的子网代理
    仍只做转发。
  - `no_relay_kcp` 只按 OSPF 路由表判断下一跳；与官方一样，中继节点收到
    KCP 包时不再二次确认。
  - KCP 会话 60 秒无包回收、空闲 TCP 流 300 秒回收；官方 30 秒 evict
    relay session 的语义未对齐（KCP 侧官方也是 60 秒）。
  - 官方 v2.6.4 的 `kcp-sys` 实际没有使用 `set_kcp_config_factory` 的
    interval（`KcpConnection::new` 直接 `new_turbo`），所以官方节点用 10ms；
    本项目按 `kcp_proxy.rs` 的意图用 5ms。interval 只影响本端 flush 节奏，
    不影响线格式。
  - 官方源侧 `--enable-kcp-proxy`（需要 TUN 触发）与 Swift 目的端的组合
    未端到端验证：本机无 root，无法创建 utun。
- **relay 的失败/重试边界**：握手 3 次、每次 5 秒超时，失败后丢弃缓冲包；
  双向同时发起时按 peer id 决胜（较小者当 initiator）；非直连空闲会话已按
  官方 30 秒 evict idle 清理（ET8）。
- UDP 与官方一致，不做应用层分片；单包上限 2000 字节。MTU 1380 时
  IP 包 + EasyTier/隧道头仍在限制内。
- **P2P 的边界**：
  - `DirectConnectorRpc` / `UdpHolePunchRpc` / `PeerCenterRpc` 的 wire 已按
    v2.6.4 对齐，失败会打印日志并回退中继；
  - **TCP 打洞（`TcpHolePunchRpc/ExchangeMappedAddr`）已实现（ET9）**：按官方 v2.6.4 线格式交换映射地址并执行 `SO_REUSEADDR`+`SO_REUSEPORT` TCP 同时打开（按 `peerID` 判定 client/server 角色，受 `disableTCPHolePunching` 控制）；
  - **UPnP/NAT-PMP 端口映射已实现（ET9）**：支持 NAT-PMP (RFC 6886) 与 UPnP IGD SSDP/SOAP，失败/超时（≤2s）静默退回 STUN；
  - **IPv6 打洞未实现**（`V6HolePunch`、public IPv6 候选都跳过）；
  - **对称 NAT 的 birthday attack 只做了实现级对齐，未在真实对称 NAT 下端到
    端验证**：`SendPunchPacketHardSym` / `SendPunchPacketEasySym` /
    `SendPunchPacketBothEasySym` 的报文、端口预测、84/25 端口簇都按官方实现，
    但本机没有可用的真实 NAT 环境，端到端只验证了 cone↔cone；
  - 官方 `--disable-udp-hole-punching` 等开关只映射了 `disableP2P` /
    `disableUDPHolePunching`，`lazy-p2p` / `need-p2p` 的流量触发策略未实现
    （有路由就会尝试直连）。
- **子网代理内核 NAT / 出口节点 / IPv6 / 多网络实例**：未实现（客户端模式不支持 `enable-exit-node` / `virtual-ipv6`，配置时显式记录日志）。
- **已于 2026-11-27 补齐（ET1–ET4）**：OSPF 两阶段最少跳数 Dijkstra 与 `--latency-first` 选路（含 `avoid_relay_data` 权重惩罚）、legacy 数据面多算法（`aes-gcm` / `aes-256-gcm` / `chacha20` / `disable-encryption`）、`p2p-only` 拦截、`EasyTierEngine` 批量投递、`--dhcp` 动态 IPv4 分配与冲突避让、以及 Foreign Network 公共中继客户端接入（`is_public_server` 明文 RPC）。
- `running_info` 只输出 App 需要的字段（虚拟 IP、routes、peers.latency），不是
  官方完整字段集。
- App 内的 `xcodebuild ... -allowProvisioningUpdates` 需要 Xcode 已登录开发者
  账号；本机沙箱没有账号时会停在签名阶段（详见交付说明）。
