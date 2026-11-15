# EasyTier 线级互通（Swift 实现）

`Vendor/SpotierCore` 原来是一套**自有线协议**（`spotier.v2.*` 域名派生、32 字节
帧头、自定义控制消息），与官方 EasyTier 节点不能互通。本文记录把它替换为
**官方 EasyTier v2.6.x 线协议** 的实现、验证方法与边界。

目标对端：官方 **v2.6.4**（GitHub 最新 release，`easytier-core 2.6.4-8428a89d`）。
源码对照：`github.com/EasyTier/EasyTier` 标签 `v2.6.4`。

## 1. 对齐的 wire 细节

| 层 | 官方实现 | Swift 实现 |
| --- | --- | --- |
| TCP 隧道帧 | `FramedReader`：4 字节小端长度 + ZCPacket，`max_packet_size=2000` | `ETTCPSocket.readPacket/writePacket` |
| UDP 隧道帧 | 8 字节 header（`conn_id u32 LE, msg_type u8, padding u8, len u16 LE`）+ ZCPacket；`Syn`/`Sack` 建连，`Data` 承载；单包上限 2000 | `ETUDPSocket` / `ETUDPListener` |
| WebSocket 隧道帧 | `tunnel/websocket.rs`：HTTP/1.1 Upgrade，之后每条**二进制消息承载整个 ZCPacket**（16 字节 peer header + payload，无 4 字节长度前缀）；`wss://` 用 rustls，服务端每次启动生成自签 localhost 证书，客户端跳过证书校验 | `ETWebSocketTunnel`、`ETWebSocketListener`；`wss://` 的 TLS 在 `ETTLSStream`（Network.framework，现场生成自签 P-256 证书，SNI 固定 `localhost`） |
| ZCPacket 头 | 16 字节小端：`from u32, to u32, type u8, flags u8, forward_counter u8, reserved u8, len u32` | `ETPeerHeader` |
| 包类型 | `Data=1, HandShake=2, Ping=4, Pong=5, RpcReq=8, RpcResp=9` | `ETPacketType` |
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
  ETTLSStream.swift          wss 的 TLS 字节流（Network.framework）+ 自签证书身份
  ETUDPSocket.swift          UDP 连接/监听、Syn/Sack 建连、按 conn_id 解复用
  ETPeerLink.swift           握手（legacy/secure）、Ping/Pong、加密收发、RPC
  ETNoise.swift              Noise_XX 状态机（snow 兼容）+ HMAC/HKDF 原语
  ETSecureHandshake.swift    secure mode 的 Noise 消息与 secret proof 校验
  ETSecureSession.swift      peer session 数据面 AEAD、epoch、重放窗口
  ETUDPSession.swift         共享 UDPSocket 上的 UDP 隧道解复用（打洞复用同一端口）
  ETDirectConnector.swift    DirectConnectorRpc 服务端 + 候选地址直连拨号
  ETUDPHolePunch.swift       UdpHolePunchRpc 服务端/客户端、打洞包、对称 NAT 多端口
  ETPeerCenter.swift         PeerCenterRpc 客户端周期任务 + center 服务端
  ETWireEngine.swift         节点：路由表、OSPF 同步、数据转发、NAT、P2P 调度、running_info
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
- **secure mode 已实测**：官方 `--secure-mode` 节点与两个 Swift Secure 节点
  完成 Noise_XX（官方侧 `new peer connection added`，Swift 侧打印 Noise 静态
  公钥），A/B 直连链路上的双向 ICMP 与 UDP 服务都通；官方 `easytier-cli route`
  对两个 Swift 节点显示 `DIRECT`。错误 secret 时 Swift 侧报
  `服务端 network secret proof 校验失败`，空 secret 报
  `secure mode 需要 network secret`，均未建立连接。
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

## 4. 未实现 / 未验证

- **secure mode 的 credential / 共享节点**：只实现“同 network name + network
  secret”的 Admin↔Admin 路径；无 network secret、靠信任公钥列表鉴权的
  Credential/SharedNode、静态公钥 pin（`peer_public_key`）未实现。
- **secure mode 的 relay 数据面**：官方在 secure mode 下经中继发数据还会先做
  `RelayHandshake`（Noise_IK）建立端到端 relay session；本实现只对“直连 peer”
  的 session 加解密。两个 Swift 节点经官方节点中继且无直连链路时，数据面
  在 secure mode 下不会互通（路由/RPC 仍正常）；有直连链路时走直连。
- **KCP/QUIC/WireGuard 传输**：只实现 TCP/UDP/WebSocket。
  - **QUIC 未实现（协议不兼容）**：官方 v2.6.4 的 `quic://` 用
    `quinn-plaintext`（无 TLS、无 ALPN、8 字节 SeaHash 校验、无头保护），
    与 `SwiftQUIC` 的 TLS 1.3 QUIC 栈不是同一种线上协议，不能在
    `SwiftQUICConnection` 上直接复用；需要单独实现 plaintext QUIC 状态机
    （或给 SwiftQUIC 加 plaintext 模式）后才能对接。
- UDP 与官方一致，不做应用层分片；单包上限 2000 字节。MTU 1380 时
  IP 包 + EasyTier/隧道头仍在限制内。
- **P2P 的边界**：
  - `DirectConnectorRpc` / `UdpHolePunchRpc` / `PeerCenterRpc` 的 wire 已按
    v2.6.4 对齐，失败会打印日志并回退中继；
  - **TCP 打洞（`tcp_hole_punch.rs` / `TcpHolePunchRpc`）未实现**，只做 TCP
    直连（对端 listener 可达时）；
  - **UPnP/NAT-PMP 端口映射未实现**：打洞 listener 的 mapped 地址一律由
    STUN 得到；没有 UPnP 时官方会退回 STUN，本实现行为一致；
  - **IPv6 打洞未实现**（`V6HolePunch`、public IPv6 候选都跳过）；
  - **对称 NAT 的 birthday attack 只做了实现级对齐，未在真实对称 NAT 下端到
    端验证**：`SendPunchPacketHardSym` / `SendPunchPacketEasySym` /
    `SendPunchPacketBothEasySym` 的报文、端口预测、84/25 端口簇都按官方实现，
    但本机没有可用的真实 NAT 环境，端到端只验证了 cone↔cone；
  - 官方 `--disable-udp-hole-punching` 等开关只映射了 `disableP2P` /
    `disableUDPHolePunching`，`lazy-p2p` / `need-p2p` 的流量触发策略未实现
    （有路由就会尝试直连）。
- **子网代理内核 NAT / 出口节点 / IPv6 / 多网络实例**：未实现。
- `running_info` 只输出 App 需要的字段（虚拟 IP、routes、peers.latency），不是
  官方完整字段集。
- App 内的 `xcodebuild ... -allowProvisioningUpdates` 需要 Xcode 已登录开发者
  账号；本机沙箱没有账号时会停在签名阶段（详见交付说明）。
