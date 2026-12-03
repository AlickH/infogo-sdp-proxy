# 原生 Swift+C（WG / TS / ZT）传输性能实测与官方源码对比优化建议

日期：2026-12-03  
分支：`fix/proxy-lifecycle-crash`（基线提交 `367b6c5`）

---

## 1. 测试环境与测量口径

### 1.1 软硬件环境
- **本机客户端**：macOS 27.2.0（`RELEASE_ARM64_T6000` / Apple M1 Pro）
- **远端节点**：Ali VPS `101.132.140.150`（Linux 6.1.0 amd64）
  - 裸网 ICMP Ping（10 次）：`min = 25.06 ms` / `avg = 38.78 ms` / `max = 95.18 ms` / 0% 丢包
- **编译器与优化**：
  - 共享 C 密码学底座 [NativeCryptoC.c](file:///Users/alick/Developer/infogo-sdp-proxy/ne/Proxy/Core/NativeCryptoC.c)：`xcrun clang -O3 -c`
  - 原生 Swift 协议栈与基准探针 [NativeProtoBench.swift](file:///Users/alick/Developer/infogo-sdp-proxy/build/native-proto-bench/NativeProtoBench.swift)：`xcrun swiftc -O`
- **远端辅助服务端**：Go 交叉编译二进制（`linux/amd64`），提供 `udp-tcp-bench`、`disco-fwd`、`zt-peer` 三种测试模式，配合临时内核 `wg_bench`（MTU 1420）与临时 `derper`（Let's Encrypt 真证书 `test.663407.xyz:33449`）；测试结束后已全部清理，生产服务未受影响。

### 1.2 测量口径
- **载荷**：默认全部使用**不可压缩随机字节**（本地 1280B 大包 / 64B 小包；远端 UDP 1200B 载荷），避免压缩算法虚高真实通用流量吞吐；ZeroTier 额外加测全零可压缩载荷作 LZ4 对照。
- **原始日志**：
  - 本地回环：[local-results.txt](file:///Users/alick/Developer/infogo-sdp-proxy/build/native-proto-bench/local-results.txt)
  - 远端实测：[remote-results.txt](file:///Users/alick/Developer/infogo-sdp-proxy/build/native-proto-bench/remote-results.txt)

---

## 2. 本地回环极限传输性能

| 协议 / 场景 | 载荷 | 吞吐 | PPS | 丢包率 | 平均 RTT | 进程 CPU |
|---|---:|---:|---:|---:|---:|---:|
| **WireGuard 内存回环**（纯加解密+队列极限） | 1280B | **891.41 Mbps** (106.26 MB/s) | 87,051 | 0.00% | — | 97.9% |
| **WireGuard 内存回环**（小包极限） | 64B | 74.07 Mbps (8.83 MB/s) | **144,671** | 0.00% | — | 99.8% |
| **WireGuard `127.0.0.1` UDP 单向** | 1280B | **507.30 Mbps** (60.47 MB/s) | 49,541 | 0.00% | — | 171.1% |
| **WireGuard `127.0.0.1` UDP 双向窗口(64)** | 1280B | 508.22 Mbps (60.59 MB/s) | 49,631 | 5.21% | 52.71 ms | 228.2% |
| **WireGuard `127.0.0.1` UDP 小包** | 64B | 30.14 Mbps (3.59 MB/s) | 58,871 | 0.00% | — | 168.0% |
| **Tailscale DISCO 直连 UDP 单向** | 1280B | **511.18 Mbps** (60.94 MB/s) | 49,920 | 0.00% | — | 172.3% |
| **Tailscale DISCO 直连 UDP 双向窗口(64)** | 1280B | 512.66 Mbps (61.11 MB/s) | 50,065 | 6.25% | 56.01 ms | 227.9% |
| **Tailscale DISCO 直连 UDP 小包** | 64B | 30.70 Mbps (3.66 MB/s) | **59,962** | 0.00% | — | 169.0% |
| **Tailscale `ts2021` Noise 帧**（控制面参考） | 1280B | 1188.52 Mbps (141.68 MB/s) | 116,067 | 0.00% | — | 99.6% |
| **Tailscale `ts2021` Noise 帧**（控制面参考） | 4077B | **1805.87 Mbps** (215.28 MB/s) | 55,367 | 0.00% | — | 100.0% |
| **ZeroTier `127.0.0.1` UDP 单向（随机载荷）** | 1280B | **239.42 Mbps** (28.54 MB/s) | 23,380 | 0.00% | — | 178.7% |
| **ZeroTier `127.0.0.1` UDP 双向窗口(64)** | 1280B | 250.43 Mbps (29.85 MB/s) | 24,456 | 35.47% | 173.23 ms | 240.3% |
| **ZeroTier `127.0.0.1` UDP 小包（随机载荷）** | 64B | 27.75 Mbps (3.31 MB/s) | 54,196 | 0.00% | — | 163.2% |
| **ZeroTier `127.0.0.1` UDP 单向（全零可压缩）** | 1280B | **467.55 Mbps** (55.74 MB/s) | 45,659 | 0.00% | — | 171.7% |

---

## 3. Mac ↔ Ali VPS (`101.132.140.150`) 远端传输性能

### 3.1 裸网基线（`iperf3` 直连公网）
- **TCP 下行 (`-R`)**：**108 Mbps**（sender 111 Mbps，0 retrans）
- **TCP 上行**：**21.7 Mbps**（receiver 21.7 Mbps，受限于本机宽带上行带宽 ~23–25 Mbps）
- **UDP 下行 (`-b 200M`)**：**128 Mbps**（8.4% 丢包）
- **UDP 上行 (`-b 200M`)**：**23.7 Mbps**（87% 丢包，上行物理链路瓶颈）

### 3.2 隧道协议实测对比

| 协议 / 路径 | 隧道 RTT | L3 UDP 下行 (50M / 100M) | L3 UDP 上行 (50M / 100M) | L4 TCP (`WGNetstack`) |
|---|---:|---:|---:|---:|
| **WireGuard**（对端内核 `wg_bench`） | — *(注1)* | **49.93 Mbps** / **96.74 Mbps** | **24.17 Mbps** / **23.54 Mbps** | 上行 **9.56 Mbps** / 下行 **7.66 Mbps** |
| **Tailscale DISCO Direct**（经 `disco-fwd` → `wg_bench`） | **50.49 ms** | **48.83 Mbps** / **99.80 Mbps** | **16.23 Mbps** / **19.36 Mbps** | 上行 dial 失败 / 下行 **7.14 Mbps** |
| **Tailscale DERP Relay**（双端经 Ali `derper :33449` LE TLS 转发） | — | 双向 Echo(Win32): **4.16 Mbps** (406 pps, 61.2% 丢包)<br>Oneway 突发: 120.62 Mbps (315/2000 收包) | *(同一双向中继路径)* | — |
| **ZeroTier VL1/VL2**（对端 `zt-peer`） | **49.40 ms** | **50.05 Mbps** / **99.87 Mbps** | **23.86 Mbps** / **23.58 Mbps** | — *(ZT 无内置 TCP 栈)* |

> 注 1：`Remote-WG` 本次握手探针发送了 `PING:0` 导致 RTT 统计混入系统 uptime（后续已加 `ts > 0` 过滤修复，`TS-Direct` 与 `ZT` 实测平均 RTT 分别为 `50.49 ms` 和 `49.40 ms`）。

---

## 4. 实测瓶颈摘要

1. **WG 与 TS Direct 数据面零额外开销、公网可跑满 100 Mbps 下行**：DISCO 打洞直连后（`direct=true`），[TSMagicTransport](file:///Users/alick/Developer/infogo-sdp-proxy/ne/Proxy/Tailscale/Native/TSMagicTransport.swift) 直接复用 [WGUDPTransport](file:///Users/alick/Developer/infogo-sdp-proxy/ne/Proxy/WireGuard/Native/WGTransport.swift) 发送裸 WG 报文，本地回环（511 vs 507 Mbps）与公网下行（99.8 vs 96.7 Mbps）与原生 WG 一致。
2. **本地回环 510 Mbps 天花板**：纯内存 WG 可达 **891 Mbps**（单核 97.9%），套上 `WGUDPTransport` 后降至 **~507 Mbps**，瓶颈在单线程 `recvfrom` 与每包 `sendto` syscall 及地址字符串/转换开销。
3. **ZeroTier 随机载荷仅为 WG 的 47%（239 vs 507 Mbps）**：每包强制调用 `compressIfSmaller()` 对不可压缩数据做 LZ4 尝试并伴随多次堆分配；对全零可压缩载荷立即恢复至 **467.55 Mbps**。公网下仍可跑满 100 Mbps 下行 / 24 Mbps 上行。
4. **TS DERP Relay 突发丢包高**：DERP 走单条 TCP/TLS 连接且数据往返 VPS 两次，无发送背压控制时高并发突发会触发 `derper` 发送队列丢包（84%），稳态双向约 **4.16 Mbps**。
5. **`WGNetstack` 公网 TCP 仅 7.1–9.6 Mbps**：单连接固定 64 KiB 接收窗口无 Window Scaling，在 ~40–50 ms 公网 RTT 下受限于 BDP（`65535 × 8 / 0.05s ≈ 10.5 Mbps`）。

---

## 5. 与官方源码实现对比及修正建议

### 5.1 WireGuard：Swift 实现 vs 官方 `wireguard-go`

| 维度 | 官方 `wireguard-go` 源码实现 | 我们的 Swift 实现现状 | 修正建议 |
|---|---|---|---|
| **UDP 批处理与零拷贝** | `conn/bind_std.go` 使用 `BatchSize` 批量收发 + `sync.Pool` 复用缓冲，降低 syscall 与内存分配 | [WGTransport.swift:130-160](file:///Users/alick/Developer/infogo-sdp-proxy/ne/Proxy/WireGuard/Native/WGTransport.swift#L130-L160) 单线程逐包 `recvfrom`/`sendto`，每包 `inet_ntop` + `String` 键查缓存 + `Data` 拷贝 | 缓存 `sockaddr_storage` 消除每包 `String`/`inet_ntop`；macOS 上改用 Darwin 原生 `recvmsg_x` / `sendmsg_x` 批量收发（16–32 包/批） |
| **多核并发加解密** | `device/send.go` & `receive.go` 多核 worker 并发执行 ChaCha20-Poly1305，per-peer ring buffer 保序 | [NativeWGDevice.swift:278-307](file:///Users/alick/Developer/infogo-sdp-proxy/ne/Proxy/WireGuard/Native/NativeWGDevice.swift#L278-L307) 与 [WGPeer.swift](file:///Users/alick/Developer/infogo-sdp-proxy/ne/Proxy/WireGuard/Native/WGPeer.swift) 持有 `peer.lock` 期间同步加解密，单 Peer 双向满速时收发线程互斥 | 将 ChaCha20-Poly1305 加解密移出 `peer.lock`（`WGKeypair` 密钥不可变，仅在分配 nonce / 检查 replay window 时短锁） |
| **用户态 TCP 栈 (`WGNetstack`)** | `tun/netstack` 复用完整 gVisor TCP/IP 栈（Window Scaling、SACK、CUBIC、乱序重组、Delayed ACK） | [WGNetstack.swift:341-578](file:///Users/alick/Developer/infogo-sdp-proxy/ne/Proxy/WireGuard/Native/WGNetstack.swift#L341-L578) 固定 64 KiB 窗口、丢弃乱序包、1.0 s 固定 RTO 每次仅重传 1 MSS、每包立回裸 ACK | **P0**：补齐 TCP Window Scaling（如 1 MiB 窗口）、32 段乱序重组缓冲、3-dupACK Fast Retransmit、动态 SRTT/RTO（下限 200 ms）与 Delayed ACK |

### 5.2 Tailscale：Swift 实现 vs 官方 `tailscale/tailscale` (`magicsock` / `netcheck` / `derp`)

| 维度 | 官方 `tailscale` 源码实现 | 我们的 Swift 实现现状 | 修正建议 |
|---|---|---|---|
| **STUN 探测与 `netcheck` 选区** | `net/netcheck` 并发探测所有 DERP 节点 STUN（UDP 3478），按实测 RTT 选最近 `HomeDERP` 并上报公网映射 `IP:Port` 填入 `CallMeMaybe` | [TSMagicTransport.swift:40](file:///Users/alick/Developer/infogo-sdp-proxy/ne/Proxy/Tailscale/Native/TSMagicTransport.swift#L40) `localEndpoints` 未经 STUN 探测填充；[TSMagicTransport.swift:74-75](file:///Users/alick/Developer/infogo-sdp-proxy/ne/Proxy/Tailscale/Native/TSMagicTransport.swift#L74-L75) 直接按 `RegionID` 排序选首个区域 | **P0**：补齐轻量 STUN Binding 探测（复用 `WGUDPTransport` 同一 UDP socket），填充 `localEndpoints` 提升 NAT-to-NAT 打洞率，并按 RTT 选最优 `homeRegionID` |
| **DISCO 路径择优与冷启动** | `wgengine/magicsock/endpoint.go` 按 Pong RTT 选 `bestAddr`；未直连前由 DERP 兜底首包 | [TSMagicTransport.swift:285-292](file:///Users/alick/Developer/infogo-sdp-proxy/ne/Proxy/Tailscale/Native/TSMagicTransport.swift#L285-L292) 谁最后回 Pong 就覆盖 `directEndpoint`；无 DERP 时首包握手被丢弃会触发 WG **5 秒冷却** | 记录候选地址 Pong RTT 选最低延迟路径；首次切入 `isDirect = true` 时立即重发最近一条缓存的 Handshake Initiation |
| **热路径与 DERP 背压** | `magicsock` 用定长 `[32]byte` 作 map key；`derphttp` 有界 `sendQueue` 满则丢包防 TCP 膨胀 | [TSMagicTransport.swift:128](file:///Users/alick/Developer/infogo-sdp-proxy/ne/Proxy/Tailscale/Native/TSMagicTransport.swift#L128) 每包解码 64 字符 hex；[TSRelayTransport.swift:157](file:///Users/alick/Developer/infogo-sdp-proxy/ne/Proxy/Tailscale/Native/TSRelayTransport.swift#L157) 每帧 `recvBuf.removeFirst` 造成 $O(N^2)$ 拷贝且发送无背压 | `.virtual` 直接携带 `Data`；DERP 接收改用 `readOffset` 游标；增加有界在途帧计数（上限 64–128 帧，超限丢包保延迟） |

### 5.3 ZeroTier：Swift 实现 vs 官方 `ZeroTierOne` (C++ `node/`)

| 维度 | 官方 `ZeroTierOne` 源码实现 | 我们的 Swift 实现现状 | 修正建议 |
|---|---|---|---|
| **对象池与 LZ4 压缩** | `node/Packet.hpp` 固定内联缓冲（零堆分配），`compress()` 复用静态缓冲且跳过无效压缩 | [ZTNode.swift:286](file:///Users/alick/Developer/infogo-sdp-proxy/ne/Proxy/ZeroTier/Native/ZTNode.swift#L286) 每包无条件 `compressIfSmaller()`，[ZTPacket.swift:101-215](file:///Users/alick/Developer/infogo-sdp-proxy/ne/Proxy/ZeroTier/Native/ZTPacket.swift#L101-L215) 压缩+加解密每包 6 次堆分配 | **P0**：增加自适应压缩跳过（连续失败 N 包后暂停压缩一段窗口），并用 `withUnsafeTemporaryAllocation` 原地完成压缩与 Salsa20/12 + Poly1305 |
| **加密套件（硬件加速）** | 现代 ZeroTier 1.10+ 优先协商 **`AES-GMAC-SIV`**（利用 ARMv8 AES / AES-NI 硬件指令） | [ZTPacket.swift:189](file:///Users/alick/Developer/infogo-sdp-proxy/ne/Proxy/ZeroTier/Native/ZTPacket.swift#L189) 仅支持 `c25519Poly1305Salsa2012`（标量 C 实现） | 长期性能演进可补齐 `aesGMACSIV`（复用 CommonCrypto / CryptoKit 硬件 AES） |
| **VL1 分片重组与 MTU** | `node/IncomingPacket.cpp` 完整实现 VL1 分片重组，支持默认 `MTU=2800` 跨公网 1500 MTU 传输 | [ZTNode.swift:308-381](file:///Users/alick/Developer/infogo-sdp-proxy/ne/Proxy/ZeroTier/Native/ZTNode.swift#L308-L381) 未实现 `flagFragmented` 分片重组，对端若按 2800 MTU 发分片包会被丢弃 | 短期将本机应用 MTU 钳制到 `<= 1400`；中期补齐 `flagFragmented` 分片重组表 |
| **NAT 打洞 (`RENDEZVOUS`) 与多路径** | `node/Peer.cpp` 处理 `RENDEZVOUS` / `PUSH_DIRECT_PATHS` 实现 NAT 穿透并维护多 `Path` 择优 | [ZTNode.swift:338-380](file:///Users/alick/Developer/infogo-sdp-proxy/ne/Proxy/ZeroTier/Native/ZTNode.swift#L338-L380) 未处理 `RENDEZVOUS` 与 `PUSH_DIRECT_PATHS`，双端 NAT 时只能经 Planet 根服务器中继 | 补齐 `RENDEZVOUS`（收到后立即向对端公网地址发 `HELLO`/`ECHO` 打洞）与 `PUSH_DIRECT_PATHS` |

---

## 6. 建议的落地顺序

1. **第一批（立竿见影的吞吐与连接可用性提升）**：
   - `WGNetstack` 补 Window Scaling + 乱序缓冲 + 快速重传（公网 TCP：7 Mbps → 50–90+ Mbps）
   - `ZTPacket` 自适应跳过不可压缩载荷 + 原地加解密（本地 ZT：239 Mbps → 400+ Mbps）
   - `TSMagicTransport` 补 STUN 探测（填 `localEndpoints` + 按 RTT 选最近 DERP）与切直连立即重发握手
2. **第二批（逼近官方极限性能与完整协议兼容）**：
   - `WGUDPTransport` 消除热路径 `String`/`inet_ntop` + macOS `recvmsg_x`/`sendmsg_x` 批处理（本地天花板从 ~510 Mbps 推向千兆级）
   - `TSDERPClient` 游标读取 + 发送背压队列
   - `ZTNode` 补 `RENDEZVOUS` NAT 打洞与 VL1 分片重组（或 MTU 钳制）
