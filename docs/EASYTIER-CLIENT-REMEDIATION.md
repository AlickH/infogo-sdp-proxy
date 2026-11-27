# EasyTier 客户端能力补齐改造计划（ET1–ET4）

> 状态：已完成（2026-11-27） · 来源：2026-11 EasyTier Swift 内核与 Rust `easytier-core v2.6.4` 对等性分析 · 适用：`FlameNE`（`Vendor/SpotierCore` + `ne/Proxy/EasyTier`）
>
> 本文聚焦 **macOS 客户端第一梯队刚需缺口**。明确不做：`NEPacketTunnelProvider` 内子网代理服务端 NAT、出口节点服务端（`--enable-exit-node`）、`faketcp://`、VPN Portal、内置 SOCKS5/ACL/多网络实例。

---

## 0. 全局约束

1. **不新增 `.swift` 源文件**到 `ne/` 或 `Vendor/SpotierCore/`（全部写在现有文件内），避免修改 `SDP.xcodeproj/project.pbxproj`；**严禁运行 `xcodegen`**。
2. **向后兼容**：`MeshEngineConfiguration` 与 `ETNetworkCrypto` 新增参数全部带默认值，不破坏现有自检工具和互通脚本。
3. **验证要求**：扩充 `Tools/EasyTierCoreUnitTest.swift`，运行 `scripts/run-easytier-core-unit.sh` 与 `xcodebuild`（`SDP` + `FlameNE` 双 target）。

---

## 1. 工作包总览

| ID | 工作包 | 目标 | 关键对照源码（EasyTier v2.6.4） |
|---|---|---|---|
| **ET1** | 真 OSPF Dijkstra 选路 + `--latency-first` | 替换三步启发式 `nextHopPeerID`，支持最少跳数两阶段 Dijkstra、延迟优先选路与 `avoid_relay_data` 权重惩罚 | `easytier/src/peers/peer_ospf_route.rs` |
| **ET2** | 多加密算法 + `p2pOnly` + 批量投递 | 支持 `aes-gcm` / `aes-256-gcm` / `chacha20` / `disable-encryption`；让 `p2pOnly` 生效；`EasyTierEngine` 实现 `supportsBatchedDeliver` 去 `AsyncStream` 调度；未实现配置显式日志提示 | `global_ctx.rs::get_256_key`、`peers/encrypt/ring.rs` |
| **ET3** | DHCP 自动分配 IPv4（`-d`） | 未指定 `virtualIPv4` 且启用 `dhcp` 时，自动对齐对端网段或回退 `10.126.126.0/24` 并避让冲突 | `instance/instance.rs::check_dhcp_ip_conflict` |
| **ET4** | 公共中继 / Foreign Network 客户端接入 | 允许连入不同 `network_name` 的公共中继节点，识别 `PeerFeatureFlag.is_public_server` / `avoid_relay_data`，发往公共中继的 RPC 走明文 | `peers/peer_manager.rs`、`peers/foreign_network_manager.rs` |

---

## 2. 改动文件清单

- `Vendor/SpotierCore/Runtime/MeshEngineConfiguration.swift`：新增 `dhcp`、`latencyFirst`、`encryptionAlgorithm`、`disableEncryption` 字段（带默认值）。
- `Shared/Profile.swift`：为 `easytier` schema 补充 `dhcp`、`latency-first`、`encryption-algorithm`、`disable-encryption`。
- `ne/Proxy/EasyTier/EasyTierEngine.swift`：透传新配置；`dhcp=true` 且未指定 IP 时传 `nil`；提示 `enableExitNode` / `virtualIPv6` 客户端暂不支持；实现 `supportsBatchedDeliver` + `deliverBatch`。
- `Vendor/SpotierCore/EasyTierWire/ETWireProtocol.swift`：补充 `ETNetworkSecrets.key256`、`ETEncryptionAlgorithm`、`ETNetworkCrypto` 多算法、`PeerFeatureFlag.isPublicServer` / `avoidRelayData`。
- `Vendor/SpotierCore/EasyTierWire/ETPeerCenter.swift`：暴露 `latencyMs(from:to:)`、`snapshotMap()` 并在更新全局直连表后通知引擎重算路由。
- `Vendor/SpotierCore/EasyTierWire/ETPeerLink.swift`：支持接入异网公共中继（`isForeignRelay`）、`isPublicServer` 明文 RPC、关闭加密模式。
- `Vendor/SpotierCore/EasyTierWire/ETWireEngine.swift`：实现 `ETRouteGraph`（两阶段最少跳数 Dijkstra + `latencyFirst` + `avoidRelayCost`）、`ETDHCPAllocator`、`ConnBitmap` 解析、DHCP 协商与同步、`p2pOnly` 拦截与 KCP 检查、`isPublicServer` 判定。
- `Tools/EasyTierCoreUnitTest.swift`：新增 ET1–ET4 单元测试。

---

## 3. 验收标准

1. `bash scripts/run-easytier-core-unit.sh` 全部通过（含新增的 Dijkstra/latency-first、256-bit key 与多算法加解密/`p2pOnly`、DHCP 分配与冲突避让、`PeerFeatureFlag` 编解码与 Foreign Relay 链路单测）。
2. `bash scripts/run-easytier-kcp-unit.sh` 通过。
3. `xcodebuild build -project SDP.xcodeproj -scheme SDP -configuration Debug` 编译签名通过（`BUILD SUCCEEDED`）。

---

## 4. 实施与验证记录（2026-11-27）

- `bash scripts/run-easytier-core-unit.sh`：**50/50 PASS**（覆盖 OSPF 最少跳数 / `latencyFirst` / `avoid_relay_data`、`key256` + `aes-gcm`/`aes-256-gcm`/`chacha20`/`none` 加解密与错密钥拒绝、`p2pOnly`、DHCP 分配与冲突避让、`PeerFeatureFlag` 4 字段编解码、异网公共中继握手与明文 RPC）。
- `bash scripts/run-easytier-kcp-unit.sh`：**21/21 PASS**。
- `xcodebuild build -project SDP.xcodeproj -scheme SDP -configuration Debug`（本地 `--timestamp=none`）：`BUILD SUCCEEDED`。
