# L3 隧道作为流式出口（dialStream）——可行性验证

> 2026-11-23，Round 9。本文是**可行性验证 + 设计**，不是已完成功能。
> 生产路径尚未接线；`LocalProxyServer` / MITM / dialer-proxy 对 L3 仍然
> 按原语义回 403 / notProxy。

## 为什么需要

`git` 之外的点评指出：WG / Tailscale / ZeroTier / EasyTier / OpenVPN /
MASQUE-CONNECT-IP 只有包隧道，没有 `dialStream`，因此：

- 命中这些引擎的规则在 `proxyFirst` 系统代理入口回 403；
- 不能出现在 `dialer-proxy` 链里；
- MITM 不能在请求级把出口切到 L3。

mihomo 的 WireGuard outbound 有 netstack，可以当普通 outbound 用；Anywhere
也是自己交付 Stream。要把这条差距补上，需要一个用户态 TCP/IP 栈把
`connect(host, port)` 变成 WG 隧道里的字节流。

## 验证结果（已跑通）

`Tools/wg-netstack-probe` 用 `tailscale/wireguard-go/tun/netstack` 建了一个
只走 WG 的 gVisor 网络栈，与真实 WireGuard 服务端（`Tools/wg-selftest-server`）
完成握手并收到 UDP echo：

```text
$ ./scripts/run-wg-netstack-spike.sh
  server UDP 127.0.0.1:60253  peer=10.66.0.9  echo=10.66.0.1:7801
PASS netstack WG UDP echo 17B
```

结论：

- `CreateNetTUN` + `device.NewDevice` + `IpcSet` + `VerifyPeer`/`Up` 的组合
  可用；WG 握手、加密、netstack 拨号都真实发生。
- gVisor 2023-09 版网表辅助代码与仓库锁定的 2026-09 版有 1 处 API 差异：
  `PacketBuffer.IsNil()` 已移除，改为 `pkt == nil`。把
  `tun/netstack/tun.go`（MIT）拷进仓库、改这一行即可在新版 gVisor 上编译
  （本轮已在探针里验证过）。
- 这是一次**独立 WG device** 的验证；它与主数据面 device 共存的设计还没做。

## 生产设计：共享 device，而不是第二个 device

第二轮 device（同一对密钥）最容易实现，但**不能用于生产**：WireGuard 服务端
按 peer public key 维护一个 endpoint，两个客户端 device 都用同一密钥会互相
抢 endpoint / 触发重握手，主隧道会抖。生产必须让 netstack 与现有的
`wgPacketDevice` 共享同一个 device：

```text
                ┌──────────── utun / Swift 包路径 ────────────┐
WG peer ──解密──▶│ 分发：目的地址 == 隧道地址 ? netstack : Swift │
                └──────────────┬───────────────────────────────┘
                               │ 出向合并
             Swift 队列 ◀──────┴──────▶ netstack 出向队列
                               ▼
                        wgPacketDevice.Read
```

- **入向**（WG → 本地）：目的地址是隧道接口地址（10.x/虚拟地址）的 TCP/UDP
  包交给 netstack；其余照旧交给 Swift。OS 自己发出的流量目的地址是远端 IP，
  不会被 netstack 抢走；对端的入站连接（目的地址是隧道地址）走 netstack，
  但这符合「netstack 代表本机」的语义，需要在产品上明确。
- **出向**（本地 → WG）：把 Swift 队列和 netstack 的 `Read()` 合并成一个
  队列，交给 `wgPacketDevice.Read`。
- netstack 需要自己复制一份 `tun/netstack` 的栈初始化（channel endpoint +
  gVisor stack + gonet），而不是用它现成的 `netTun` device；`netTun` 的
  device 语义是独占的。

## 生产实现进度（2026-11-23 Round 11）

Go 侧已完成并验证：

- `tsbridge/netstack.go`：把 `tailscale/wireguard-go` 的 `tun/netstack` 嫁接进
  tsbridge（gVisor 2026，`PacketBuffer.IsNil()` → `pkt == nil`）。
- `wgPacketDevice`：可选 netstack。入向按「目的地址 == 隧道接口地址且
  TCP/UDP」分发给 netstack，其余照旧给 Swift；出向把 netstack 泵出的包合并
  到同一个 `in` 队列，wireguard-go 的 `Read` 不需要知道来源；`Close` 收尾。
- 导出 `WgDialSetup` / `WgDialTCP` / `WgDialUDP` / `WgConnRead` /
  `WgConnWrite` / `WgConnSetDeadline` / `WgConnClose`。gomobile bind 通过，
  ObjC 头签名正确；本次构建 framework 体积仍为 111M（与改动前相同）。
- `scripts/run-wg-shared-dial-selftest.sh`：用 `wg-selftest-server` 验证
  **同一个 device + 共享 netstack** 的 UDP echo，PASS（21B）。
- `go test -run 'TestWg|TestPacket' ./...` 通过。

Swift 侧（Round 12 已接）：

- `WGEngine.makeStreamDialer()` 用隧道地址/MTU/DNS 建 `WGStreamDialer`；
  `MergedProvider` 在引擎 `prepare` 之后按节点名注册到 `DialerRegistry`
  （自定义 dialer，不参与按类型注册）。
- `WGStream` 实现 `ProxyStream`：读/写各用独立队列（Go 的 Read 会阻塞），
  支持半关闭（`WgConnCloseWrite`）与 cancel 唤醒阻塞读。
- `LocalProxyServer.plan` 对 `.tunnel` 先查同名自定义 dialer：WG 现在可以走
  system proxy / MITM 请求级出口 / dialer-proxy 链；其它 L3 引擎仍是 403 /
  notProxy。
- `Vendor/Tsbridge.xcframework` 已用 `scripts/build-tsbridge.sh` 重建，
  ObjC 头含 WgDial*/WgConn*；framework 体积仍 111M。
- 目标地址可以是域名：`WgDialSetup` 接收隧道 DNS，Go 侧用 netstack 的
  `LookupHost` 解析（失败不回落到系统 DNS，避免绕回自己的 DNS 代理）。

验证（本机已全绿）：

- `scripts/run-wg-stream-selftest.sh`：Swift ↔ Go 桥 + `WGStream` 收发，
  UDP echo PASS。
- `scripts/run-wg-tcp-selftest.sh`：服务端 `Tools/wg-netstack-server` 在
  gVisor netstack 上跑 TCP echo；客户端走生产 `WgDialTCP` + `WGStream`，
  64B / 1200B / 8192B 逐字节回显 + **半关闭后读到 EOF**，7 项 PASS。
- 测试服务端用的是 tailscale/wireguard-go fork，它**不会**从入站握手学习
  peer endpoint；脚本固定客户端 UDP 端口并通过 `-client-endpoint` 显式告诉
  服务端。生产 WireGuard 服务端正常学习 endpoint，不需要这一步。

实现中修掉的两个真实 bug：

- netstack 的 `Write` 与 `Close` 竞态：Close 关闭 channel 时 WG 还在投递包，
  会 `send on closed channel` 直接崩溃。用 `nsMu` RWMutex 保护「注入 vs 关闭」。
- Go 的 `io.EOF` 被原样当错误返回，Swift 侧会把正常关闭误判为失败；现在
  `WgConnRead` 把 EOF 映射成 `(nil, nil)`，Swift 侧才分得清 EOF 与真错误。

仍待：

- 真机长稳（睡眠唤醒、WG 重握手后的连接恢复、MTU/分片）。
- 域名目标的隧道 DNS 解析已有代码，但还没有真实内网 DNS 的 E2E。

## Swift 接入点（后续）

1. `TunnelEngine` 增加可选 `streamDialer`（或 `dialStream(host:port:)`）；
   `WGEngine` 在第一次使用时懒建 Go 侧 netstack。
2. `LocalProxyServer.plan`：`.tunnel(engine)` 若 `streamDialer != nil` 就走
   流式拨号，否则维持 `needsTunnel`（403）。
3. chain resolver：`.tunnel(engine)` 有 streamDialer 时包装成可拨号的节点，
   让 `dialer-proxy`/`underlying-proxy` 可用。
4. Go 桥：`TsbridgeWgDialTCP(configJSON, host, port) (handle, error)` +
   `ConnRead/ConnWrite/ConnClose`（gobind 只认基础类型，句柄是 int64）。
5. Swift `ProxyStream` 包一层阻塞 read/write 的专用线程。

## 协议排序

| 引擎 | 可行性 | 说明 |
|---|---|---|
| WireGuard | 高 | netstack 验证通过；共享 device 的入向分发/出向合并是主要工作量 |
| Tailscale | 中 | tsnet 自己有 netstack/dial；但现有引擎用自定义 Tun，需确认能否复用同一节点身份 |
| ZeroTier | 中 | zerotier-go 有虚拟网络栈；需另建或复用 |
| OpenVPN | 中 | 只有包通道；需要同样的 netstack 适配 |
| EasyTier | 低 | 纯 Swift 内核，没有 Go netstack |
| MASQUE-CONNECT-IP | 低 | Swift 侧只有包引擎；需要自建 TCP 栈或引入 netstack |

先做 WireGuard；它同时验证了「共享 device + netstack 分发」这套架构，后续
协议可以按同一模式接。

## 风险与边界

- gVisor 会给 NE 增加可观的二进制体积（探针二进制约 10MB+ 量级），需要
  实测 Release 包体与内存。
- 只做 TCP dialStream；UDP 仍走原路径，链式 UDP 不在这一期。
- netstack 的连接与主数据面连接是两套；MTU、DNS、路由要分别配置。
- 必须真机验证：第二个 TCP 栈在 NE 里常驻、睡眠唤醒、WG 重握手后的连接恢复。
