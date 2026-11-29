# mihomo v1.19.34 兼容矩阵

本文只做**能力对照**，不修改实现。基线是仓库 HEAD `e36cbfe`（2026-11-19）；
TrustTunnel H3、SOCKS5 UDP、VMess 变体、VLESS h2/httpupgrade/XHTTP 三模式、SS simple-obfs/v2ray-plugin/shadow-tls v3、Trojan REALITY、SSR auth_chain、AnyTLS UOT、TUIC UOT 已接入，并有真实 VPS E2E。

## 0. 范围与方法

- mihomo 侧：`~/go/pkg/mod/github.com/metacubex/mihomo@v1.19.34`，重点
  `adapter/parser.go`（配置类型分发）、`adapter/outbound/*.go`、`transport/*`、
  `docs/config.yaml`、`constant/adapters.go`。
- 本项目侧：`DialerRegistry`、`NativeProxyTypes`、`MergedProvider.engineKind`、
  `StreamProxyEngine`、`LocalProxyServer` 以及 `ne/Proxy/*` 的
  `ProxyDialer.supports` / `udpTransport` / `connectOver`。
- 判定标准：
  - **原生**：该类型的常用 TCP 行为可用，且 `supports()` 接受常见配置；
  - **部分**：类型可用，但至少一个 mihomo 选项/变体没有实现，或只有 TCP
    没有 mihomo 对应的 UDP；
  - **仅 L3**：只有包隧道（`deliver(packet)`），没有 `dialStream(host:port)`；
  - **缺失**：没有实现；
  - **等价**：本项目在别的层实现，不经过 `DialerRegistry`。
- “常见度”是面向一般 mihomo/Clash 用户的主观排序，不是当前订阅排序。
- 行号是 HEAD 的近似位置；TrustTunnel H3 接入后行号有移动。

## 1. 总览

mihomo `adapter/parser.go` 的独立 outbound 类型共 **28** 个。按本文分类：

| 分类 | 数量 | 类型 |
|---|---:|---|
| 原生完整（mihomo 类型） | 2 | `ssh`、`socks5` |
| 原生部分 | 17 | `ss`、`ssr`、`http`、`vmess`、`vless`、`snell`、`trojan`、`hysteria`、`hysteria2`、`tuic`、`shadowquic`、`gost-relay`、`mieru`、`anytls`、`sudoku`、`masque`、`trusttunnel` |
| 仅 L3 | 5 | `wireguard`、`tailscale`、`zerotier`、`easytier`、`openvpn` |
| 完全缺失 | 0 | —— |
| 控制等价 | 3 | `direct`、`dns`、`reject` |
| **合计** | **28** | |

另外：`sdp` 是本项目专有类型，原生完整，不在 mihomo 28 个类型里。
`DialerRegistry` 共注册 **20** 个实现：19 个 mihomo 流式类型 + `sdp`
（`http`/`https`、`ss`/`shadowsocks` 等别名共用实现）。

> `masque` 同时出现在“原生部分”和“仅 L3”能力里：`network=h3-l4proxy`
> 是 L4 流式代理，空 network / `h2` 是 CONNECT-IP L3。见
> [MergedProvider.swift](../ne/Merged/Core/MergedProvider.swift#L1383)。

**明确没有原生的独立选项/修饰器（不是 28 个 type 之一）**：

`xhttp`、`httpupgrade`、`tlsmirror`、`shadow-tls`、`restls`、`jls`、
`ech`、`client-fingerprint`、`mkcp`、`mekya`、`smux`/`singmux`、
`udp-over-tcp`、`udp-over-stream`、`hysteria2-realm`、`dialer-proxy`。
其中有些是 mihomo 的 proxy 级修饰器（`smux`、`dialer-proxy`），
有些是 transport 选项（`xhttp`、`mkcp`、`mekya`），不能按“类型”处理。

`adapter/outbound/` 里还有 `base.go`、`util.go`、`ech.go`、`jls.go`、
`reality.go`、`restls.go`、`shadowtls.go`、`singmux.go`、`tlsmirror.go`：
它们是内部基类、TLS 修饰器或 wrapper，不是 `adapter/parser.go` 的独立
配置 type；本文在第 3 节单独列这些能力。

## 2. Outbound 类型矩阵

### 2.1 流式类型

| mihomo type / 主要选项 | 状态 | 代码证据（本项目） | 缺失的具体变体 | 常见度 | 测试服务端 |
|---|---|---|---|---|---|
| `ssh`：server/port/username/password/private-key/passphrase/host-key | **原生** | [SSHDialer.swift](../ne/Proxy/SSH/SSHDialer.swift#L14) | 无已知 TCP 缺口；无 UDP（mihomo 也没有） | 中 | 本机/远端 sshd |
| `http`：server/port/username/password/tls/sni/headers | **原生** | [HTTPProxyDialer.swift](../ne/Proxy/HTTPProxyDialer.swift#L9)、[ProxyTransport.swift](../ne/Proxy/Core/ProxyTransport.swift#L9) | CONNECT + 自定义 `headers`（默认 Host/User-Agent/Proxy-Connection + 覆盖 + Basic 认证），与 mihomo 的 CONNECT-only 语义一致；mTLS/ECH/pinning/name-cert-verify 已接（BoringTLS 层，真实 E2E） | 高 | 本机 HTTP 代理 / mihomo |
| `https`（本项目别名） | **原生** | 同上，`type=https` 或 `tls:true` | 同上 | 中 | 同上 |
| `socks5`：server/port/username/password/tls | **原生** | [SOCKS5Dialer.swift](../ne/Proxy/SOCKS5Dialer.swift#L9) | TCP CONNECT + UDP ASSOCIATE（IPv4/域名/IPv6，RFC 1928/1929）；无已知缺口 | 高 | 本机 SOCKS5 / mihomo |
| `ss`：cipher/password/plugin/plugin-opts/udp-over-tcp | **部分** | [ShadowsocksDialer.swift](../ne/Proxy/Shadowsocks/ShadowsocksDialer.swift#L25) | 插件支持 kcptun、simple-obfs（http/tls）、v2ray-plugin（ws + mux + TLS）、shadow-tls v1/v2/v3（v3 目标站点证书链+主机名+CertificateVerify 校验已实现，可选 skip；v1 是 TLS 1.2 握手后裸 TCP 透传的历史协议，需 BORING_TLS 构建；v2 走握手 HMAC 前缀 + applicationData 记录层）；`udp-over-tcp`（sing-box UOT v1/v2）已原生；plugin 另有 restls/jls（TLS1.3 层，复用 Restls/JLS 核心；真实 mihomo ss inbound E2E；经典 UDP 与 restls/jls 明确拒绝，UDP 走 UOT；链式拒绝）；SS2022 + simple-obfs/v2ray-plugin/kcptun/shadow-tls 可叠加、SS2022 + UOT 支持（真实 mihomo/v2ray-plugin/sing-box E2E） | 高 | mihomo/xray/sing-box |
| `ssr`：cipher/protocol/obfs/protocol-param/obfs-param | **部分** | [SSRDialer.swift](../ne/Proxy/SSRDialer.swift#L84)、协议枚举 `#L204`、obfs 枚举 `#L751` | protocol 支持 origin/auth_sha1_v4/auth_aes128_md5/sha1/auth_chain_a/b/c/d；obfs 增加 tls1.2_ticket_fastauth；`auth_chain_b/c/d + tls1.2_ticket_fastauth` 未对齐、明确拒绝（a+fastauth 可用），e/f 未实现、明确拒绝；**UDP 已原生**（8 protocol × aes-128/192/256-cfb，`scripts/run-ssr-udp-selftest.sh` 114 PASS；TCP `run-ssr-auth-selftest.sh` 120 PASS，并用上游 ssr-native 交叉验证 a/b/c/d） | 中 | 上游 SSR 3.4.0 / mihomo SSR inbound |
| `snell`：psk/version/mode/obfs/obfs-opts | **部分** | [SnellDialer.swift](../ne/Proxy/Snell/SnellDialer.swift#L1208) | v1–6 plain + http/tls obfs；v6 仅 unshaped；shadow-tls v1/v2/v3 已接（v3 证书链+主机名校验已实现、可选 skip；v1 需 BORING_TLS 构建）；obfs-opts.mode 支持 shadow-tls/restls/jls（restls/jls 复用核心，真实 mihomo snell res-tls/jls-config E2E；Snell Restls + 默认 restls-script 的 `<n` 写挂起有已知客户端缺陷已标 [!]；Snell UUID 概念在上游不存在，N/A）；大流量/半关闭回归已覆盖 v1–v6（8MB 并发收发 + 半关闭，`scripts/run-snell-flow-selftest.sh`） | 中 | mihomo Snell inbound |
| `trojan`：password/network/sni/alpn/reality/shadow-tls/restls/jls/ss-opts | **部分** | [TrojanDialer.swift](../ne/Proxy/Trojan/TrojanDialer.swift#L21)、UDP `#L157` | network 支持 tcp/ws/grpc/h2/httpupgrade/quic；REALITY 支持 tcp/ws/grpc/h2/httpupgrade（真实 sing-box E2E，`scripts/run-reality-transport-selftest.sh`），REALITY+QUIC 互斥明确拒绝；mTLS/ECH/pinning/name-cert-verify 已接（BoringTLS 层，真实 E2E）；ShadowTLS（v3）与 Restls（tls13，tcp/ws/grpc + UDP associate）已实现并 E2E；JLS/TLSMirror/mux 拒绝；client-fingerprint: chrome 已接普通 TLS 链路（自建 Chrome120 形态 CH，与 uTLS 参考逐字段/JA3/逐字节对比 + 真实 trojan tcp/ws E2E；`scripts/run-client-fingerprint-selftest.sh`；firefox/safari/ios 及 ShadowTLS/Restls/JLS/mTLS·ECH·pinning/QUIC/网络选项/gRPC 池/链式明确拒绝，REALITY 仍用既有 chrome 语义；`firefox-120` / `safari-16` / `chrome-133`（PQ）/ `firefox-148`（PQ）/ `safari-26`（PQ）已接普通 TLS 链路（Trojan/VLESS/AnyTLS），分别与 uTLS `HelloFirefox_120` / `HelloSafari_16_0` / `HelloChrome_133` / `HelloFirefox_148` / `HelloSafari_26_3` 对比一致，真实 mihomo TLS E2E 全 PASS（`firefox`/`safari` 别名仍拒绝），见 `docs/UTLS-FINGERPRINTS.md` 与 `docs/PQ-KEM.md`）；REALITY 支持链式（REALITY over 任意 ProxyStream，socketpair fd 模式）；**标准 TLS 的链式 UDP** 已实现（`udpTransportOver`：base 到服务器后做 Trojan UDP ASSOCIATE；E2E `scripts/run-trojan-chain-udp-selftest.sh`），REALITY/ShadowTLS/Restls/JLS/指纹/ws/grpc/h2 的链式 UDP 仍明确拒绝 | 高 | Xray/sing-box/mihomo |
| `vmess`：network/ws-opts/grpc-opts/h2-opts/httpupgrade/early-data/reality/shadow-tls/restls/jls/tlsmirror/mkcp/mekya | **部分** | [VMessDialer.swift](../ne/Proxy/VMess/VMessDialer.swift#L39) | network tcp/ws/grpc/h2/httpupgrade + ws early data 已原生；UDP 支持默认 CommandUDP 与 `xudp`（CommandMux + mux.cool）；`network: http`（HTTP/1.1 obfs）已原生：method/path/host/headers（含 Host 覆盖），真实 sing-box v1.14.4 v2rayhttp 服务端 E2E + 负向（注：Xray 已移除 HTTP/1.1 obfs，v2ray-core 的 `http` 已是 h2 语义）；ws `headers`/early data 已原生（真实 ws E2E）；mTLS/ECH/pinning/name-cert-verify 已接（BoringTLS 层，仅 `tls: true` 链路）；REALITY（tcp）/ShadowTLS（v3）/mKCP（network: kcp|mkcp，mkcp-opts 矩阵）已实现并真实 E2E（`scripts/run-protocol-security-selftest.sh`、`scripts/run-mkcp-selftest.sh`）；Restls（tls13；tcp/ws/grpc 真实 res-tls E2E；h2/http/httpupgrade 已接线无服务端支持）已实现；TLSMirror（真 TLS1.3 载体 BoringTLS + record 镜像 + hidden AES-128-GCM；真实 mihomo vmess tlsmirror-config E2E，`scripts/run-tlsmirror-selftest.sh`）与 JLS（jls-opts，tcp/ws/grpc+UDP 真实 mihomo jls-config E2E，`scripts/run-jls-vmess-selftest.sh`）已实现；packetaddr/通用 mux 未实现；Mekya 已实现（见下）；UDP 已覆盖 h2/http/httpupgrade（sing-box E2E，CommandUDP/xudp） | 很高 | Xray/mihomo |
| `vless`：network/flow/reality/ws/grpc/h2/xhttp/httpupgrade/shadow-tls/restls/jls/ech | **部分** | [VLESSDialer.swift](../ne/Proxy/VLESS/VLESSDialer.swift#L68)、UDP `#L226` | network tcp/ws/grpc/h2/httpupgrade/xhttp(stream-one/packet-up/stream-up) 已原生；xhttp 支持 xmux/reuse-settings 与 xhttp-opts.headers（1MB 流控 flaky 根因已修，20 并发×1MB 连续压测 PASS）；flow 支持 vision（且 REALITY 组合）；ws `headers`/early data 已原生（Clash map + Xray 形态）；mTLS/ECH/pinning/name-cert-verify 已接（BoringTLS 层，仅 `tls: true` 链路，真实协议头 E2E）；ShadowTLS（v3）、mKCP（network=kcp；E2E 用 Xray network=kcp + finalmask mkcp-original，mihomo v1.19.34 VLESS 无 mKCP、Xray 26.3 已移除 seed/header）与 Restls（tls13；tcp/ws/grpc+mux E2E，vision/xhttp/链式等明确拒绝）已实现并 E2E；JLS/TLSMirror 未实现；client-fingerprint: chrome 已接普通 TLS 链路（Chrome120 自建 CH，与 uTLS 46 项逐字段/JA3/逐字节对比 + 真实 mihomo vless TLS tcp/ws E2E，`scripts/run-client-fingerprint-selftest.sh`）；UDP：`xudp`；`flow=xtls-rprx-vision` 时按 Xray 语义走 XUDP over mux.cool（默认拒绝 UDP/443，`-udp443` 变体放行）；xhttp 支持 xmux/reuse-settings（max-connections/max-concurrency/c-max-reuse-times/h-max-request-times/h-max-reusable-secs/h-keep-alive-period）与 xhttp-opts.headers（含 Host 覆盖），Xray 服务端计数 E2E（`scripts/run-vless-xhttp-selftest.sh`、`scripts/run-vless-vision-udp-selftest.sh`） | 很高 | Xray/mihomo |
| `hysteria`（v1）：protocol/obfs/up/down/ports/hop | **部分** | [Hysteria1Dialer.swift](../ne/Proxy/Hysteria/Hysteria1Dialer.swift#L136) | udp/wechat/wechat-video、ports/hop 可用；faketcp 在官方 macOS 构建里不存在（`tcp_stub.go` 对 !linux 返回 not supported），客户端明确报错；ECH/client-fingerprint 未实现 | 中 | mihomo/hysteria v1 |
| `hysteria2`：obfs/ports/hop/realm/ech | **部分** | [Hysteria2Dialer.swift](../ne/Proxy/Hysteria/Hysteria2Dialer.swift#L97) | salamander/gecko、ports/hop 可用；`realm-opts` 已实现（STUN+punch+控制面 HTTP/1.1(S)，mihomo realm 服务端闭环 E2E，失败不直连；仅 IPv4、真实 NAT 未验证）；ECH 已实现并真实 mihomo `ech-key` E2E（QUIC TLS 桥 SSL_set1_ech_config_list，ECH_ACCEPTED=1；`scripts/run-quic-ech-selftest.sh`）；client-fingerprint 未实现 | 很高 | mihomo/hysteria2 |
| `tuic`：uuid/password/quic-stack/udp-relay-mode/udp-over-stream/ech | **部分** | [TUICDialer.swift](../ne/Proxy/TUICDialer.swift#L107) | `udp-over-stream` v1/v2 已原生，修了非首片地址导致的分片 bug；SwiftQUIC 支持独立 SNI；`quic-stack=network` 无法设置独立 SNI（Network.framework QUIC/TLS 无 server_name 入口，见 CHECKLIST §6），配置会明确拒绝；ECH/client-fingerprint 未实现 | 中 | sing-box/mihomo |
| `shadowquic`：key/username/password/up/down/congestion/udp-over-stream | **部分** | [ShadowQUICDialer.swift](../ne/Proxy/ShadowQUIC/ShadowQUICDialer.swift#L121)、UDP `#L170` | UDP 默认 DATAGRAM（CommandAssociateDatagram=0x03，对齐 mihomo 默认）、`udp-over-stream: true` 走 CommandAssociateStream=0x04；`max-datagram-frame-size` 本端通告（默认 1400）；超限明确报错不分片；见 [ShadowQUICUDPTransport.swift](../ne/Proxy/ShadowQUIC/ShadowQUICUDPTransport.swift#L350)、`scripts/run-shadowquic-datagram-selftest.sh`；ECH/fingerprint 未实现 | 低 | 自建 ShadowQUIC 服务端 |
| `gost-relay`：server/port/forward/tls/mux/udp | **部分** | [GostRelayDialer.swift](../ne/Proxy/Core/GostRelayDialer.swift) | TLS（含 BoringTLS 的 mTLS/ECH/pinning/name-cert-verify）、UDP（relay UDP 关联，2B BE 帧）、mux（smux v1，需服务端 mux 监听器 relay+mtls / relay+mtcp?mux.version=1；普通 relay:// 不认 smux）已实现并有真实 gost v3 E2E，`scripts/run-gost-relay-selftest.sh` 44 PASS；forward 无真实服务端 E2E；client-fingerprint 明确拒绝；修复 UDP 关联并发写同一条流导致的间歇 bad version bug | 低 | gost |
| `mieru`：transport/port-range/multiplexing/handshake-mode/traffic-pattern | **部分** | [MieruDialer.swift](../ne/Proxy/Mieru/MieruDialer.swift#L689)、[MieruPacketUnderlay.swift](../ne/Proxy/Mieru/MieruPacketUnderlay.swift) | transport TCP 与 UDP 均原生（UDP = 官方 v3 PacketUnderlay：AEAD 分段/seq/ACK/重传/排序/窗口/心跳；真实 mihomo mieru inbound transport=UDP E2E，`scripts/run-mieru-udp-underlay-selftest.sh`）；port-range/mtu/traffic-pattern padding 支持；UDP+lowEntropy 明确拒绝；multiplexing/handshake-mode 未实现（原样未解析） | 中 | mihomo/Mieru |
| `anytls`：password/sni/alpn/shadow-tls/restls/jls/ech/client-fingerprint/udp | **部分** | [AnyTLSDialer.swift](../ne/Proxy/AnyTLS/AnyTLSDialer.swift#L19) | UDP 走 UOT（8/16KB E2E，mihomo buffer 上限）；mTLS/name-cert-verify 已接（mihomo inbound E2E）；ECH 已接线并真实 mihomo anytls inbound + ech-key E2E（ECH_ACCEPTED=1，`scripts/run-anytls-ech-selftest.sh`）；client-fingerprint: chrome 已接普通 TLS 链路（Chrome120 自建 CH + 真实 mihomo anytls TLS E2E，`scripts/run-anytls-fingerprint-selftest.sh`）；ShadowTLS（v3）、Restls（tls13，真实 mihomo `res-tls` E2E）与 JLS（jls-opts username/password + AES-256-GCM ClientHello/ServerHello.random 认证，真实 mihomo `jls-config` E2E，`scripts/run-jls-selftest.sh`）三选一互斥实现；会话池有 | 中 | mihomo/sing-box |
| `sudoku`：key/aead/padding/table/http-mask/multiplex | **部分** | [SudokuDialer.swift](../ne/Proxy/Sudoku/SudokuDialer.swift#L1603)、UDP [SudokuUDP.swift](../ne/Proxy/Sudoku/SudokuUDP.swift) | TCP + HTTP mask（legacy/stream/poll/auto/ws、path-root、pure-downlink、http-mask-host Host 覆盖）；multiplex=off/auto/on（on 有双逻辑流交错与单连接复用 E2E）；UDP 走 UoT；`scripts/run-sudoku-httpmask-selftest.sh` | 低 | mihomo sudoku inbound |
| `masque`：network/ip-stack/remote-dns/dns/congestion | **部分 + L3** | [MASQUEDialer.swift](../ne/Proxy/MASQUE/MASQUEDialer.swift#L84)；L3 见 [MergedProvider.swift](../ne/Merged/Core/MergedProvider.swift#L1217) | L4 仅 `h3-l4proxy`；CONNECT-IP L3 支持 h3/h2；`mtu`、`congestion-controller=newreno/cubic/bbr`、`cwnd`、`remote-dns-resolve`/`dns`、`ip-stack=system` 已接入（h2 明确拒绝 QUIC 拥塞选项）；`brutal` 缺速率来源、`bbr_meta_v1/v2`/`bbr-profile` 明确拒绝 | 中 | mihomo WARP / MASQUE server |
| `trusttunnel`：H2/H3、username/password、udp、pool、ech/fingerprint | **部分** | [TrustTunnelDialer.swift](../ne/Proxy/TrustTunnel/TrustTunnelDialer.swift#L70) | H2/H3 CONNECT + TCP + `_udp2` 可用；H2 `max-connections/min-streams/max-streams` 池 + `_check` health-check（5s 超时）已接；H3 单连接多 stream；H2/H3 公网受信证书 E2E 已做（Let's Encrypt 真证书；H2 补了 BoringSSL 主机名校验）；client-fingerprint/ECH 明确拒绝 | 低-中 | 官方 TrustTunnel endpoint（Ali VPS） ；H2/H3 pool/health 大并发已在 Ali VPS 公网压测（`scripts/run-trusttunnel-pool-selftest.sh`）；H3 并发半关闭为已知限制（见 CHECKLIST §0/§6）；ECH 已实现（H2 BoringTLS / H3 QUICTLSBridge，真实 mihomo trusttunnel inbound `ech-key` E2E，ECH_ACCEPTED=1）；client-fingerprint: chrome 仅 H2（RealityTLS Chrome120 形态，ClientHello 与 uTLS 46 项对比一致），H3/QUIC 明确拒绝；mihomo inbound 不协商 ALPN → H2 以 allowMissingALPN（默认 NO，仅 TrustTunnel opt-in）按 h2 继续，官方 endpoint 不回归（`scripts/run-trusttunnel-ech-selftest.sh`） |
| `sdp`（本项目专有） | **原生** | [SDPDialer.swift](../ne/Proxy/SDP/SDPDialer.swift#L10) | 不适用 mihomo | 本项目 | SDP 网关 |

### 2.2 L3 / 控制 / 缺失

| mihomo type | 状态 | 代码证据 | 说明 | 测试服务端 |
|---|---|---|---|---|
| `wireguard` | **L3 + 流式 dialStream** | [WGEngine.swift](../ne/Proxy/WireGuard/WGEngine.swift)、[MergedProvider.swift](../ne/Merged/Core/MergedProvider.swift#L1203) | 包隧道，不能从 `LocalProxyServer` 的 `.stream` 直接拨；多 peer（peers[]/PSK）、AmneziaWG 核心参数（jc/jmin/jmax/s1/s2/h1-h4/i1，v3 与 legacy v1 双 E2E + 抓包证据）、reserved/allowed-ips/keepalive/mtu 已实现并 E2E（`scripts/run-wireguard-options-selftest.sh`）；ip-stack 仅 system（其余明确拒绝）；s4>0 传输填充已修复（tsbridge device Up / TUN reader 时序两处 bug）；s3 cookie 填充与 header_protection_key（ChaCha20 混淆、S1-S4≥12）均有抓包字节级 E2E 与负向，脚本 PASS=15 FAIL=0 KNOWN=0；AmneziaWG legacy v1/v3 双服务端互通；ip-stack 仅 system；**dialStream**：同一 device 上挂 gVisor netstack，供 system proxy / MITM / dialer-proxy 链；本机 TCP E2E（64/1200/8192B + 半关闭）通过，真机待验（`docs/L3-DIALSTREAM.md`） | mihomo/WG 对端 |
| `tailscale` | **仅 L3** | [TSEngine.swift](../ne/Proxy/Tailscale/TSEngine.swift)、Go 桥 | 包隧道；exit-node/exit-node-allow-lan-access/accept-routes/accept-dns 已接入（LocalClient EditPrefs + IPN bus 刷新；自建 headscale 双节点 exit node/accept-routes 数据面 E2E，`scripts/run-tailscale-options-selftest.sh`）；已知限制：IPv6 exit 全量路由未接入（只装 IPv4 0.0.0.0/1+128.0.0.0/1） | 自建 headscale / tailscale 测试环境 |
| `zerotier` | **仅 L3** | [ZeroTierEngine.swift](../ne/Proxy/ZeroTier/ZeroTierEngine.swift) | 包隧道；identity-secret/planet/primary-port/tcp-fallback 与 orbit（world:seed，transport→Orbit→Join 顺序与 mihomo 一致；非法/重复 world 拒绝）已接入；真实 moon/controller 网络 E2E 未做（本机无控制器，标 [!]，`scripts/run-zerotier-orbit-selftest.sh`） | ZeroTier 测试网 |
| `easytier` | **仅 L3** | [EasyTierEngine.swift](../ne/Proxy/EasyTier/EasyTierEngine.swift) | 包隧道；无 `dialStream` | 10.0.0.2 easytier-core |
| `openvpn` | **仅 L3** | [OpenVPNEngine.swift](../ne/Proxy/OpenVPN/OpenVPNEngine.swift) | TLS 控制通道 + P_DATA_V2；udp/tcp、comp-lzo、cipher 协商/CBC、tls-auth/tls-crypt(-v2)、peer-info、handshake-timeout、tran-window、tun-mtu（OCC）已实现并有真实服务端 E2E（`scripts/run-openvpn-options-selftest.sh`）；ping/ping-restart、auth-user-pass/auth-token、compress lzo/stub（含 2.6+ COMP_F_SWAP 互操作 bug 修复）均有真实 2.7.9 服务端 E2E；data-ciphers-fallback 实现存在但 2.5+ NCP 不可达，需 pre-2.5 服务端（标 [!]）；interface-name（requiredInterface；回环目标按 mihomo 语义跳过绑定）与 ip-version（5 值，族冲突明确失败）已实现并有真实 2.7.9 服务端 E2E；tfo/mptcp/routing-mark 平台原因明确拒绝；tun-mtu 为 mtu 别名；fragment/route-nopull/redirect-gateway/route 等 23 个 client.ovpn 指令逐个明确拒绝并说明语义（`scripts/run-openvpn-options-selftest.sh` 61 PASS）；无 `dialStream` | OpenVPN 服务端 |
| `direct` | **等价** | `RuleEngine` 的 `.direct` + `DirectEgress` | 不是 proxy adapter；语义等价 | 任意目标 |
| `dns` | **等价** | [DnsProxy.swift](../ne/Merged/Net/DnsProxy.swift) | 内部 DNS 解析，不是 outbound adapter | 本机 |
| `reject` | **等价** | `RuleEngine` 的 `.reject` + [RejectResponder.swift](../ne/Merged/Net/RejectResponder.swift) | 不是 proxy adapter；TCP RST/ICMP 由数据面构造 | 任意目标 |
| `rematch` | **等价（规则层）** | [RuleEngine.swift](../ne/Merged/Rule/RuleEngine.swift#L475) | `type: rematch` + target-rematch-name/target-sub-rule + REMATCH-NAME 规则 + 顶层 sub-rules；不是 proxy adapter、不建连，在不可变规则引擎内重匹配（含环检测→显式 REJECT、sub-rules 切表、子表耗尽→DIRECT）；生产 Profile/RuleEngine/LocalProxyServer 真实 TCP/UDP E2E，`scripts/run-rematch-selftest.sh` 116 PASS；限制：不能作为策略组成员 | 无（mihomo 特性） |

### 2.3 不是独立配置 type 的 outbound 文件/能力

`adapter/parser.go` 的 type 列表之外，`adapter/outbound/` 还有这些文件。
它们不能按“proxy type”注册，但属于 mihomo 能力面，不能漏掉：

| 文件/能力 | 性质 | 本项目状态 | 证据/说明 |
|---|---|---|---|
| `ech.go` | ECH（Encrypted ClientHello）支持 | ❌ | 通用 TLS 层未接 ECH；见第 3 节 |
| `jls.go` | JLS 修饰器 | ✅ AnyTLS/VLESS/Trojan/VMess | mihomo jls-opts/jls-config：ClientHello/ServerHello.random AES-256-GCM 认证；AnyTLS/VLESS/Trojan 已接并真实 E2E（`run-jls-selftest.sh`、`run-jls-wiring-selftest.sh`）；VMess 已接并 E2E；SS/Snell 走 plugin-obfs 内联字段；ShadowQUIC 的 QUIC JLS 另计 |
| `reality.go` | REALITY TLS 修饰器 | **部分** | 只有 VLESS 原生支持（[VLESSDialer.swift](../ne/Proxy/VLESS/VLESSDialer.swift#L80)） |
| `restls.go` | Restls 修饰器 | ✅ | 核心 `ne/Proxy/Core/Restls.swift` + RealityTLS additive hooks；AnyTLS/VLESS/VMess/Trojan 全部接线并真实 mihomo res-tls E2E（`run-restls-selftest.sh`、`run-restls-wiring-selftest.sh`、`run-vmess-restls-selftest.sh`）；仅 tls13 |
| `shadowtls.go` | ShadowTLS 修饰器 | ❌ | 无实现 |
| `singmux.go` | 通用 sing-mux wrapper | ✅ VLESS / ⏳ 其它 | mihomo `smux: {enabled, protocol: smux, padding, max-connections/min-streams/max-streams}`；sing-mux v1 协议 + padding + 会话池已实现并接 VLESS，真实 sing-box 1.14.4 inbound `multiplex` E2E（`scripts/run-smux-selftest.sh`）；h2mux/yamux/UDP/brutal 明确拒绝；其它协议后续可复用 `ne/Proxy/Core/SingMux.swift` |
| `tlsmirror.go` | TLSMirror 修饰器 | ✅ VMess / ⏳ | 真 TLS1.3 载体（BoringTLS）+ 载体 record 镜像 + hidden AES-128-GCM 记录流；真实 mihomo vmess inbound tlsmirror-config E2E（`scripts/run-tlsmirror-selftest.sh`）；TLS1.2 载体/explicit-nonce/connection-enrolment/sequence-watermarking/embedded-traffic-generator/client-fingerprint 明确拒绝 |
| `base.go` / `util.go` | 内部基类/工具 | n/a | 不是配置类型 |

### 2.4 规则类型（RuleEngine）

| 类型 | 状态 | 说明 |
|---|---|---|
| DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD / DOMAIN-WILDCARD | ✅ | 域名规则；依赖假 IP 反查（TUN）或系统代理入口的明文域名 |
| IP-CIDR / IP-CIDR6 / PORT / GEOIP / PROTOCOL | ✅ | 按真实 IP / 端口 / 传输层协议；GEOIP 走 MMDB，假 IP 流量用反查到的 realIP |
| NETWORK / IP-SUFFIX | ✅ | `NETWORK,TCP|UDP` 按传输层协议；`IP-SUFFIX` 按目的 IPv4 后缀（假 IP 用 realIP），按点边界比较 |
| SRC-IP-CIDR / SRC-IP-CIDR6 | ✅ | 源地址网段；系统代理入口固定 127.0.0.1/::1，TUN 是内核选中的源地址（合并隧道下无法还原应用真实源地址） |
| RULE-SET | ✅ | 名称（rule-providers）或 URL；classical / domain / ipcidr |
| REMATCH-NAME | ✅ | 读 rematch 出站写入的 metadata；与 sub-rules 重匹配一起工作 |
| AND / OR / NOT | ✅ | mihomo 逻辑组合：子条件写成括号，可嵌套；子条件不能是 MATCH / RULE-SET；`ProfileRule.parse` 做加载期语法校验，`scripts/run-rematch-selftest.sh` 覆盖解析/匹配/负向 144 PASS |
| USER-AGENT | 部分 | 只在系统代理入口（CONNECT 明文头）或 MITM 解密后可用；TUN 未解密的 HTTPS 读不到 |
| PROCESS-NAME / PROCESS-PATH | ❌ | NEPacketTunnelProvider 的包路径没有 PID；macOS 需要 socket→PID 反查（已是另一套能力） |
| IP-ASN | ✅ | `IP-ASN,AS13335`（或纯数字）；GeoIPRefresher 已下载 GeoLite2-ASN，假 IP 用反查到的 realIP；ASN 库缺失时规则不命中（不猜） |
| GEOSITE | ✅ | 读标准 `geosite.dat`（protobuf）；支持 Plain/Regex/Domain/Full；数据由用户提供（App Group `geoip/geosite.dat` 或 ne-config `geositePath`），不内置/不分发；缺失时规则不命中并记日志 |
| IN-TYPE / IN-PORT | ✅ | `TUN` / `HTTP` / `SOCKS5` / `MITM`（`SOCKS` 是别名）；IN-PORT 是本地代理监听端口，TUN 没有端口（不命中） |

## 3. Transport / TLS 选项矩阵

| 选项 | mihomo 语义 | 本项目状态 | 证据 / 限制 |
|---|---|---|---|
| `network: tcp` | 纯 TCP / 外层 TLS | ✅ | 各 dialer 的默认路径 |
| `network: ws` | WebSocket；`ws-opts.path/host/headers/early-data` | ✅ | [TransportLayer.swift](../ne/Proxy/Core/TransportLayer.swift#L9)、[WebSocket.swift](../ne/Proxy/Core/WebSocket.swift)：path/host/自定义 headers（Clash map 与 Xray 形态）/early data（header 与 path `?ed=` 形态），VLESS/VMess 真实 E2E |
| `network: grpc` | gRPC；`grpc-opts.serviceName/user-agent/ping/max-*` | **部分** | [GRPCTransport.swift](../ne/Proxy/Core/GRPCTransport.swift)：service/user-agent/ping 已接（真实 h2c E2E）；gun 连接池 max-connections/min-streams/max-streams 已实现（H2 复用、并发 stream 上限、min-streams 生效、空闲关闭/自愈；真实 VLESS+VMess E2E `scripts/run-grpc-pool-selftest.sh`）；非法参数明确拒绝 |
| `network: h2` | HTTP/2 transport；`h2-opts.path/host` | ✅ | VLESS/VMess/Trojan 已原生并有真实 sing-box v2ray transport E2E（`run-vless-h2-httpupgrade-selftest.sh`、`run-vmess-h2-httpupgrade-selftest.sh`、`run-trojan-transport-selftest.sh`）；注：Xray 已移除 h2 transport、mihomo 只有 ws/grpc，真实服务端用 sing-box；VLESS/Trojan 的 REALITY 已支持 ws/grpc/h2/httpupgrade（`run-reality-transport-selftest.sh`） |
| `network: httpupgrade` | V2Ray HTTPUpgrade | ✅ | VLESS/VMess/Trojan 已原生并有真实 sing-box v2ray transport E2E（1200/8192/65536B + 负向；Xray 已移除 h2、mihomo 无 h2/httpupgrade 服务端） |
| `network: xhttp` | Xray XHTTP（含 `xhttp-opts` 众多参数） | **部分** | stream-one / packet-up / stream-up（TLS；REALITY 仅 stream-one）；1MB 流控已稳定；自定义 headers/xmux 未实现；[VLESSDialer.swift](../ne/Proxy/VLESS/VLESSDialer.swift) |
| `network: quic` | Trojan over QUIC | **部分** | [TrojanDialer.swift](../ne/Proxy/Trojan/TrojanDialer.swift#L46) 走 `QUICTransportCore`；不是通用 h3 |
| `network: mkcp` | mKCP；`mkcp-opts` | ✅ | VMess 完整（mihomo vmess inbound E2E，含 seed/header(none,srtp)/参数矩阵/稳定性）、VLESS network=kcp（Xray E2E，明文 mKCP）；header utp/wechat-video/dtls/wireguard 明确拒绝；`scripts/run-mkcp-selftest.sh` |
| `network: mekya` | Mekya（mKCP over HTTPS 会话） | ✅ | VMess：TLS only（默认 ALPN h2,http/1.1）、X-Session-ID POST 会话、bundle u16+payload、kcp.* 参数全支持、UDP CommandUDP/xudp；真实 mihomo vmess mekya inbound E2E 30 PASS，`scripts/run-mekya-selftest.sh`；无 h2c、h2-pool-size 仅校验（每条连接独立 URLSession） |
| `reality-opts` | REALITY TLS 外层 | **部分** | 只有 VLESS 原生支持（[VLESSDialer.swift](../ne/Proxy/VLESS/VLESSDialer.swift#L80)、`RealityTLS.mm`）；VMess/Trojan/AnyTLS 等忽略 |
| `ech-opts` / ECH | Encrypted ClientHello | **部分** | TCP BoringTLS 层已实现（ECH accepted/对照/负向 E2E，Trojan/AnyTLS/HTTPS/VLESS/VMess）；QUIC 栈 QUICTLSBridge 也已实现（TUIC/Hysteria2 真实 mihomo `ech-key` E2E，ECH_ACCEPTED=1，`scripts/run-quic-ech-selftest.sh`）；Hysteria v1 无服务端 ech-key、ShadowQUIC 用 QUICJLS 无 SSL 对象（不可行）、TrustTunnel H3 可复用 QUIC 桥但缺 E2E 工具；见 [BoringTLS.mm](../ne/Proxy/Core/BoringTLS.mm)、[QUICTLSBridge.mm](../ne/Proxy/SwiftQUIC/QUICTLSBridge.mm) |
| `client-fingerprint` / uTLS | 模拟 Chrome/Safari 等 ClientHello | **部分** | 只实现 `chrome`（Chrome 120 形态自建 ClientHello）：Trojan / VLESS / AnyTLS / VMess（REALITY、Restls）/ TrustTunnel H2 已接；firefox/safari/ios 等其它指纹、与 ShadowTLS/Restls/JLS/ECH/mTLS/链式叠加均注册期明确拒绝；QUIC 协议不支持指纹（TUIC/HY2/Hysteria1/MASQUE/ShadowQUIC 均明确报错，`fingerprint` 证书 pinning 同样拒绝，不静默忽略）；见 `ne/Proxy/Reality/RealityTLS.mm`、`scripts/run-client-fingerprint-selftest.sh` |
| `fingerprint` / `name-cert-verify` | 证书 pinning / 名称校验目标 | **部分** | BoringTLS 层已实现（mihomo 语义：整张证书 DER 的 SHA-256；name-cert-verify 显式名字），Trojan/AnyTLS/HTTPS E2E；其它协议未接 |
| `certificate` / `private-key` | mTLS 客户端证书 | **部分** | BoringTLS 层已实现（PEM 文本/文件路径，Trojan/AnyTLS/HTTPS/VLESS 真实 E2E）；其它 TLS 协议未接；MASQUE 用自己的 private/public key |
| `shadow-tls-opts` | ShadowTLS v1/v2/v3 | **部分** | Shadowsocks `plugin: shadow-tls` 与 Snell 已接 v1/v2/v3（v3 目标站点证书链/主机名/CertificateVerify 校验已实现、可 skip；v1 需 BORING_TLS 构建、TLS 1.2 握手后裸透传）；其它协议接线、UDP over ShadowTLS 未实现；[ShadowTLS.swift](../ne/Proxy/Core/ShadowTLS.swift) |
| `restls-opts` | Restls | ✅ | password/version-hint=tls13/restls-script；AnyTLS/VLESS/VMess/Trojan 均 E2E；tls12 明确拒绝；与 ShadowTLS/REALITY/mTLS·ECH·pinning/链式互斥 |
| `jls-opts` | JLS | ✅ AnyTLS/VLESS/Trojan/VMess | username/password；真实 mihomo jls-config E2E；与 ShadowTLS/Restls/REALITY 互斥；TLS1.3-only；vision/xhttp 明确拒绝 |
| `tlsmirror-opts` | TLSMirror | ✅ VMess / ⏳ | primary-key/transport-layer-padding/defer-*；载体可叠加 mTLS/ECH/pinning/name-cert-verify；只支持 TLS1.3 载体 |
| `smux` / `singmux` | 通用多路复用 wrapper | ✅ VLESS / ⏳ | sing-mux v1（padding/会话池/stream 首部 SOCKS5 目标）已实现并接 VLESS，真实 sing-box multiplex E2E；h2mux/yamux/brutal/UDP 明确拒绝；见 `ne/Proxy/Core/SingMux.swift` |
| `mux` / `xudp` | VMess/VLESS mux、XUDP | **部分** | VLESS mux/xudp 已实现（`VLESSMux.swift`）；VMess mux/xudp 未实现 |
| `udp-over-tcp` | SS UDP over TCP（sing-box UOT v1/v2） | ✅ | [ShadowsocksDialer.swift](../ne/Proxy/Shadowsocks/ShadowsocksDialer.swift)；经典 AEAD；SS2022+UOT 明确拒绝 |
| `udp-over-stream` | TUIC/ShadowQUIC UDP over stream | **部分** | ShadowQUIC UDP 只有 stream 模式；TUIC 未接该选项 |
| `tls` / `sni` / `alpn` / `skip-cert-verify` | 常规 TLS 参数 | ✅ | [ProxyTLS.from](../ne/Proxy/Core/ProxyTransport.swift#L13) |
| `dialer-proxy` | mihomo 节点前置代理 | ✅ | 节点级 + 组级继承（本项目兼容扩展；mihomo 上游禁止组级）；值可指向策略组、连接时按当前选中成员展开、递归 + 环路/深度检测；真实 mihomo 3 进程 E2E（见 §5.2）；**链式 UDP**：内层实现 `udpTransportOver` 的协议可链式——Trojan 标准 TLS（`run-trojan-chain-udp-selftest.sh`）、SS UOT（`run-ss-chain-udp-selftest.sh`，真实 sing-box 服务端）、AnyTLS UOT（`run-anytls-chain-udp-selftest.sh`，真实 sing-box 服务端）、VLESS xudp/mux（普通 TLS、REALITY、REALITY+vision 均有独立 E2E：`run-vless-chain-udp-selftest.sh`、`run-vless-reality-chain-udp-selftest.sh`，真实 Xray 服务端；普通 TLS+vision 明确拒绝）、VMess CommandUDP/xudp（`run-vmess-udp-selftest.sh` 的链式段，真实 mihomo；暂不支持 REALITY/ws/grpc），五者均有独立 E2E；其余明确丢弃并记日志，不回退直连 |
| `interface-name` / `tfo` / `mptcp` / `routing-mark` / `ip-version` | 底层拨号参数 | **部分** | `interface-name`/`ip-version` 已实现且真实 E2E（socks5/http/trojan + DIRECT；`NetOptions` 在 [ProxyTransport.swift](../ne/Proxy/Core/ProxyTransport.swift)、[DirectEgress.swift](../ne/Merged/Net/DirectEgress.swift)，`scripts/run-net-options-selftest.sh`）；`tfo`/`mptcp`/`routing-mark` 平台不支持，注册期明确拒绝并附实测证据；其它协议未接线（合法选项会注册期拒绝，不静默忽略） |

## 4. 协议变体矩阵

### 4.1 VMess

`VMessDialer.supports`（[#L39](../ne/Proxy/VMess/VMessDialer.swift#L39)）接受：

- `network=tcp/ws/grpc/h2/httpupgrade`；
- `cipher=auto/aes-128-gcm/chacha20-poly1305/none/zero`；
- `alterId` 在 0…65535 范围内（是否真正支持 legacy alterId 语义**需验证**）；
- ws path/grpc service 由 `TransportLayer` 处理。

拒绝/忽略：

- `network=xhttp`；
- `reality-opts`、`shadow-tls-opts`、`restls-opts`、`jls-opts`、`tlsmirror-opts`、`mekya-opts`、`mkcp-opts`；
- 自定义 `ws-opts.headers` / `http-opts.headers` 仍未展开；
- `packet-addr` / `packet-encoding: packetaddr`（未实现，明确拒绝）；
- 通用 `mux: true`（sing-mux wrapper）明确拒绝。

UDP：

- 默认 CommandUDP（cmd=0x02，请求头带目标；服务端要求 ChunkStream 选项）；
- `xudp: true` / `packet-encoding: xudp` 走 CommandMux + mux.cool XUDP；
- tcp/ws 传输已 E2E（IPv4/域名，32/1200/8192B，`scripts/run-vmess-udp-selftest.sh`）；h2/http/httpupgrade 走同一握手路径但未单独 E2E；
- CommandUDP 单包受服务端 UDP buffer 限制（本机 mihomo inbound >9.2KB 不回程），xudp 受 mux.cool 8192B 帧上限，超限在发送侧明确报错。

### 4.2 VLESS

`VLESSDialer.supports`（[#L68](../ne/Proxy/VLESS/VLESSDialer.swift#L68)）接受：

- `network=tcp/ws/grpc/h2/httpupgrade/xhttp`（xhttp 仅 stream-one/auto 且需要 TLS/REALITY）；
- `flow` 为空或 `xtls-rprx-vision`（vision 需要 REALITY；非 REALITY + vision 会拒绝）；
- REALITY + ws/grpc/裸 tcp；
- mux + vision 互斥，mux 和非 vision 可用；
- `xudp: true` 时 `udpTransport` 可用，但 flow 必须为空。

缺失：

- XHTTP 的 1MB 流控稳定性、自定义 `xhttp-opts.headers`、xmux；
- h2/HTTPUpgrade 已接（系统 TLS 与 REALITY 代码路径）；REALITY+h2/httpupgrade 未单独 E2E；XHTTP 128KB 以上流控未稳定；
- `shadow-tls-opts/restls-opts/jls-opts/ech-opts/tlsmirror-opts；
- VLESS over CDN 的 XHTTP 变体；
- UDP 的 XUDP 只在无 flow 时可用；vision 下无 UDP。

### 4.3 Trojan

`TrojanDialer.supports`（[#L21](../ne/Proxy/Trojan/TrojanDialer.swift#L21)）接受：

- `network=tcp/ws/grpc/h2/quic`；
- TCP/WS/gRPC/H2/QUIC 的 UDP associate（`udpTransport`，[#L157](../ne/Proxy/Trojan/TrojanDialer.swift#L157)）；
- 链式 `connectOver` 只支持纯 tcp（[#L63](../ne/Proxy/Trojan/TrojanDialer.swift#L63)）。

缺失：

- REALITY+ws/grpc/h2/quic；ShadowTLS/Restls/JLS/TLSMirror/mux；ECH/mTLS/pinning 已接（BoringTLS 层）；
- 非 tcp 的链式拨号；
- `client-fingerprint` 只在 REALITY+chrome 下接受；
- 若配置里出现这些 `maps`，当前 `supports()` **不检查**，存在“接受了配置但没有实现”的风险，需要按第 8 节补测试或显式拒绝。

### 4.4 Shadowsocks / SSR / Snell

- SS：`plugin` 为空 / `kcptun` / `simple-obfs`（http/tls）/ `v2ray-plugin`（websocket，mux 默认开）/ `shadow-tls` v1/v2/v3 可用（v1 需 BORING_TLS 构建；v3 可校验证书链；真 mihomo `scripts/run-shadowtls-v12-selftest.sh` / `run-shadowtls-cert-selftest.sh`）；`restls`/`jls` 会注册失败；2022 支持 AES 单 PSK 的 TCP/UDP（含 EIH 多用户）；`udp-over-tcp` 支持 sing-box UOT v1/v2（经典 AEAD 与 SS2022 均支持），真实 sing-box 服务端 E2E 通过（`scripts/run-ss-uot-selftest.sh`、`scripts/run-ss2022-uot-selftest.sh`）；SS2022+插件叠加（obfs/v2ray-plugin/kcptun）已 E2E（`scripts/run-ss2022-plugin-selftest.sh`）。
- SSR：见 2.1；auth_chain_a/b/c/d + TCP/UDP 已接，a+fastauth 可用、b/c/d+fastauth 明确拒绝，e/f 明确拒绝；UDP 原生已接。
- Snell：v1–6、plain/http/tls obfs（v1–v5 × http/tls 均有真实 mihomo inbound E2E + 不匹配负向）、v6 unshaped；v6 不允许 obfs；v6 PSK 长度 12–255；v6 的 default/unsafe-raw 模式未实现、明确拒绝；UDP v3+；ShadowTLS v1/v2/v3 已接（v3 证书链校验可选 skip，v1 需 BORING_TLS 构建）；Restls、UDP over ShadowTLS 未实现。
- 半关闭语义修复（本轮）：`NWConnectionStream` 之前会把「我方 finishSend 后对端正常关闭」时 Network.framework 的 `.failed(ENETDOWN)` 误报成连接失败（同一连接的在途 receive 仍能正常交付）；现已让 receive 完成回调决定终态。`ShadowsocksStream`/`Shadowsocks2022Stream` 之前存在同连接并发 `receive` 撕帧与「读侧 EOF 后拒绝写」，均已修复；`scripts/run-stability-selftest.sh` 覆盖。
- ShadowTLS v1 是无认证的历史协议（password 不参与认证，密码错误也能连上）；mihomo 的 v1 中继靠 ChangeCipherSpec 判断握手结束，客户端必须用 TLS 1.2，本项目用 BoringSSL 实现，只在启用 `BORING_TLS` 的构建（生产 SDPNE）可用。

### 4.5 QUIC 系（Hysteria / TUIC / ShadowQUIC / MASQUE / TrustTunnel）

- Hysteria v1：udp/wechat/wechat-video、ports/hop；faketcp 在官方 macOS 构建里是 stub（`tcp_stub.go`），明确报错；UDP 可用。
- Hysteria2：salamander/gecko、ports/hop；`realm-opts` 已实现（STUN + punch + 控制面 HTTP/1.1(S)，真实 mihomo realm 服务端闭环 E2E；仅 IPv4，真实 NAT/双栈未验证）；UDP 可用。
- TUIC：SwiftQUIC 与 Network 两种栈；`quic-stack=network` 且 SNI≠server 明确拒绝——Network.framework 的 QUIC/TLS 不暴露 server_name（macOS 26 SDK 实测），独立 SNI 由 `quic-stack=swift` 覆盖；`udp-over-stream` v1/v2 已实现；UDP 可用。
- ShadowQUIC：UDP 只有 stream 模式；DATAGRAM/udp-over-stream 不在范围；QUIC JLS 可用。
- MASQUE：L4 仅 `h3-l4proxy`；L3 CONNECT-IP 支持 h3/h2；`mtu`（范围校验）、`congestion-controller=newreno/cubic/bbr`、`cwnd` 初始窗口、`remote-dns-resolve`/`dns`（L4 经 CONNECT 隧道 DNS-over-TCP；L3 dns→引擎 DNS 上游 + 隧道内查询/应答）、`ip-stack=system` 已接；`bbr_meta_v1/v2`/`bbr-profile`、缺速率来源的 `brutal` 与 h2 下的 QUIC 拥塞选项明确拒绝。
- TrustTunnel：H2/H3 + TCP/UDP 已接；H2 池化 + `_check` health-check 已接，H3 单连接多 stream；client-fingerprint/ECH 明确拒绝。公网受信证书 E2E 已在 AWS 公网 endpoint（Let's Encrypt `test.663407.xyz`）完成：H2/H3 正向 CONNECT 204、错误 SNI 必须失败、`skip-cert-verify=true` 对照通过（`scripts/run-trusttunnel-h3-cert-selftest.sh`）。**H2 主机名校验是一个真 bug**：BoringSSL 的 `SSL_VERIFY_PEER` 只验链不验名，已在 `ne/Proxy/HTTP2/HTTP2TLS.mm` 补 `SSL_set1_host` / IP SAN。

### 4.6 HTTP / SOCKS5 / SSH / Gost

- HTTP：CONNECT + 自定义 `headers`（默认 Host/User-Agent/Proxy-Connection，可覆盖，Basic 认证；`http` 明文 / `https` TLS 到代理两种连接）。mihomo v1.19.34 的 HTTP 出站也只有 CONNECT（`adapter/outbound/http.go`），不存在把请求行改写成绝对 URI 的“明文转发”，本项目与其对齐。响应头之后目标端先发的字节用 `PrefixedProxyStream` 保留，不丢首包。
- SOCKS5：TCP CONNECT + UDP ASSOCIATE；IPv4/域名/IPv6 目标。
- SSH：TCP `direct-tcpip`；无 UDP。
- GostRelay：TLS/UDP/mux(smux v1) 已实现并有真实 gost v3 E2E（需服务端 mux 监听器）；client-fingerprint 明确拒绝。

## 5. 代理链 / mux / 分组

### 5.1 `underlying-proxy`（Surge 风格）

- 解析：`DialerRegistry.register` 读取节点 `underlying-proxy`，构造
  `ChainedProxyDialer`（[Dialer.swift](../ne/Proxy/Core/Dialer.swift#L145)、[#L447](../ne/Proxy/Core/Dialer.swift#L447)）。
- 组级 `underlying-proxy`：`MergedProvider` 会把组级值补到成员
  （[#L1253](../ne/Merged/Core/MergedProvider.swift#L1253)）。
- `connectOver` 覆盖：**HTTP 明文、SOCKS5（非 TLS）、SS 经典 + SS2022（非 kcptun/插件）、Trojan 纯 tcp、AnyTLS、Snell、GostRelay、VLESS tcp/ws/grpc/h2**（REALITY/vision/mux/gun 池组合明确拒绝）。
- 其他协议没有 `connectOver`，链式组合会明确失败；错误在
  [Dialer.swift](../ne/Proxy/Core/Dialer.swift#L63) 默认实现。
- App 侧 NE 启动恢复：`startVPNTunnel()` 只是请求，系统在会话拆卸/provider 启动失败时会接受并停在 `.connecting`（且 `.disconnecting` 期间的 start 会被静默丢弃，不抛错）。App 现以 6s 看门狗判定卡死 → stopVPNTunnel 后重试（首次 + 最多 2 次），`.disconnecting` 先等拆除完成再启动；用户主动关闭不误拉起，正常启动路径无额外延迟/重试；耗尽后 UI 显示「连接失败，请手动重连」。
- RealityTLS `sendBytes` 生命周期：握手完成前排队在 `pendingPayloads`；握手失败/对端在握手阶段断开/ready 前 cancel 时全部以对应错误回调且恰好一次（≤5s），握手完成前 EOF 立即以 `RTLErrorConnectionClosed` 失败（不再干等 15s 握手超时）；正常路径发送字节/时序不变。
- 代理拨号对 `ECONNREFUSED` 现在快速明确失败（Network.framework 之前报成 .waiting 永不失败，导致挂死），错误文案「连接被拒绝（对端端口没有监听）」。
- 可作为内层的协议：SOCKS5 / HTTP / Trojan（REALITY 或普通 TLS tcp）/ VLESS（非 mux、非 ShadowTLS/Restls/JLS）/ AnyTLS / VMess（仅 REALITY tcp）/ Snell（无 ShadowTLS/obfsTLS）/ Shadowsocks / Gost relay。
- 典型失败：**非 REALITY 的 VMess**、SSR/SSH/Sudoku/Mieru/ShadowQUIC/Hysteria/TUIC/TrustTunnel/MASQUE/SDP 作为内层；`SS+kcptun/插件/ShadowTLS`；`Trojan ws/grpc/h2/quic/mTLS-ECH`；`VLESS REALITY/vision/mux/gun 池`；L3 隧道节点（wg/ts/zt/et/openvpn/masque-CONNECT-IP）配前置会启动期 fail-fast。链式 UDP 未实现（明确丢弃不直连）。

### 5.2 mihomo `dialer-proxy`

mihomo 每个 proxy 有 `dialer-proxy`（[base.go:199](../../../go/pkg/mod/github.com/metacubex/mihomo@v1.19.34/adapter/outbound/base.go)）。
本项目已实现：节点级 + 组级继承（组级是兼容扩展，mihomo 上游 `adapter/outboundgroup/parser.go:68` 禁止组级，只打 error）；
值可以是具体策略名或策略组名，组在**连接时**按当前选中成员展开，成员自身可再有 dialer-proxy（递归、maxDepth=8、访问集合环路检测）；
与 `underlying-proxy` 同时配置时按 mihomo 语义取 `dialer-proxy`（忽略 underlying-proxy 并打日志）；测速/健康检查沿链探测，不再直连测服务器 TCP；
非法链式配置（无 connectOver、自引用、环、不存在策略）在注册或启动期明确 badConfig，绝不静默直连。真实 E2E 见 `scripts/run-dialer-proxy-selftest.sh`。
- 未实现：链式 UDP（明确丢弃）、链式 + gun 池组合（明确拒绝）、VMess 作为内层（无 connectOver，明确拒绝）。

### 5.3 mux

- VLESS：原生 mux.cool + XUDP（`VLESSMux.swift`）；mux 与 vision 互斥。
- KCPTun：内部 smux v2（`KCPTunStream.swift`），不是通用 smux。
- 通用 `smux`/`singmux`：❌。mihomo 在
  [adapter/parser.go:234](../../../go/pkg/mod/github.com/metacubex/mihomo@v1.19.34/adapter/parser.go)
  用 `NewSingMux` 包装任意 proxy；本项目没有等价的通用 wrapper。

### 5.4 分组

mihomo 的 group 类型（select/url-test/fallback/load-balance）不是 outbound
adapter；本项目在 `Profile`/`MergedProvider` 侧有对应选择逻辑。本文不展开，
`rematch` 已在规则层实现（不是 outbound adapter）；作为策略组成员仍不支持。

Surge 风格的 `smart` 已实现（不是 url-test 别名）：按「延迟 + 最近真实拨号
成功 + 从未成功/样本过期惩罚」打分，并带防抖（新候选需快 15% 且至少快 10ms
才切换）；拨号失败节点沿用 `LatencyStore` 的 45s 冷却。打分与防抖的纯逻辑
见 `ne/Merged/Core/LatencyStore.swift` 的 `SmartGroupRanking`，
`scripts/run-smart-group-selftest.sh` 覆盖 11 项。

## 6. UDP 矩阵

| 类型 | 原生 `udpTransport` | 说明 | 证据 |
|---|---|---|---|
| direct | `DirectUDPTransport` | 物理网卡直连 | `StreamProxyEngine.deliverUDP`、`LocalProxyServer.udpTransport` |
| shadowsocks | ✅ | 经典 AEAD + 2022 AES 单 PSK；kcptun 不可用；`udp-over-tcp`（UOT v1/v2）可用（SS2022+UOT 拒绝） | [ShadowsocksDialer.swift](../ne/Proxy/Shadowsocks/ShadowsocksDialer.swift)、[ShadowsocksUDPTransport.swift](../ne/Proxy/Shadowsocks/ShadowsocksUDPTransport.swift) |
| ssr | ✅ | 6 protocol × 3 cipher（aes-*-cfb），obfs 不作用于 UDP | [SSRDialer.swift](../ne/Proxy/SSRDialer.swift) |
| socks5 | ✅ | UDP ASSOCIATE；IPv4/域名/IPv6 | [SOCKS5Dialer.swift](../ne/Proxy/SOCKS5Dialer.swift) |
| http/https | ❌ | HTTP 代理无 UDP | — |
| ssh | ❌ | `direct-tcpip` 仅 TCP | — |
| vmess | ✅ 条件 | 默认 CommandUDP；`xudp: true` 走 mux.cool XUDP；h2/http/httpupgrade 未单独 E2E | [VMessUDPTransport.swift](../ne/Proxy/VMess/VMessUDPTransport.swift) |
| vless | ✅ 条件 | 仅 `xudp: true` 且 `flow` 为空 | [VLESSDialer.swift#L226](../ne/Proxy/VLESS/VLESSDialer.swift#L226) |
| trojan | ✅ | UDP associate；链式仅 tcp | [TrojanDialer.swift#L157](../ne/Proxy/Trojan/TrojanDialer.swift#L157) |
| snell | ✅ v3+ | 每条 5-tuple 一条 TCP | [SnellDialer.swift#L1231](../ne/Proxy/Snell/SnellDialer.swift#L1231) |
| hysteria | ✅ | v1 UDP session | [Hysteria1Dialer.swift#L172](../ne/Proxy/Hysteria/Hysteria1Dialer.swift#L172) |
| hysteria2 | ✅ | QUIC DATAGRAM/session | [Hysteria2Dialer.swift#L132](../ne/Proxy/Hysteria/Hysteria2Dialer.swift#L132) |
| tuic | ✅ | TUIC UDP | [TUICDialer.swift#L101](../ne/Proxy/TUICDialer.swift#L101) |
| shadowquic | ✅ | 默认 DATAGRAM 0x03、`udp-over-stream` 0x04；`max-datagram-frame-size` 支持；1000 报文稳定性 | [ShadowQUICDialer.swift#L170](../ne/Proxy/ShadowQUIC/ShadowQUICDialer.swift#L170) |
| mieru | ✅ | Mieru UDP transport | [MieruDialer.swift#L720](../ne/Proxy/Mieru/MieruDialer.swift#L720) |
| anytls | ✅ | UOT；mihomo 服务端 8/16KB 上限 | [AnyTLSDialer.swift](../ne/Proxy/AnyTLS/AnyTLSDialer.swift) |
| sudoku | ✅ | UoT（StartUoT 会话） | [SudokuUDP.swift](../ne/Proxy/Sudoku/SudokuUDP.swift) |
| gost-relay | ✅ | relay UDP 关联（固定目标绑定）2B BE 帧；IPv4/域名 + 200/1000 报文稳定性；`scripts/run-gost-relay-selftest.sh` |
| masque | ✅ 条件 | `h3-l4proxy` + `udp:true` | [MASQUEDialer.swift#L140](../ne/Proxy/MASQUE/MASQUEDialer.swift#L140) |
| trusttunnel | ✅ 条件 | `udp: true`；H2/H3 `_udp2` | [TrustTunnelDialer.swift](../ne/Proxy/TrustTunnel/TrustTunnelDialer.swift) |

### 6.1 数据面 UDP 路径

- TUN：`StreamProxyEngine.deliverUDP` 按 5-tuple 找 `udpTransport`；没有就
  打日志丢弃（[StreamProxyEngine.swift#L645](../ne/Merged/Core/StreamProxyEngine.swift#L645)），
  不会退回 mihomo。
- 本地代理 SOCKS5 UDP ASSOCIATE：解析 ATYP 0x01/0x03/0x04（IPv4/域名/IPv6）；
  域名在本地解析成 IP（注入的 DnsProxy 优先，失败回退 getaddrinfo，IPv4 优先 / IPv6 回退）；
  回包 header 用**目标**地址族（不再用 client 源地址）；每个目标复用一条出口；
  FRAG≠0、未知 ATYP、长度不足明确丢弃并记日志（[LocalProxyServer.swift](../ne/Merged/Net/LocalProxyServer.swift)）。
  出口按规则选：DIRECT 走物理网卡（回环目标走 lo0），流式代理用协议自己的 `udpTransport`。
  自检 `scripts/run-local-socks-udp-selftest.sh`（39 项，IPv4/域名/IPv6 × 32/1200/8192B + 非法报文）。
- DIRECT 出口：未经过 fake-IP 的目标（IPv6、IPv4 字面量）本身就是真实地址，不再被误判
  “缺真实 IP”丢弃；回环目标跳过物理网卡绑定（`DirectEgress.isLoopbackTarget`）。
  `scripts/run-ipv6-direct-selftest.sh` 已修复并可作为该路径回归。

## 7. 测试环境与验收

### 7.1 可用服务端

| 环境 | 地址/用途 | 备注 |
|---|---|---|
| 本机测试机 `10.0.0.2` | `docs/TEST-ENV.md` 的远端 Linux；mihomo、easytier-core、docker、python/socat | 公网出口 `199.21.175.97`，但**该地址不是入站监听**；测试入口用 `10.0.0.2`（WG）或内网地址 |
| Ali VPS `101.132.140.150` | `ssh -i ~/.ssh/ali_rsa root@101.132.140.150`；官方 TrustTunnel endpoint v1.3.1-rc.1 二进制、Caddy 的 Let's Encrypt 真证书 | 已实测 H2/TCP/UDP 公网 E2E；可用真证书起「受信证书」服务端；测试后清理进程 |
| AWS VPS `54.172.152.193` | `ssh -i ~/.ssh/Free.pem admin@54.172.152.193`（sudo 免密）；TCP/UDP echo `19001`（socat） | 公网入站、干净 Debian 13，适合起一次性服务端；测试后清理 |
| 本机 `Tools/` | XrayServer、RealityServer、SSRServer、Snell*、TUICUDPSelfTest、ShadowQUICServer、MASQUEServer、MASQUEH2Server、SOCKS5TestServer.py | 多数自检自带服务端 |
| `build/servers/mihomo` | 本机 mihomo 二进制（v1.19.34） | 仅测试用，不能链接进产物 |
| `/tmp/sing-box` | 本地离线构建的 sing-box 1.14.4（`-tags with_quic,with_utls,...`） | 与 `build/servers/mihomo` 互补的服务端（gRPC/ws/QUIC/ShadowTLS 等）；不入库 |

> 「没有服务端」不构成免验理由：需要公网入口或受信证书时按 `docs/CHECKLIST.md` §8 的
> 真实 VPS 自建（Ali VPS / AWS VPS），规矩见 `docs/TEST-ENV.md`。

### 7.2 验收标准

1. 节点注册日志出现“原生 <type>”，没有“仍走 Go”/没有 `TsbridgeProxy*`。
2. 真实 TCP E2E：连接成功、双向大文件/半关闭不中断。
3. 真实 UDP E2E：首包和回包、5-tuple 复用、超时清理。
4. 不支持的变体：注册阶段明确失败（或 `supports()` 拒绝），不能静默忽略
   `reality-opts`/`shadow-tls-opts` 等字段。
5. `lite` 产物 `strings SDPNE | grep -c metacubex/mihomo` = 0，
   `TsbridgeProxy` = 0；`scripts/audit-licenses.sh` 通过。
6. 每个新变体至少补一个纯协议自检或互操作脚本；测试服务端和地址写进
   `docs/TEST-ENV.md`/本文件，不写密钥。

## 8. 优先级：Top 10 缺口（按一般用户常见度）

1. ~~VMess HTTPUpgrade / early data / h2~~：已在 `720470f` 完成。
2. **VLESS XHTTP**：h2/HTTPUpgrade 已在 `4a01bea` 完成，XHTTP stream-one/packet-up/stream-up 已在 `5bd9453`/`0bf5fd6` 完成；1MB 流控已稳定；xmux/自定义 headers 仍是缺口。
3. **Shadowsocks 插件 / UDP**：simple-obfs / v2ray-plugin / shadow-tls v3 已完成；`udp-over-tcp`（UOT v1/v2）本轮完成；剩余 restls/jls、shadow-tls v1/v2。
4. ~~SOCKS5 UDP ASSOCIATE~~：已在 `361c03c` 完成。
5. **Trojan 的 ShadowTLS/Restls/JLS + client-fingerprint**：
   REALITY raw tcp 已在 `377b49a` 完成；剩余 TLS 修饰器。
6. **Hysteria2 realm / ECH / client-fingerprint**：realm 在新版 mihomo 配置中出现。
7. **AnyTLS ShadowTLS/Restls/JLS**：UDP 已在 `a4938d3` 完成；剩余 TLS 修饰器。
8. **Snell ShadowTLS/Restls 与剩余 obfs**：Snell 节点常用 obfs/ShadowTLS。
9. **TUIC `udp-over-stream` / `quic-stack=network`**：`udp-over-stream` v1/v2 已在 `777b3c0` 完成；Network 栈 SNI≠server 仍拒绝。
10. **TrustTunnel ECH / client-fingerprint**：H2/H3 + pool/health-check + 公网受信证书 E2E（含 H2 主机名校验修复）已完成；剩余 TLS 指纹能力。

> 次优先：MASQUE `remote-dns-resolve`/`dns`/`ip-stack`、通用 `smux`/`singmux`、
> `dialer-proxy`、`rematch`、`mkcp`/`mekya`、`tlsmirror`。

## 9. 建议派给子智能体的任务（按写作用域）

| 任务 | 写作用域 | 为什么这样切 |
|---|---|---|
| **A. Transport 变体** | `ne/Proxy/Core/TransportLayer.swift`、`WebSocket.swift`、`GRPCTransport.swift`，XHTTP stream-one；VMess h2/http/httpupgrade、VLESS h2/httpupgrade 已完成 | XHTTP packet-up/stream-up、xmux 单独实现 |
| **B. TLS 修饰器** | `ne/Proxy/Core/ProxyTransport.swift` + 新增 ShadowTLS/Restls/JLS/ECH/TLSMirror 实现；各协议只接配置 | 这些是跨协议的 TLS 层能力，集中一个 owner，避免重复实现 |
| **C. UDP 补齐** | SOCKS5（已完成）、AnyTLS/Sudoku/GostRelay 的 UDP；SS/TUIC 的 UDP-over-TCP/Stream（SS UOT、Sudoku UoT 已完成，GostRelay UDP 已完成）；各自协议文件 + 测试 | 按协议文件拆分，共享 `DialerRegistry` 由 lead 统一改 |
| **D. TrustTunnel H3** | `ne/Proxy/TrustTunnel/`、HTTP3 复用、TrustTunnel 文档 | 已完成：H2/H3 TCP/UDP + 官方 endpoint 公网 E2E |
| **E. 链式/通用 mux** | `ne/Proxy/Core/Dialer.swift`、新 mux 实现；`dialer-proxy`/`smux` | 会碰注册表，必须单独 owner，lead 最后合 |

共享文件（`DialerRegistry.implementations`、`NativeProxyTypes`、
`project.yml`、`docs/ARCHITECTURE.md`、拓扑图）由 lead 统一改，子智能体不要
各自改注册表/工程文件，否则必冲突。

## 10. 结论

- 当前实现不是“mihomo 全兼容”，而是“常用 20 个类型、其中大部分有变体缺口”。
- 最大的系统性缺口不是某个协议，而是 **transport 变体、TLS 修饰器、UDP 覆盖**
  三组横切能力；它们一次补齐会同时改善多个协议。
- 类型层面已无完全缺失项（`rematch` 为规则层等价实现，不能作为策略组成员）；`direct`/`dns`/`reject` 已在
  控制面等价实现。
- 在补齐前，未支持的变体必须继续在注册阶段明确失败，不能静默忽略配置字段；
  Trojan/VMess/AnyTLS 的 `supports()` 目前对 shadow-tls/restls/jls 等 `maps`
  没有拒绝，是下一轮最值得先修的“静默错误”问题。
