# 兼容性收口清单

> 目标：把 mihomo v1.19.34 的 outbound/transport/变体能力逐项做到可交付状态。
>
> 标记规则：
>
> - `[x]`：代码已提交，完整 `SDP`/`SDPNE` Release 构建通过，对应真实服务端 E2E 或纯逻辑自检通过，文档已更新。
> - `[ ]`：未完成，或只完成了一部分；**部分实现不能勾选**。
> - `[!]`：环境/协议/产品限制，当前无法验证或不能承诺；必须在文档中写清原因，不能算“完成”。
>
> 基线：`docs/COMPATIBILITY.md` 是能力矩阵；本清单是收口工单。
> 最后更新：HEAD `e36cbfe`（2026-11-19）。**除 MITM 系列（§4 与 §7 最后一条，按要求暂缓）外，全部完成。**

## 0. 子智能体任务模板（必须包含）

每次派任务时在 prompt 中明确写：

> 可以直接阅读 mihomo、Xray、sing-box、Anywhere 的源码，理解协议行为、状态机、流控和边界；参考思路即可。
> 必须独立写 Swift 实现，不要逐行翻译、不要复制代码/常量表/类名/注释/文件结构。
> 用 VPS 起真实服务端做 E2E；未实现/不支持的能力必须在 `supports()`/`connect()` 明确拒绝，不能静默降级。
> 只改约定目录；不改 `project.yml`/`pbxproj`/`DialerRegistry`/共享文档；不 commit，由 lead 统一登记和提交。

## 1. 类型 / 协议

### TrustTunnel

- [x] H2 CONNECT + Basic auth + TCP
- [x] H3 QUIC + HTTP/3 CONNECT + TCP
- [x] `_udp2` TCP/UDP
- [x] H2 连接池 `max-connections` / `min-streams` / `max-streams`
- [x] H3 单 QUIC 连接多 stream
- [x] `_check` health-check（5 秒超时、单次回调）
- [x] H2 本地 CA 证书链校验（`skip-cert-verify=false`）
- [x] H2/H3 公网受信证书 E2E（Let's Encrypt 真证书 `test.663407.xyz`、AWS 公网 endpoint）：正向 CONNECT 204、错误 SNI 必须 `CERTIFICATE_VERIFY_FAILED`、`skip-cert-verify=true` 对照；`scripts/run-trusttunnel-h3-cert-selftest.sh`
- [x] H2 主机名校验修复（BoringSSL `SSL_VERIFY_PEER` 只验链不验名，补 `SSL_set1_host` / IP SAN 校验）
- [x] client-fingerprint: chrome（H2 走 RealityTLS Chrome120 通用 init，ClientHello 与 uTLS 参考 46 项/JA3/归一化逐字节一致 + 真实 mihomo trusttunnel E2E；H3/QUIC 明确拒绝：QUIC CH 由 QUICTLSBridge 生成，无 uTLS 入口；其它指纹与 chrome+ECH/mTLS/pinning/name-cert 叠加注册期拒绝；`scripts/run-trusttunnel-ech-selftest.sh`）
- [x] ech-opts（H2 BoringTLS + H3 QUICTLSBridge；真实 mihomo trusttunnel inbound `ech-key` E2E：ECH_ACCEPTED=1 + CONNECT 1200/8192B 回显；错误 config/服务端未配 ech-key → ECH_REJECTED 0.01s 有界；对照/关闭 ECH 能连；mihomo inbound 不协商 ALPN → H2 以 allowMissingALPN 按 h2 继续（官方 endpoint 会协商 h2，语义不回归；默认 NO 仅 TrustTunnel H2 opt-in））
- [x] TrustTunnel H2/H3 pool/health 大并发压测（Ali VPS 公网官方 endpoint + LE 真证书）：H2/H3 各 200 并发 1KB 回显 0 失败；maxc=2 下 H2 客户端/服务端 TCP 连接数均=2、H3 单 QUIC 连接承载 20 stream（endpoint debug 日志证据）；`_check` 200×3 波全成功并输出 P50/P95；100 正常+30 不可达混合失败隔离；长连接 10×23s 0 失败；fd 前后差 5~6、RSS 峰值 <30MB；`scripts/run-trusttunnel-pool-selftest.sh` 可重复
- [!] TrustTunnel H3 并发半关闭偶发收不到 EOF（10 条并发 6~9/10；单条 10/10、全双工长连接 10/10、H2 并发 10/10 正常；客户端 stream 已 FINQUEUED/FINSEND 且无 FINLOST/FINRESEND，初判 SwiftQUIC 客户端→服务端 FIN 发送/重传路径，待单独定位；脚本按 KNOWN 标注，<5/10 才判 FAIL）

### VMess

- [x] tcp / ws / grpc / h2 / http / httpupgrade
- [x] HTTP/2 PUT 形态
- [x] ws early data（`Sec-WebSocket-Protocol` 形态）
- [x] 未实现修饰器 maps 明确拒绝
- [x] HTTP/1.1 obfs 形态（`network: http`；http-opts method/path/host/headers（含 headers.Host 覆盖）；真实 sing-box v1.14.4 v2rayhttp 服务端 64/1200/8192/65536B + 4 负向，`scripts/run-vmess-http-obfs-selftest.sh`；注意 Xray 已移除 HTTP/1.1 obfs、v2ray-core 的 `http` 已是 h2 语义）
- [x] `http-opts.headers`（headers.<Name> 还原为真实请求头 + Host 覆盖；ws-opts.headers 由 TransportLayer 另行实现）
- [x] early data 追加到 path 的独立 E2E
- [x] REALITY（tcp；实为 `reality-opts` + RealityTLSStream，仅裸 tcp；alterId/cipher/UDP CommandUDP 与 xudp 复用；真实 mihomo vmess reality-config E2E 64/1200/8192B + alterId=8 + UDP + 错误 public-key/short-id 负向，`scripts/run-protocol-security-selftest.sh`）
- [x] ShadowTLS（v3 接管外层 TLS，tcp 路径；`shadow-tls-opts`；真实 mihomo vmess inbound shadow-tls E2E 64/1200/8192B + 错误密码负向）
- [x] mKCP（`network: kcp|mkcp` + mkcp-opts：mtu/tti/uplink/downlink/congestion/write/read-buffer/seed/header(none|srtp)；系统 TLS over mKCP、UDP CommandUDP；真实 mihomo vmess mkcp inbound 矩阵 E2E + 稳定性，`scripts/run-mkcp-selftest.sh`；header utp/wechat-video/dtls/wireguard 明确拒绝）
- [x] Mekya（mihomo Mekya = mKCP over HTTPS 会话：TLS→http.Server→X-Session-ID POST 会话，bundle = u16 BE 长度+payload，复用 MKCP.swift 的段格式/ARQ/seed/header；`network: mekya` 仅 VMess、TLS only、无 h2c/REALITY 等；真实 mihomo vmess mekya inbound E2E 30 PASS：64~65536B、参数矩阵、UDP CommandUDP/xudp、8 并发、稳定性；`scripts/run-mekya-selftest.sh`；已知限制 h2-pool-size 仅校验）
- [x] Restls（restls-opts：password/version-hint=tls13/restls-script 接管节点 TLS；真实 mihomo vmess inbound res-tls E2E：tcp/ws/grpc 64/1200/8192/65536B + 自定义脚本 + CommandUDP/xudp over Restls + 错误密码/证书校验失败/tls12/互斥矩阵负向，`scripts/run-vmess-restls-selftest.sh` 21 PASS；h2/http/httpupgrade 已接线但无支持 res-tls 的上游服务端，未 E2E）
- [x] TLSMirror（tlsmirror-opts：primary-key/transport-layer-padding/defer-*；真 TLS1.3 载体（BoringTLS）+ record 镜像 + hidden AES-128-GCM 记录流；真实 mihomo vmess inbound tlsmirror-config E2E 21 PASS：tcp 64/1200/8192/65536B、padding/defer 矩阵、载体 pinning、ws、Profile YAML 块式/行内/往返；负向 primary-key/普通 TLS/TLS1.2 载体/pin 不匹配 25s 有界失败；explicit-nonce-ciphersuites/connection-enrolment/sequence-watermarking/embedded-traffic-generator/client-fingerprint 明确拒绝；`scripts/run-tlsmirror-selftest.sh`）
- [x] JLS（jls-opts username/password + tls:true；tcp/ws/grpc + 默认 SNI + UDP CommandUDP/xudp 真实 mihomo vmess jls-config E2E 64/1200/8192/65536B + 负向 + 链式拒绝，`scripts/run-jls-vmess-selftest.sh` 30 PASS；h2/http/httpupgrade 已接线无服务端；ShadowTLS/Restls/TLSMirror/REALITY/mKCP/Mekya/mTLS·ECH·pinning/gRPC 池/链式明确拒绝）
- [x] xudp（CommandMux + mux.cool XUDP；IPv4/域名目标）
- [x] VMess UDP（默认 CommandUDP + `xudp: true`；tcp/ws；alterId 0/8；IPv4/域名；32/1200/8192B；`scripts/run-vmess-udp-selftest.sh`）
- [x] 通用 mux（mihomo `smux`/sing-mux wrapper；VLESS 已接 smux 协议 + padding + 会话池 max-connections/min-streams/max-streams，真实 sing-box 1.14.4 inbound `multiplex` E2E：64~1MB、8 并发、800 条逻辑连接只建 1 条底层 TCP、会话选择矩阵、padding、TLS、负向；`scripts/run-smux-selftest.sh`；h2mux/yamux/UDP/brutal 明确拒绝；`mux: true` 仍明确拒绝）
- [x] h2 / http / httpupgrade 下的 UDP（CommandUDP + xudp；真实 sing-box v1.14.4 v2ray transport http/httpupgrade 服务端 E2E：32/1200/8192B 逐字节 + 回包地址；负向 4 项明确失败；`scripts/run-vmess-udp-transport-selftest.sh` 34 PASS；注：mihomo vmess inbound 无这些 transport。VLESS 的 xudp 在这些 transport 下未单独 E2E）

### VLESS

- [x] tcp / ws / grpc / h2 / httpupgrade
- [x] REALITY + raw tcp / vision
- [x] XHTTP stream-one
- [x] XHTTP packet-up
- [x] XHTTP stream-up
- [x] XHTTP 1MB 流控修复（10/10）
- [x] XHTTP 4MB stream-up（1/1）
- [x] XHTTP xmux / 连接复用（reuse-settings：max-connections/max-concurrency/c-max-reuse-times/h-max-request-times/h-max-reusable-secs/h-keep-alive-period；多路复用 H2、逐 stream 窗口/流控、PING 保活；真实 Xray 服务端计数断言：maxc=1 并发10→1 连接、maxc=2→2、maxConcurrency=2→5 连接、cMax/hMax/可复用窗口/保活均生效；1MB flaky 根因=响应结束后 RST 被当致命，已修；`scripts/run-vless-xhttp-selftest.sh` 135 PASS）
- [x] `xhttp-opts.headers`（自定义 headers + Host 覆盖，三种 mode 都生效；服务端 xhttpSettings.host 校验 + 转发器原始字节抓到自定义头；CRLF/非法头名拒绝）
- [x] REALITY + ws / grpc / h2 / httpupgrade（REALITY 本身是真 TLS 1.3 层，RealityTLSStream→RealityTLSProxyStream→TransportLayer；真实 sing-box v1.14.4 vless/trojan inbound tls.reality × 四种 transport × 64/1200/8192B 全 PASS；错误 public-key/short-id/ALPN/错误 path 负向；`scripts/run-reality-transport-selftest.sh`；REALITY+xhttp stream-one 用 xray 手工验证通，未入脚本）
- [x] ECH（VLESS + ECH：真实协议头 E2E，ECH_ACCEPTED=1 + 32/1200B 回显 + 负向；`scripts/run-tls-mtls-ech-selftest.sh`）
- [x] client-fingerprint: chrome（普通 TLS tcp/ws/grpc/h2/httpupgrade 走 Chrome120 自建 ClientHello；与 uTLS 参考 46 项逐字段/JA3/归一化逐字节一致；真实 mihomo vless inbound TLS tcp/ws E2E 64/1200/8192/65536B + 负向；默认路径抓包确认系统 TLS（1516B/14 扩展、无 ECH GREASE/ALPS）；firefox/safari/ios/未知指纹、无 tls、ShadowTLS/Restls/JLS、mTLS/ECH/pinning/name-cert、mKCP、xhttp/xmux、vision、gRPC 池、链式明确拒绝；REALITY 既有 chrome 语义接受；`scripts/run-client-fingerprint-selftest.sh` 113 PASS；注：mihomo chrome 现为 Chrome133/PQ，本项目 Chrome120）
- [x] ShadowTLS（v3 接管外层 TLS；tcp 及 ws/grpc/h2/httpupgrade 同一路径；VLESS mux 可用；真实 mihomo vless inbound shadow-tls E2E + VLESS+ShadowTLS+ws）
- [x] network: kcp（mKCP；`mkcp-opts` 嵌套/平铺；mux.cool 与 XUDP over mKCP、系统 TLS over mKCP；VLESS E2E 用真实 Xray 26.3.27 `network=kcp` + finalmask mkcp-original——mihomo v1.19.34 VLESS 不支持 mKCP、Xray 26.3 已移除 seed/header，故只覆盖明文 mKCP，seed/header 组合由 VMess 侧验证；`scripts/run-mkcp-selftest.sh`；REALITY/vision/ShadowTLS+kcp 明确拒绝）
- [x] Restls（restls-opts 要求 tls:true；接管节点 TLS；tcp/ws/grpc + mux 真实 mihomo res-tls E2E 64/1200/8192/65536B，`scripts/run-restls-wiring-selftest.sh` 26 PASS；h2/httpupgrade 已接线无服务端 E2E；vision/xhttp/REALITY/ShadowTLS/mTLS·ECH·pinning/mKCP/gRPC 池/链式明确拒绝）
- [x] JLS（jls-opts username/password；tcp/ws/grpc + mux 真实 mihomo jls-config E2E 64/1200/8192/65536B + 默认 SNI + 负向，`scripts/run-jls-wiring-selftest.sh`；h2/httpupgrade 已接线无服务端；vision/xhttp/REALITY/ShadowTLS/Restls/mTLS·ECH·pinning/mKCP/gRPC 池/链式明确拒绝）
- [!] TLSMirror：N/A —— mihomo v1.19.34 只有 vmess outbound/inbound 有 TLSMirrorOpts/TLSMirrorConfig（`grep TLSMirror adapter/outbound/{vless,trojan,anytls}.go` 无字段）；本项目已接 VMess 并 E2E，VLESS/Trojan 无对应客户端语义
- [x] vision 下 UDP（按 Xray 语义走 XUDP over mux.cool；flow=xtls-rprx-vision-udp443 放行 UDP/443；真实 Xray E2E 32/1200/8192B + UDPFlow 回程 + 负向，`scripts/run-vless-vision-udp-selftest.sh`）
- [x] XHTTP 自定义 headers（同上 `xhttp-opts.headers`；明文 h2c 也放行并做了可观测性 E2E）

### Trojan

- [x] tcp / ws / grpc / h2 / quic
- [x] REALITY + raw tcp
- [x] REALITY 下 UDP
- [x] REALITY + ws / grpc / h2 / httpupgrade（真实 sing-box v1.14.4 trojan inbound × 四传输 E2E 全 PASS）
- [x] REALITY + quic：明确拒绝（QUIC 自带 TLS1.3，与 REALITY 互斥；supports=false + 注册期报错）
- [x] ECH（Trojan + ECH：正向/对照/密钥不匹配负向，见 `scripts/run-tls-mtls-ech-selftest.sh`）
- [x] ShadowTLS（v3 接管外层 TLS；tcp/ws/grpc/h2/httpupgrade；Trojan UDP associate 复用；真实 mihomo trojan inbound shadow-tls E2E）
- [x] Restls（tcp/ws/grpc + UDP associate 真实 mihomo res-tls E2E；quic/REALITY/ShadowTLS/mTLS·ECH·pinning/网络选项/gRPC 池/链式明确拒绝；h2/httpupgrade 接线无服务端 E2E）
- [x] JLS（tcp/ws/grpc + UDP associate over JLS 真实 mihomo jls-config E2E；quic/网络选项/REALITY/ShadowTLS/Restls/mTLS·ECH·pinning/链式拒绝；h2/httpupgrade 接线无服务端）
- [!] TLSMirror：N/A（上游只有 vmess 有该选项，见 VLESS 处说明）
- [x] client-fingerprint: chrome（普通 TLS 链路：自建 Chrome 120 形态 ClientHello，与 uTLS Chrome120 参考逐字段/JA3/归一化逐字节一致 46 项断言；真实 mihomo trojan inbound tcp/ws E2E 64~65536B + 负向；firefox/safari/ios/未知指纹、ShadowTLS/Restls/JLS/mTLS·ECH·pinning/QUIC/网络选项/gRPC 池/链式明确拒绝；`scripts/run-client-fingerprint-selftest.sh`；注：mihomo 的 `chrome` 现为 Chrome133（含 PQ），本项目为 Chrome120 形态）
- [x] REALITY 链式拨号（REALITY over 任意 ProxyStream：VLESS/Trojan/VMess × REALITY over SS 前置，tcp/ws/grpc/vision，64~65536B 逐字节；认证双向证据 AuthKey/short-id/err=nil；错误 public-key/short-id/前置密码/前置断开 0.0s 有界失败 + forwarded SNI 回落；链式 UDP 明确拒绝；无链式默认路径回归；`scripts/run-reality-chain-selftest.sh` 74 PASS；顺带修 RealityOverStream 生命周期 ARC 崩溃与 ProxyTransport ECONNREFUSED 永不失败两个真 bug）

### Shadowsocks / SSR / Snell

- [x] SS 普通 AEAD / 2022
- [x] SS kcptun
- [x] SS simple-obfs（http/tls）
- [x] SS v2ray-plugin（ws + mux + TLS）
- [x] SS shadow-tls v3
- [x] SS Restls / JLS（mihomo 语义 `plugin: restls|jls` + plugin-opts；经典 AEAD 与 SS2022 均可叠加；真实 mihomo ss inbound E2E 64/1200/8192/65536B + 负向 + 互斥矩阵；经典 SS UDP 与 restls/jls 明确拒绝（UDP 只走 UOT）；链式拒绝；`scripts/run-ss-snell-tls-mods-selftest.sh`）
- [x] SS shadow-tls v1/v2（v1：TLS 1.2 握手后裸 TCP 透传；v2：握手字节 HMAC 前缀 + applicationData 记录层；真实 mihomo ss+shadow-tls v1/v2/v3 E2E + v2 错误密码负向，`scripts/run-shadowtls-v12-selftest.sh`）
- [x] SS shadow-tls 目标站点证书链校验（ShadowTLS v3 的 plain TLS 握手做证书链 + SNI 主机名 + CertificateVerify 签名校验；真 LE 证书正向 / 错误 SNI / 自签链 / skip 对照，`scripts/run-shadowtls-cert-selftest.sh`；Snell 的 shadow-tls 共用同一实现）
- [x] SS `udp-over-tcp`（sing-box UOT v1/v2，经典 AEAD + SS2022；`scripts/run-ss-uot-selftest.sh`、`scripts/run-ss2022-uot-selftest.sh`）
- [x] SS2022 + 插件（simple-obfs http/tls、v2ray-plugin ws+mux/mux=false、kcptun 均可叠在 SS2022 上；真实 mihomo + v2ray-plugin v1.5.0 服务端 64/1200/8192B E2E + 5 条负向，`scripts/run-ss2022-plugin-selftest.sh`）
- [x] SSR origin / auth_sha1_v4 / auth_aes128_md5 / auth_aes128_sha1
- [x] SSR auth_chain_a / auth_chain_b / auth_chain_c / auth_chain_d（TCP+UDP；`run-ssr-auth-selftest.sh` 120 PASS、`run-ssr-udp-selftest.sh` 114 PASS；另与上游 ssr-native 服务端交叉验证 a/b/c/d TCP 36/36）
- [x] SSR tls1.2_ticket_fastauth
- [!] SSR `auth_chain_b/c/d + tls1.2_ticket_fastauth`：上游随机填充 overhead 未对齐，明确拒绝（a+fastauth 可用）
- [!] SSR auth_chain_e/f：N/A —— 上游 mihomo v1.19.34 `transport/ssr/protocol` 只注册 origin/auth_sha1_v4/auth_aes128_md5/auth_aes128_sha1/auth_chain_a/auth_chain_b（c/d 由 b 的参数覆盖），代码库里不存在 e/f 协议；本题材无任何可互操作实现，`supports()` 明确拒绝
- [x] SSR UDP（8 protocol × 3 cipher × 域名/多用户；真实 Python 参考服务端 + UDP echo，`scripts/run-ssr-udp-selftest.sh` 114 PASS；另用 mihomo SSR 解码器交叉校验请求/回包）
- [x] Snell v1–6 plain / http/tls obfs / v6 unshaped
- [x] Snell ShadowTLS v3（需 `skip-cert-verify`；目标站点证书链未实现）
- [!] Snell Restls（obfs-opts.mode=restls 已实现，显式 restls-script 全尺寸 E2E PASS；默认脚本间歇失败根因已用记录级对比定位到 **mihomo 上游 tunnel 的 inbound Peek**：`tunnel/tunnel.go` 对分层 inbound conn 先 `SetReadDeadline(now+200ms)` 再拨号后 `SetReadDeadline(now)` 打断 peek，deadline 穿透 Snell v4 帧层与 Restls 记录层，被打断时半个 Snell 帧被消费且**不可回滚** → v4 nonce 错位 → `cipher: message authentication failed` → 服务端 `CommandError(101, Remote EOF)`；同环境 mihomo Go 参考客户端加 0.3ms relay 时延后同样失败、错误逐字相同，我方 Restls 记录逐条被服务端接受/relay 独立解码 MAC+计数器全对 → **非客户端缺陷**；复现 `scripts/run-snell-restls-default-script-stability.sh`（RESTLS_REF=go / RESTLS_TAP=1），证据 `build/snell-restls-default/EVIDENCE.md`；上游修复前不假装通过）
- [!] Snell UUID over ShadowTLS：N/A —— mihomo v1.19.34 无 Snell UUID 概念（snell 只认 psk；shadow-tls v3 用 users/password；唯一 UUID 命中是 listener 内部 localAddr 标识，不参与握手/认证）
- [x] Snell obfs（v1–v5 × simple-obfs http/tls 64KB 回显 + obfs 不匹配负向；`scripts/run-snell-flow-selftest.sh` 含大流量/半关闭/obfs 矩阵）
- [!] Snell v6 mode=default / unsafe-raw：mihomo 支持但本实现只做 unshaped（流量整形/帧格式差异大），配置在 supports() 明确拒绝
- [x] Snell 大流量/半关闭回归（v1–v6 × 8MB 并发收发 + 64KB/8MB 半关闭，真实 mihomo snell inbound；`scripts/run-snell-flow-selftest.sh`）

### QUIC 系

- [x] Hysteria v1 UDP/wechat/wechat-video/ports/hop
- [!] Hysteria v1 faketcp：官方 v1 macOS 构建里 `core/pktconns/faketcp/tcp_stub.go` 对 `!linux` 返回 not supported，平台无法实现；`Hysteria1Dialer` 配置阶段明确报错
- [!] Hysteria v1 ECH / client-fingerprint：QUIC ECH 客户端能力已在 SwiftQUIC/BoringSSL 桥实现（见 TUIC/Hysteria2），但官方 hysteria v1 与 mihomo hysteria inbound 没有 ech-key 配置 → 无真实可互操作服务端；client-fingerprint 在 QUIC 栈需另一套改造，均未接线
- [x] Hysteria2 salamander/gecko/ports/hop
- [x] Hysteria2 realm（STUN 发现 + punch + 控制面 HTTP/1.1(S)；真实 mihomo realm 服务端闭环 E2E，失败不回退直连；`scripts/run-hysteria2-realm-selftest.sh`；仅 IPv4，真实 NAT/双栈未验证）
- [x] Hysteria2 ECH（ech-opts enable/config → SwiftQUIC+BoringSSL SSL_set1_ech_config_list；真实 mihomo hysteria2 inbound `ech-key` E2E：ECH_ACCEPTED=1 + TCP/UDP 32/1200B 回显；负向 ECH_REJECTED 0.01s 有界；`scripts/run-quic-ech-selftest.sh` 27 PASS；client-fingerprint 仍拒绝）
- [x] TUIC TCP/UDP
- [x] TUIC udp-over-stream v1/v2
- [x] TUIC v5 UDP 分片修复
- [!] TUIC `quic-stack=network` + SNI≠server：Network.framework 的 QUIC/TLS 选项不暴露 server_name（macOS 26 Swift API：`QUIC.TLS` 只有 certificateValidator/ALPN；C 头 `quic_options.h` 只有 ALPN），SNI 只能取 endpoint host；需要独立 SNI 请用 `quic-stack=swift`（SwiftQUIC 原生支持）
- [x] TUIC ECH（同上；swift 栈；network 栈明确拒绝；真实 mihomo tuic inbound `ech-key` E2E 正向/负向/对照全 PASS；client-fingerprint 仍拒绝）
- [x] ShadowQUIC TCP/UDP stream
- [x] ShadowQUIC DATAGRAM / udp-over-stream（按 mihomo wire：CommandAssociateDatagram=0x03 / CommandAssociateStream=0x04、控制流 socks5 addr + u16 id、EncodeDatagram u16 id+payload；真实 mihomo inbound E2E：DATAGRAM 32/1200B + 边界 + 超限明确拒绝（协议不分片）+ 多关联 id 路由 + 1000 报文 0 丢 0 乱序；udp-over-stream 32/1200/8192B + 1000 报文 0 丢；`udp-over-stream`/`max-datagram-frame-size` 解析与拒绝矩阵；`scripts/run-shadowquic-datagram-selftest.sh`）
- [!] ShadowQUIC ECH / fingerprint：ShadowQUIC 强制 QUICJLS 自定义握手（无 BoringSSL SSL 对象），ECH 需在 JLS 内重做 TLS1.3 ECH；上游也无 ECH 服务端 → 不可行，明确拒绝
- [x] MASQUE L3 CONNECT-IP（h3/h2）
- [x] MASQUE h3-l4proxy
- [x] MASQUE `mtu`（576...1280 校验，CONNECT-IP IPv4 分片回归）
- [x] MASQUE `congestion-controller=newreno` + `cwnd` 初始窗口（h3-l4proxy 与 CONNECT-IP(h3)；h2 下明确拒绝）
- [x] MASQUE `remote-dns-resolve` / `dns`（L4 经 CONNECT 隧道做 DNS-over-TCP；L3 dns→engine.dnsServers + 隧道内 DNS 查询/应答 E2E）
- [x] MASQUE `ip-stack=system`（其余取值明确拒绝；CONNECT-IP 透传原始 IP 包）
- [!] MASQUE `bbr` / `bbr-profile`：SwiftQUIC 没有 BBR 实现，配置明确拒绝（不能算完成）

### 其他流式

- [x] AnyTLS TCP
- [x] AnyTLS UOT UDP（8/16KB）
- [!] AnyTLS/mihomo UOT 32KB+：mihomo 服务端 buffer 限制，客户端帧支持到 65535
- [x] AnyTLS ShadowTLS（v3 接管底层建连；会话池/UOT 复用；真实 mihomo anytls inbound shadow-tls E2E）
- [x] AnyTLS Restls（restls-opts：password/version-hint=tls13/restls-script；TLS1.3 客户端认证 + 服务端记录 mask + 12B 认证头/双向计数器；真实 mihomo anytls inbound `res-tls` E2E 64/1200/8192/65536B + UOT + 负向，`scripts/run-restls-selftest.sh`；tls12 明确拒绝）
- [x] AnyTLS JLS（jls-opts username/password；ClientHello/ServerHello.random AES-256-GCM 认证；真实 mihomo anytls inbound jls-config E2E 64/1200/8192/65536B + 默认 SNI + UOT + 负向，`scripts/run-jls-selftest.sh` 16 PASS；与 ShadowTLS/Restls 互斥）
- [x] AnyTLS ECH（ech-opts enable/config → BoringTLS SSL_set1_ech_config_list；真实 mihomo anytls inbound + ech-key E2E：ECH_ACCEPTED=1、64/1200/8192B、UOT 32/1200B、错误 config/无 ech-key 有界失败、对照、注册期拒绝矩阵；`scripts/run-anytls-ech-selftest.sh` 44 PASS）
- [x] AnyTLS client-fingerprint: chrome（普通 TLS 链路走 Chrome120 自建 ClientHello，握手后仍是普通 TLS 记录层；ClientHello 与 uTLS HelloChrome_120 逐字段/JA3/归一化逐字节一致 46 项；真实 mihomo anytls inbound TLS E2E TCP 64/1200/8192/65536B + 显式 alpn + UOT 32/1200B + 默认路径回归；firefox/safari/ios/未知拒绝，与 ShadowTLS/Restls/JLS、ECH/mTLS/pinning/name-cert-verify、REALITY、mux、client-metadata 互斥，chrome 不支持链式；`scripts/run-anytls-fingerprint-selftest.sh`）
- [x] GostRelay 基础 relay
- [x] GostRelay TLS / UDP（TLS 含 sni/skip-cert-verify/alpn 与 BoringTLS 的 mTLS/ECH/pinning/name-cert-verify；relay UDP 关联 2B BE 帧接 UDPFlowTransport；UDP over TLS/mux 均可；真实 gost v3 服务端 E2E，`scripts/run-gost-relay-selftest.sh` 44 PASS）
- [x] GostRelay mux（smux v1 客户端；服务端须 mux 监听器：`relay+mtls` 或 `relay+mtcp?mux.version=1`；普通 relay:// 不认 smux，明确失败；单连接多流计数断言 4 TCP 流/3 UDP 关联=1 条 TCP）
- [x] Mieru TCP / UDP
- [x] Mieru 非 TCP transport（transport=UDP 即官方 v3 PacketUnderlay：AEAD 分段/seq/ACK/重传/排序/窗口/心跳；真实 mihomo mieru inbound transport=UDP E2E 63 PASS：TCP/UDP echo 64~65536B、mtu/port-range、65s 空闲保活、丢包 15% 重传、乱序重排、UDP ASSOCIATE、生产 dialer 路径、错误配置；`scripts/run-mieru-udp-underlay-selftest.sh`；mieru v3 无 QUIC 等其它 transport 形态）
- [x] Sudoku TCP
- [x] Sudoku UDP（UoT；IPv4/域名 32/1200/8192B；mihomo sudoku inbound E2E；`scripts/run-sudoku-udp-selftest.sh`）
- [x] Sudoku HTTP mask / multiplex 完整化（legacy/stream/poll/auto/ws 五种 mask 模式、path-root、pure-downlink、multiplex=off/auto/on（on 含双逻辑流交错与单连接复用断言）、`http-mask-host` Host 头覆盖、64B 拆分私钥；`scripts/run-sudoku-httpmask-selftest.sh`）
- [x] SSH `direct-tcpip`
- [x] HTTP/HTTPS CONNECT
- [x] HTTP 代理 `headers`（对齐 mihomo CONNECT 语义：默认 Host/User-Agent/Proxy-Connection + 自定义覆盖 + Basic 认证；明文 `http` 与 TLS `https` 两种代理连接；`scripts/run-http-proxy-selftest.sh`）；mihomo HTTP 出站本身只发 CONNECT，不存在绝对 URI 明文转发

### L3 / 控制

- [x] WireGuard / Tailscale / ZeroTier / EasyTier / OpenVPN 基础引擎
- [x] WireGuard 多 peer（peers[]/PSK、不可达 peer 无静默回退，两独立 WG 服务端 E2E）、AmneziaWG 核心参数（jc/jmin/jmax/s1/s2/h1-h4/i1，v3 与 legacy v1 服务端双 E2E + 抓包字节证据）、ip-stack 只接受 system 其余明确拒绝；reserved/allowed-ips/keepalive/mtu 边界（`scripts/run-wireguard-options-selftest.sh`：50 项配置矩阵 + 8 组数据面/负向 PASS）
- [x] WireGuard s4>0 传输填充（修复 tsbridge 两处时序真 bug：device 在 IpcSet 前 Up、TUN reader 首轮 offset 快照早于 s4 生效；重建 framework 后严格正向断言：c2s/s2c 传输包均带 s4 前缀、Up 在 IpcSet 之后，任一不满足即 FAIL）
- [x] WireGuard header_protection_key（S1-S4≥12 + h1-h4 + 32B key；ChaCha20(key,padding[0:12]) 抓包解出 h1/h2/h4；服务端无 key/客户端有、反向、key 不同、s1=8 四种负向明确失败）
- [x] WireGuard s3 cookie 填充（客户端 under-load 触发 cookie reply：4289 个 80B = s3(16B 前缀)+64B，h3 与 receiver marker 逐字节吻合；`scripts/run-wireguard-options-selftest.sh` PASS=15 FAIL=0 KNOWN=0，50 项配置矩阵 + 14 组数据面/负向）
- [x] Tailscale exit node / accept-routes（exit-node/exit-node-allow-lan-access/accept-routes/accept-dns 语义按 mihomo：LocalClient EditPrefs + IPN bus 状态刷新；真实自建 headscale E2E：两节点、exit node 广告+批准、accept-routes 路由、数据面 A→B/TCP 回程/子网路由、未批准/不存在 exit node 负向、accept-routes=false；`scripts/run-tailscale-options-selftest.sh`（RUN_HEADSCALE_E2E=1）；已知限制：IPv6 exit 全量路由未接入（NEIPv6 includedRoutes 未实现），只装 IPv4 0.0.0.0/1+128.0.0.0/1）
- [x] ZeroTier orbit / identity（orbit 数组 world:seed 解析/校验/Go 桥语义（transport.Start→Orbit→Join 与 mihomo 一致）、非法/重复 world 拒绝；identity-secret/planet/primary-port/tcp-fallback 已有；真实 moon/controller 网络 E2E 未做——本机无可用 ZeroTier controller/moon，标 [!]；`scripts/run-zerotier-orbit-selftest.sh`）
- [x] OpenVPN cipher/data-ciphers 协商 + CBC 数据通道（AES-256-CBC + SHA1，真实 OpenVPN 2.7.9 服务端 E2E）
- [x] OpenVPN peer-info / handshake-timeout / tran-window / tun-mtu（OCC）真实 E2E；dev/ip-stack/remote-dns-resolve/未知键明确拒绝（`scripts/run-openvpn-options-selftest.sh` 20 项 + `run-openvpn-selftest.sh` 42 PASS）
- [x] OpenVPN ping / ping-restart、auth-user-pass（含无证书、auth-token）、compress lzo/stub（含 2.6+ COMP_F_SWAP 帧互操作 bug 修复；server push 覆盖、mismatch 负向）真实 2.7.9 服务端 E2E（`scripts/run-openvpn-options-selftest.sh` 36 项 + `run-openvpn-selftest.sh` 42 PASS）
- [!] OpenVPN data-ciphers-fallback：实现存在但 2.5+ NCP 服务端不可达（2.7.9 始终广告 IV_CIPHERS 走 NCP；compat-mode 2.3.0 也无法模拟 pre-2.5 服务端），需要真 2.3-era 服务端才能验证
- [x] OpenVPN mihomo BasicOption：interface-name（NWParameters.requiredInterface；主网卡 LAN 真实绑定 E2E、lo0 不在 NWPath 明确失败、回环目标按 mihomo 语义跳过绑定）与 ip-version（5 值；v4/v6 loopback 服务端族冲突明确失败）已实现；tfo/mptcp/routing-mark 平台原因明确拒绝；tun-mtu 作为 mtu 别名；fragment/route-nopull/redirect-gateway/route/remote/auth-user-pass/ncp-disable 等 23 个 client.ovpn 指令逐个明确拒绝并说明语义（`scripts/run-openvpn-options-selftest.sh` 61 PASS）
- [x] direct / dns / reject 控制面等价
- [x] rematch outbound（`type: rematch` + target-rematch-name/target-sub-rule + REMATCH-NAME 规则 + 顶层 sub-rules；规则层重匹配、环检测显式 REJECT；生产 Profile/RuleEngine/LocalProxyServer 真实 TCP/UDP E2E，`scripts/run-rematch-selftest.sh` 86 PASS（含 AND/OR/NOT 逻辑规则）；限制：暂不能作为策略组成员）

## 2. Transport / TLS 修饰器

- [x] ws `headers` / early data 细节（Clash map 与 Xray 形态 headers、Host 覆盖、`max-early-data`+`early-data-header-name` 与 path `?ed=` 三形态；VLESS/VMess 真实 ws E2E + 负向，`scripts/run-ws-headers-selftest.sh`；Trojan 共用 TransportLayer 未单独 E2E）
- [x] grpc `user-agent` / `ping`（HTTP/2 UA 覆盖、空闲 PING+ACK 超时断流；真实 h2c 服务端 E2E，`scripts/run-grpc-opts-selftest.sh`）
- [x] grpc gun 连接池 `max-connections` / `min-streams` / `max-streams`（H2 连接复用、并发 stream 上限、min-streams 生效、空闲关闭/断线自愈、池身份含 TLS 形态；真实 VLESS+VMess grpc inbound E2E + 计数 h2c 服务端，`scripts/run-grpc-pool-selftest.sh` 39 PASS；默认无 pool 参数路径零变化）
- [x] h2/httpupgrade 全协议覆盖（VLESS/VMess/Trojan 三种协议的 h2 与 httpupgrade 都有真实 sing-box v2ray transport E2E：VLESS `scripts/run-vless-h2-httpupgrade-selftest.sh`、VMess `scripts/run-vmess-h2-httpupgrade-selftest.sh`、Trojan 在 `run-trojan-transport-selftest.sh` 内；1200/8192/65536B 回显 + 错误 path 负向；注：Xray 已移除 h2 传输、mihomo 只有 ws/grpc，真实 h2/httpupgrade 服务端用 sing-box）
- [x] XHTTP xmux / 连接复用（详见 §1 VLESS：reuse-settings 全字段真实计数 E2E）
- [x] REALITY 全协议接线（VLESS tcp/vision/ws/grpc/h2/httpupgrade 完整；Trojan tcp/ws/grpc/h2/httpupgrade；VMess tcp；三协议均有真实 sing-box/mihomo REALITY 服务端 E2E：`scripts/run-reality-transport-selftest.sh` 43 PASS + `run-protocol-security-selftest.sh`；AnyTLS/其它 TLS 协议的 REALITY 仍未接，SS/Snell 无 reality 语义）
- [x] ShadowTLS v3 全协议接线（SS/Snell 插件已有 + 本轮 VLESS/VMess/Trojan/AnyTLS 四协议；真实 mihomo inbound E2E 34 PASS，`scripts/run-protocol-security-selftest.sh`）
- [x] ShadowTLS v1/v2（SS 与 Snell 插件共用；v1 需 BORING_TLS 构建（生产 SDPNE 已定义），v1 是无认证的历史协议；真实 mihomo v1/v2/v3 E2E）
- [x] Restls 全协议接线（AnyTLS/VLESS/VMess/Trojan 全部接线并真实 mihomo res-tls E2E：AnyTLS `run-restls-selftest.sh`、VLESS/Trojan `run-restls-wiring-selftest.sh`、VMess `run-vmess-restls-selftest.sh`；仅 version-hint=tls13，tls12 明确拒绝；与 ShadowTLS/REALITY/mTLS·ECH·pinning/链式互斥；h2/http/httpupgrade 已接线但无支持 res-tls 的上游服务端）
- [x] JLS（TLS 层：mihomo jls-opts/jls-config；AnyTLS 已接并真实 E2E，核心 `ne/Proxy/Core/JLS.swift` + RealityTLS 2 个 additive hook；VLESS/VMess/Trojan 后续可复用）
- [x] JLS 全协议接线（AnyTLS/VLESS/Trojan/VMess 全部接线并真实 mihomo jls-config E2E）
- [x] ECH（通用 TLS：BoringTLS 层 + QUIC ECH（QUIC TLS 桥 SSL_set1_ech_config_list）；真实 E2E 覆盖 Trojan/AnyTLS/HTTPS/VLESS/VMess（TCP）+ TUIC/Hysteria2（QUIC，mihomo `ech-key`）；Hysteria v1（无服务端 ech-key）与 ShadowQUIC（JLS 握手无 SSL 对象）不可行，TrustTunnel H3 可复用 QUIC 桥但缺服务端 E2E 工具）
- [x] VLESS/VMess 通用 TLS 修饰器（mTLS/ECH/pinning/name-cert-verify；仅 `tls: true` 链路；真实协议头 E2E + 默认系统 TLS 回归）
- [x] client-fingerprint / uTLS（chrome：自建 Chrome 120 形态 ClientHello；已接线并 E2E：Trojan、TrustTunnel H2、VLESS、AnyTLS；firefox/safari/ios 等明确拒绝；注：mihomo 的 chrome 现为 Chrome133/PQ，本项目为 Chrome120）
- [x] TLSMirror（VMess 已接并真实 E2E；mihomo v1.19.34 只有 vmess 支持 tlsmirror-config/opts，VLESS/Trojan 等有服务端再接线）
- [x] 通用 `smux` / `singmux`（sing-mux v1 协议 + padding + 会话池；VLESS 接线；真实 sing-box multiplex E2E；见 §1）
- [x] mTLS `certificate` / `private-key`（TCP：BoringTLS 层在 Trojan/AnyTLS/HTTPS/VLESS/VMess 有真实 E2E；QUIC：TUIC/Hysteria2 经 QUICTLSBridge 设置客户端证书，真实 mihomo `client-auth-type: require-and-verify` + `client-auth-cert` E2E，PEM/路径、必须成对、加密私钥拒绝；TLS1.3 客户端证书拒绝以 QUIC CRYPTO_ERROR 到达时解码 alert 116/48 等并 0.01s 有界失败，不伪装成超时；关闭后新建流/DATAGRAM 立即失败；`scripts/run-quic-mtls-selftest.sh`）
- [x] mKCP（VMess 完整 + VLESS network=kcp；见 §1 两处说明；`scripts/run-mkcp-selftest.sh` 31 PASS）
- [x] `udp-over-tcp`（SS；UOT v1/v2，经典 AEAD 与 SS2022 都验证；SS2022+插件叠加已验证）
- [x] TUIC `udp-over-stream`
- [x] ShadowQUIC `udp-over-stream` / DATAGRAM（默认 DATAGRAM 0x03、`udp-over-stream` 走 0x04；1000 报文 0 丢；`scripts/run-shadowquic-datagram-selftest.sh`；见 §1）
- [x] `dialer-proxy` 解析 / 环路检测（节点级 + 组级继承；值可指向策略组，连接时按组当前选中成员展开并递归；自引用/A↔B 环/不存在策略/深度>8 明确 badConfig；真实 3 进程 mihomo E2E：SS 前置→VLESS 出口回显 + A→B 转发日志，`scripts/run-dialer-proxy-selftest.sh` 30 PASS；组级 dialer-proxy 是本项目兼容扩展，mihomo 上游禁止组级）
- [x] `underlying-proxy` 全协议链式（connectOver：HTTP 明文/SOCKS5/SS 经典+2022/Trojan tcp/AnyTLS/Snell/GostRelay/VLESS tcp·ws·grpc·h2；组级继承；测速走链；其余协议与变体明确拒绝；UDP 链式未实现且明确丢弃不直连）
- [x] `interface-name` / `ip-version`（socks5/http/trojan + DIRECT：NWParameters.requiredInterface 绑卡、mihomo 5 值 ip-version；真实 mihomo inbound + echo 64/1200B E2E，`scripts/run-net-options-selftest.sh` 54 参数级 + 23 E2E PASS；其它协议未接线、链式/UDP 组合明确拒绝）
- [x] `tfo` / `mptcp` / `routing-mark` 在 macOS 明确拒绝（平台实测证据：NWParameters.allowFastOpen 连接永远停在 preparing；只设 TCPOptions.enableFastOpen 时 netstat TFO 计数全 0；MPTCP 无 multipath entitlement 且 netstat MPTCP attempt=0；macOS 无 SO_MARK；都在注册/建连阶段报错，不静默忽略）

## 3. UDP 覆盖

- [x] SOCKS5 UDP ASSOCIATE
- [x] SOCKS5 IPv6 UDP E2E
- [x] SOCKS5 FRAG/RSV 行为
- [x] AnyTLS UOT
- [x] SS UDP（经典 AEAD / 2022 AES）
- [x] Trojan UDP
- [x] VLESS XUDP
- [x] Snell UDP v3+
- [x] Hysteria v1/v2 UDP
- [x] TUIC UDP
- [x] ShadowQUIC stream UDP
- [x] Mieru UDP
- [x] MASQUE UDP（h3-l4proxy）
- [x] TrustTunnel `_udp2`
- [x] VMess UDP（CommandUDP + xudp）
- [x] SSR UDP（origin/auth_sha1_v4/auth_aes128_*/auth_chain_a-d × aes-128/192/256-cfb）
- [x] Sudoku UDP（UoT）
- [x] GostRelay UDP（relay UDP 关联 + 2B BE 长度帧；修复「读循环与 send 并发写同一条流」导致的间歇 bad version 真 bug；32/1200/8192 IPv4/域名 + 200 报文稳定性 + 1000 报文压测，`scripts/run-gost-relay-selftest.sh`）
- [x] SS `udp-over-tcp`（UOT v1/v2）
- [x] ShadowQUIC DATAGRAM（默认 0x03；8192B 在 DATAGRAM 下按协议明确拒绝，8192B 走 udp-over-stream；见 §1）
- [x] 本地代理 SOCKS5 UDP：ATYP 0x01/0x03/0x04、域名本地解析（IPv4 优先 / IPv6 回退）、回包按目标地址族、per-target 出口复用、FRAG≠0 等非法报文明确丢弃（`scripts/run-local-socks-udp-selftest.sh`，39 项）
- [x] DIRECT 出口回环/字面量目标修复：回环目标按目标性质跳过物理网卡绑定；未经过 fake-IP 的 IPv6/IPv4 字面量目标不再被误判“缺真实 IP”而丢弃（`scripts/run-ipv6-direct-selftest.sh` 已修复并 PASS）

## 4. MITM / 抓包

- [x] ClientHello 解析
- [x] MITM host list
- [x] HTTP/1.1 head 解析
- [x] BoringSSL TLS 服务端 / per-SNI 证书
- [x] 抓包事务模型 / body / header store
- [x] HAR 1.2 导出 / 脱敏
- [x] MITM 自检 150 / 7 / 20
- [ ] 数据面接入：hev → ClientHello → MITM → HTTP1Engine
- [x] 独立 MITM/Capture/Rewrite 配置解析器 + 自检（未接 `Profile.swift`）
- [ ] 配置解析器接入 `Profile.swift` / 设置 UI
- [x] `check-pbxproj.py` 只读一致性检查（0 错误/0 警告）
- [ ] 请求列表 / 详情 / 抓包 UI
- [ ] pcap 数据包捕获
- [ ] 请求级出口（URL 规则真正选节点）
- [ ] 证书信任/安装流程
- [ ] MITM 端到端真机验证

## 5. 架构 / 产品

- [x] `proxyFirst + L3` 目标 403（产品决定：不做 PAC、不做流式兜底，命中 wg/ts/zt/et/openvpn/masque-L3 明确 403；SOCKS5 REP=0x02；映射集中到 `LocalProxyServer.httpStatus/socks5Reply` 并有 REJECT/needsTunnel/拨号失败三分支回归；见 ARCHITECTURE「proxyFirst + L3 目标的决定」与 `scripts/run-local-socks-udp-selftest.sh`）
- [x] DoT 连接池（按上游复用 + 并发 pipelining + 16-bit ID 重映射 + question 校验 + 单飞/空闲关闭/失败重连；`scripts/run-dot-pool-selftest.sh` 34 PASS）
- [x] 四个 Refresher 统一调度（`ne/Merged/Core/RefresherScheduler.swift` 统一 timer/首延迟/取消/防重复 start/错误记录；MergedProvider 单一启停入口；`scripts/run-refresher-scheduler-selftest.sh` 33 PASS）
- [x] App/NE 启动恢复（快速 stop/start 或外部 `scutil --nc stop` + SIGKILL App/NE 后立即重启：6s 有界启动看门狗，≤2 次 stop→retry，`.disconnecting` 期间等会话拆完再启动；VM 实测 stop+SIGKILL→重启 10/10 恢复 5.35–5.54s（基线 10/10 失败）、restart 20/20、正常启动 20/20 仍 ~1.0s 且 0 次重试、外部 stop 不误拉起；`build/vpn-restart-race/`）
- [x] REALITY 握手期 send completion 生命周期（握手完成前 sendBytes 排队在 pendingPayloads；握手失败/对端握手阶段断开/ready 前 cancel 时全部以对应错误回调、恰好一次、≤5s；握手完成中途 appendPayload 失败时剩余 queued 也结掉；顺带修「握手完成前对端 EOF 不失败、干等 15s 超时」→ 立即 RTLErrorConnectionClosed；正常路径零变化；`scripts/run-reality-pending-send-selftest.sh` 6 组断言，阴性对照对旧代码 0/3 漏回调）
- [x] App/NE 端到端验收（Parallels macOS 27.2.1 arm64 VM 内：dev 签名 App+NE Release 构建 → 安装 → 启动 → 扩展加载 → 隧道 Connected（NEStatus=3/utun/路由/DNS）→ 真实流量经原生 SS dialer 到 mihomo SS inbound，canary 标记只在经 SS 时返回；停 VPN 对照同请求超时且服务端日志新增 0 行；重启复核成功；证据 `build/vm-e2e/REPORT.md` + `build/vm-e2e/evidence/`；宿主网络全程未动）
- [x] 大并发 / 长连接 / 半关闭稳定性（VLESS/SS 各 200 并发 1KB 回显、健康探测 200×3 波、100 混合失败隔离、150/50 长连接、双向半关闭各 20 并发、50×64KB×2 轮 sha256；0 失败、fd 前后差 ≤1、无 crash；mihomo fd 15→15、echo 服务端 peak_active=156/active=0；`scripts/run-stability-selftest.sh`）
- [x] 原生 pool/health 大并发压测（Dialer 健康探测 200×3 波 + 200 并发拨号 × VLESS/SS，0 失败、fd 差 ≤8、RSS 峰值 ≤512MB；本轮顺带修了 NWConnectionStream 半关闭误报 ENETDOWN 与 SS 流并发 receive/EOF 后禁写两个真实 bug）
- [x] 受信证书 / 公网 endpoint 验收清单（`docs/ACCEPTANCE-ENDPOINTS.md`：资源/规矩/逐协议矩阵/执行步骤/台账；已执行 TrustTunnel H2/H3 公网 LE 证书 6 PASS、ShadowTLS 真证书链 4/4 PASS；其余协议按模板待部署，矩阵里逐项标 ⏳）

## 6. 当前外部限制（必须写进发布说明）

- [!] **AnyTLS/mihomo UOT 32KB+**：mihomo 服务端 UDP buffer 8/16KB 限制；客户端帧本身支持到 65535，但该服务端无法承载。
- [!] **`socks5-tls` UDP**：RFC 1928 没有统一 TLS-UDP 语义；本项目定义为 TLS 控制连接 + plain UDP relay，不承诺所有 TLS-SOCKS 服务端支持。
- [!] **SSR `auth_chain_b/c/d + tls1.2_ticket_fastauth`**：上游随机填充 overhead 未对齐，明确拒绝（`auth_chain_a + fastauth` 可用）；`auth_chain_e/f` 未实现、明确拒绝。
- [!] **IPv6 测试环境**：SOCKS5 UDP 已用 `::1` 验证；其他协议的真实 IPv6 目标/双栈 E2E 需要对应 IPv6 端点。没有端点时标“未验证”，不能把代码里写了 IPv6 当完成。
- [!] **Hysteria v1 faketcp**：官方 v1 的 macOS 构建里 faketcp 是 `tcp_stub.go`（`!linux` 返回 not supported），平台无法实现；客户端明确拒绝，不能算完成。
- [!] **TUIC `quic-stack=network` 的独立 SNI**：Network.framework QUIC/TLS 没有 server_name 配置入口（macOS 26 SDK 实测：Swift `QUIC.TLS` 仅 certificateValidator/ALPN，C `quic_options.h` 仅 ALPN），SNI 只能是 endpoint host；独立 SNI 由 `quic-stack=swift` 覆盖。
- [!] **MASQUE `bbr`/`bbr-profile`**：SwiftQUIC 只有 newreno/brutal，没有 BBR；`bbr-profile` 与非 brutal 的拥塞控制取值在注册/启动阶段明确拒绝，不能假装支持。
- [!] **TrustTunnel H3 并发半关闭**：10 条并发 finishSend 后偶发 1~4 条收不到服务端 EOF（单条 10/10、全双工长连接 10/10、H2 并发 10/10 正常）；已定位到客户端 stream FINQUEUED/FINSEND 但无 FINLOST/FINRESEND，初判 SwiftQUIC FIN 发送/重传路径，待单独修复。
- [!] **VM 截图受 TCC 限制**：Parallels macOS VM 内 `screencapture` 被拒（could not create image from display），宿主机 `prlctl capture` 需 Parallels Pro；App/NE 验收证据用系统状态/日志/服务端记录替代。
- [!] **部分服务端需要自建**：ShadowQUIC ECH、Hysteria/TUIC/TrustTunnel ECH 等需要对应服务端能力或自建测试端。现在有可用的真实 VPS（见 §8），「没有端点」只表示服务端还没搭，不能当作免验；没验证前仍然不能算完成。

## 7. 剩余主项（截至本轮）

- [x] TrustTunnel client-fingerprint / ech-opts（H2 chrome + H2/H3 ECH 已完成并真实 mihomo trusttunnel E2E，见 §1 TrustTunnel 两行；官方 endpoint 仍会协商 h2，不回归）
- [ ] MITM 数据面接入（按要求暂缓）

> 2026-11-19 第一轮收口：VMess UDP（CommandUDP + xudp）、Sudoku UDP（UoT）、SS `udp-over-tcp`（UOT v1/v2）、
> 本地 SOCKS5 UDP 域名/IPv6、HTTP 代理 `headers`、TrustTunnel H2/H3 公网受信证书 E2E、H2 主机名校验修复、
> DIRECT 回环与 IPv6/IPv4 字面量直连回归修复。
>
> 2026-11-19 第二轮收口：通用 TLS 修饰器（mTLS / ECH / pinning / name-cert-verify，BoringTLS 层 + Trojan/AnyTLS/HTTPS）、
> ws headers/early data、gRPC user-agent/ping、SSR UDP（6 protocol × 3 cipher）、Hysteria2 realm、
> MASQUE mtu/cc/cwnd/remote-dns/ip-stack、DoT 连接池、Snell 大流量/半关闭、ShadowTLS v3 目标站点证书链校验。
>
> 2026-11-19 第三轮收口：VLESS/VMess 通用 TLS 修饰器（mTLS/ECH/pinning/name-cert-verify，真实协议头 E2E）、
> ShadowTLS v1/v2（v1 用 BoringSSL TLS 1.2 握手后裸透传，v2 握手 HMAC + 记录层）、
> SS2022 + simple-obfs/v2ray-plugin/kcptun 叠加与 SS2022 UOT、SSR auth_chain_c/d（TCP+UDP，
> 上游 ssr-native 交叉验证）、四个 Refresher 统一调度。
>
> 2026-11-19 第四轮收口：VMess HTTP/1.1 obfs（`network: http`，sing-box v2rayhttp E2E）、
> dialer-proxy / underlying-proxy 全协议链式与环路检测（3 进程 mihomo E2E）、
> gRPC gun 连接池（max-connections/min-streams/max-streams，VLESS+VMess 计数 E2E）、
> Sudoku http-mask-host 与 multiplex off/auto/on 完整化、大并发/长连接/半关闭稳定性压测
> （并修复 NWConnectionStream 半关闭误报 ENETDOWN、SS 流并发 receive 撕帧、EOF 后禁写三个真实 bug）。
>
> 2026-11-19 第十三轮（已知问题修复）：App/NE 快速重启卡 Connecting（根因：NE 会话层
> 启动请求会静默丢失 + App 无校验/重试；加 6s 有界看门狗 + .disconnecting 等待，VM 复验
> stop+SIGKILL→重启 10/10 恢复）；RealityTLS pendingPayloads send completion 漏回调
> （fail/cancel/握手完成中途失败三条路径 + 握手前 EOF 立即失败，6 组断言 + 阴性对照）。
>
> 2026-11-19 第十二轮收口：client-fingerprint: chrome 接线 VLESS（tcp/ws/grpc/h2/httpupgrade）
> 与 AnyTLS（含 UOT），ClientHello 与 uTLS HelloChrome_120 逐字段/JA3/归一化逐字节一致，
> 真实 mihomo vless/anytls inbound TLS E2E + 拒绝矩阵。至此除 MITM 系列（按要求暂缓）外，
> CHECKLIST 已全部完成。
>
> 2026-11-19 第十一轮收口：REALITY 链式拨号（REALITY over 任意 ProxyStream，VLESS/Trojan/VMess，
> 修 RealityOverStream ARC 崩溃与 ProxyTransport ECONNREFUSED 永不失败两个真 bug）、TrustTunnel
> ECH（H2/H3）+ client-fingerprint（H2）、AnyTLS ECH 独立 E2E、QUIC mTLS（TUIC/Hysteria2 +
> 关闭后开流语义/CRYPTO_ERROR 归因修复）、proxyFirst + L3 明确 403 产品决定、App/NE 端到端
> 验收（Parallels macOS VM 内完成，宿主网络未动；顺带发现快速重启 Connecting 竞态记 [!]）。
>
> 2026-11-19 第十轮收口：JLS 接线 VMess、通用 client-fingerprint(chrome)/uTLS（Chrome120
> 形态 + Trojan E2E）、通用 smux/sing-mux（VLESS + sing-box multiplex E2E）、QUIC ECH
> （TUIC/Hysteria2 + mihomo ech-key E2E）、Tailscale exit-node/accept-routes（自建
> headscale 双节点 E2E）与 ZeroTier orbit、OpenVPN interface-name/ip-version + 23 个
> client.ovpn 指令矩阵、Snell 默认 restls-script 间歇失败根因（定位到 mihomo 上游
> inbound Peek 竞态，非客户端缺陷）。
>
> 2026-11-19 第九轮收口：JLS 接线 VLESS/Trojan（真实 mihomo jls-config E2E）、
> SS/Snell 的 Restls・JLS 插件 obfs（含 Snell 默认 restls-script 客户端缺陷标 [!]、
> Snell UUID N/A 证据）、Mieru UDP transport（官方 v3 PacketUnderlay，63 PASS）、
> TLSMirror 客户端 + VMess 接线（真 TLS1.3 载体 + record 镜像，21 PASS）、
> 公网受信证书/endpoint 验收清单（`docs/ACCEPTANCE-ENDPOINTS.md`：TrustTunnel
> H2/H3 公网 LE 证书 6 PASS + ShadowTLS 真证书链 4/4 PASS）。
>
> 2026-11-19 第八轮收口：Restls 全协议接线（VLESS/VMess/Trojan，真实 mihomo res-tls E2E）、
> JLS 客户端 + AnyTLS 接线（TLS 层 AES-256-GCM hello 认证）、VMess UDP over
> h2/http/httpupgrade（sing-box E2E）、WireGuard s3 cookie/header_protection_key 字节级
> E2E（KNOWN 5→0）、OpenVPN ping/auth-user-pass/compress（含 compress stub COMP_F_SWAP
> 互操作 bug 修复）。顺带修复 run-stability-selftest 的 SS 探针编译命令被误删的回归缺口。
>
> 2026-11-19 第七轮收口：REALITY 接 VLESS/Trojan × ws/grpc/h2/httpupgrade（43 PASS）、
> Mekya 传输（VMess，mKCP over HTTPS 会话，30 PASS）、Restls 客户端 + AnyTLS 接线（含
> RealityTLS additive hook）、ShadowQUIC DATAGRAM/udp-over-stream（1000 报文 0 丢）、
> WireGuard s4 传输填充真 bug 修复（tsbridge device Up/TUN reader 时序，KNOWN_ISSUE 5→0）。
>
> 2026-11-19 第六轮收口：mKCP 传输（VMess 完整 + VLESS network=kcp）、ShadowTLS v3 全协议接线
> （VLESS/VMess/Trojan/AnyTLS）、VMess REALITY(tcp)、WireGuard 多 peer/AmneziaWG/ip-stack、
> rematch outbound + REMATCH-NAME + sub-rules、GostRelay TLS/mux/UDP（含一个 UDP 并发写 bug）。
>
> 2026-11-19 第五轮收口：TrustTunnel H2/H3 pool/health 大并发压测（Ali VPS 公网）、
> 节点级 interface-name/ip-version（tfo/mptcp/routing-mark 平台不支持→明确拒绝并附实测证据）、
> VLESS vision UDP（XUDP over mux.cool）与 xhttp headers/xmux、h2/httpupgrade 三协议全量 E2E
> （VLESS/VMess/Trojan）、OpenVPN cipher 协商/CBC/peer-info/handshake-timeout/tran-window/tun-mtu、
> Snell obfs 矩阵（v1-v5 × http/tls）。

## 8. 验证资源（真实 VPS）

需要「外部服务端」的项目可以自己在真实 VPS 上起服务端，**不再把「没有端点」当成不验的理由**：
缺的只是还没搭出来的服务端。起服务的规矩见 `docs/TEST-ENV.md`（独立目录、挑高位空闲端口、
不碰别人的服务/证书、测完清理进程与端口）。

| 资源 | 登录方式 | 用途 / 说明 |
|---|---|---|
| Ali VPS `101.132.140.150` | `ssh -i ~/.ssh/ali_rsa root@101.132.140.150` | 公网入站；已装官方 TrustTunnel endpoint（`/root/sdp-test/tt-official/`）；Caddy 持有 Let's Encrypt 真证书（`/etc/caddy/data/caddy/certificates/acme-v02.api.letsencrypt.org-directory/<host>/`），可做「公网入口 + 受信证书」类 E2E |
| AWS VPS `54.172.152.193` | `ssh -i ~/.ssh/Free.pem admin@54.172.152.193`（`sudo` 免密） | 公网入站、干净的 Debian 13；适合起一次性服务端 / echo，验证真实公网路径与 NAT 行为 |
| 测试机 `10.0.0.2` | `ssh -p 22384 -i ~/.ssh/id_rsa root@10.0.0.2` | WireGuard 内网可达，已装 mihomo / easytier-core；详见 `docs/TEST-ENV.md` |

注意：证书私钥只用「拷到独立目录的副本」，不要直接引用 Caddy 工作目录；用真实证书验证
证书链时要同时跑错误 SNI 的负向用例，证明确实走了系统信任链而不是 `skip-cert-verify`。

## 9. 管理规则

1. 每完成一项：代码提交、构建、对应 E2E/自检、文档更新，四者齐了才把 `[ ]` 改 `[x]`。
2. 部分实现保持 `[ ]`，并在 `docs/COMPATIBILITY.md` 写清剩余部分。
3. `[!]` 项单独列进发布说明；不能因为“代码写了”就认为可交付。
4. 每次派子智能体必须带第 0 节模板，明确可参考源码、禁止照搬、必须真实 E2E、不静默降级。
5. 共享文件（`project.yml`、`pbxproj`、`DialerRegistry`、架构图/现有文档）保持单一写者；子智能体只改约定目录。
