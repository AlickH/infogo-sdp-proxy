# 原生协议补齐 Checklist

说明：每完成一项把 `- [ ]` 改成 `- [x]`，并在行尾注明验证方式与提交号。

> **协议连通性测试**：本机跑不了、或需要外部服务端 / 多个可达地址 / 真实
> WAN 的验证，用远端 Linux 测试机：
>
> ```bash
> ssh -p 22384 root@10.0.0.2 -i ~/.ssh/id_rsa
> ```
>
> 该机已装 `mihomo`、`easytier-core`；系统信息、已占用端口与注意事项见
> `docs/TEST-ENV.md`。

## 已完成（基线）

- [x] socks5 / socks5-tls
- [x] http / https
- [x] trojan（tcp/ws/grpc）
- [x] anytls
- [x] ss（经典 AEAD）/ ss2022（单用户 + EIH）
- [x] ssr（origin + plain + aes-cfb）
- [x] vless（tcp/tls/ws/grpc + REALITY + vision）
- [x] vmess（AEAD，alterId=0）
- [x] tuic（TCP）
- [x] hysteria2（TCP/UDP、salamander/gecko、端口跳跃）
- [x] hysteria v1（TCP/UDP、XPlus/wechat 混淆、端口跳跃）
- [x] snell（v1–5 plain、v6 unshaped）
- [x] sudoku（obfs/KIP/pure 下行）
- [x] mieru（TCP）
- [x] shadowquic（QUIC+JLS，TCP）
- [x] masque（H3 CONNECT / CONNECT-UDP / CONNECT-IP）
- [x] openvpn（控制/数据通道、GCM/ChaCha/CBC、rekey、keepalive）
- [x] ssh（libssh2）
- [x] sdp

## 低难度（1–2 天/项）

- [x] tuic：UDP associate — 验证：sing-box 1.13.0 TUIC 服务端（alpn h3）+ 本机 UDP echo 回显 PASS（`scripts/run-tuic-udp-selftest.sh`，2026-11-15）；实现 8c3f637，自检/文档 7c3d6ad
- [x] tuic：独立 SNI — 验证：TUIC 的 QUIC 层切到 SwiftQUIC（BoringSSL TLS），SNI 由 `Configuration.serverName` → `SSL_set_tlsext_host_name` 设置，与 `server` 解耦；本机 sing-box 1.14.4 TUIC inbound 下 `server=127.0.0.1` + `sni=localhost` 的 TCP 64B/64KB/1MB 与 UDP 回显全部通过，旧 Network.framework 路径（`quic-stack=network`）同一节点仍可回归（`scripts/run-tuic-udp-selftest.sh`，2026-11-15）。另外 SwiftQUIC 自检（aioquic echo 服务端，host=127.0.0.1 + serverName=localhost）在服务端日志观测到 `SNI localhost`，线上证明 ClientHello 带上了配置的 SNI。提交 0a9e046 / 2f88dd7
- [x] trojan：h2 / quic 等 `network` 变体 — 验证：sing-box 1.13.0 trojan inbound（transport=http / quic）+ 本机 TCP echo，tcp/ws/grpc/h2/quic 五种 network 均 64KB 回显一致（`scripts/run-trojan-transport-selftest.sh`，2026-11-15）；提交 dd0e348
- [x] ss/ss2022：ChaCha 多用户 — 验证：按 SIP022/023 自写参考服务端（身份头 AES-256-ECB + ChaCha20-Poly1305 会话），chacha/aes-128/aes-256 三种方式各带 2 层身份头、96KB 回显一致（`scripts/run-ss2022-multiuser-selftest.sh`，2026-11-15）；提交 ea92234
- [x] snell：UDP-over-TCP（CommandUDP） — 验证：open-snell（v3）与 opensnell（v4/v5）真实服务端 + 本机 UDP echo，32/1200/8192B 回显一致（`scripts/run-snell-udp-selftest.sh`，2026-11-15）；提交 b03ad6f
- [x] snell：v1–3 http/tls obfs — 验证：open-snell 服务端（obfs=http / tls）+ 本机 TCP echo，v1/v2/v3 × http/tls 各 64B 与 1MB 回显一致，plain 与 v4/v5/v6 回归通过（`scripts/run-snell-native-selftest.sh`，2026-11-15）；提交 ab52ae4
- [x] sudoku：HTTP 隧道模式（stream/poll/ws） — 验证：mihomo v1.19.34 sudoku inbound + 本机 TCP echo，legacy/stream/poll/ws 三种模式与 path-root、pure-downlink 变体各 64/1200/8192/65536B 回显一致；TLS 传输对 example.com:443 验证系统信任链+SNI（`scripts/run-sudoku-httpmask-selftest.sh`，2026-11-15）；提交 6f31002
- [x] sudoku：multiplex — 验证：mihomo v1.19.34 sudoku inbound + 本机 TCP echo，HTTP stream 隧道与裸 TCP 各一轮，两条逻辑流交错 200000B/7000B 回显一致；裸 TCP 下两条流只占 1 条服务端连接（`scripts/run-sudoku-httpmask-selftest.sh`，2026-11-15）；提交 1195c00
- [x] sudoku：64 字节拆分私钥（edwards25519 标量乘） — 验证：与独立 Python 参考实现 18 组向量（r=0/1、r=k=L-1、sum=L-1 等边界）逐字节一致；mihomo v1.19.34 服务端配派生公钥、客户端配 r||k 拆分私钥，stream 隧道 64/1200/8192/65536B 回显一致（`scripts/run-sudoku-httpmask-selftest.sh`，2026-11-15）。注：上游格式是 r||k 两个 canonical scalar（不是 seed||pub），BoringSSL Ed25519 API 只接受 seed，故按 5×51 位域做标量加+基点乘；提交 985223c
- [x] mieru：UDP — 验证：mihomo v1.19.34 mieru inbound（TCP 传输）+ 本机 UDP echo，SOCKS5 UDP ASSOCIATE + packet-over-stream 帧 32/1200/8192B 回显一致且源地址正确；同连接 TCP 路径 64KB 回归通过（`scripts/run-mieru-udp-selftest.sh`，2026-11-15）；提交 dc95de2
- [x] mieru：low-entropy — 验证：与独立 Python 参考实现 28 组向量（4 种 mode × 7 种 rotation，含左/右旋）编码/解码逐字节一致；mihomo v1.19.34 mieru inbound + 客户端 `traffic-pattern`，服务端/客户端 mode 与 rotation 不同（32/48 rot3、56/32 rotLeft1、40/56 rot240）时 TCP 64KB 与 UDP 32/1200/8192B 回显均一致（`scripts/run-mieru-udp-selftest.sh`，2026-11-15）；提交 ea2e4bb
- [x] mieru：traffic-pattern 发送侧 — 验证：解析 `padding.maxMiddlePaddingLen/maxEndPaddingLen` 后逐数据段生成 ASCII 风格填充（长度在 [min(max,24), max]），自检断言长度不超上限且实际写出的 prefix/suffix 符合配置；mihomo v1.19.34 mieru inbound 配 padding{64,128}（含 low-entropy 叠加）时 TCP 64KB 与 UDP 32/1200/8192B 回显一致（`scripts/run-mieru-udp-selftest.sh`，2026-11-15）；提交 de0f1bc
- [x] shadowquic：UDP — 验证：本机 Go JLS 服务端新增 UDP 关联（控制流「地址+u16 id」、单向流 `u16 len+payload`，下行按 id 分发），原生客户端 CommandAssociateStream 32/1200/8192B 回显一致，同服务端 TCP 64KB 回归通过（`scripts/run-shadowquic-udp-selftest.sh`，2026-11-15）；提交 738d754
- [x] shadowquic：keep-alive — 验证：迁移到 SwiftQUIC 后 `keep-alive-interval`（毫秒）直接设成 `SwiftQUICConnection.setKeepAliveInterval` 的空闲 PING 间隔，UDP 中继统计 3s 空闲窗口内客户端 QUIC 数据报：关闭时 0 个、500ms 时 7 个（约 6 次 PING + ACK），且空闲后 UDP 回显仍正常（`scripts/run-shadowquic-udp-selftest.sh`，2026-11-15）；提交 a7fefd6
- [x] shadowquic：0-RTT — 验证：JLS 提供者补齐 PSK 会话恢复：ClientHello 带 `pre_shared_key` + `early_data`（binder 在 JLS 替换 random 后、按 RFC 8446 §4.2.11.2 对截掉 binders 向量的整条消息计算）、`client_early_traffic_secret` 早数据密钥、NewSessionTicket→PSK/ticket 存进 `QUICSessionCache`（App Group `shadowquic-sessions/`，自检用 `SDP_SHADOWQUIC_SESSION_DIR`）；EE 不带 `early_data` 时连接层按 1-RTT 重发。本机 Go JLS 服务端（`-allow-0rtt` + 固定 `-ticket-key`）三组用例：①同一客户端进程连两次，第二次 `resumed=1 offered=1 accepted=1 rejected=0 early_bytes=8200`，服务端日志 `0rtt=true resumed=true`，ticket 已落盘；②同 ticket key + `Allow0RTT=false` 的新服务端：`resumed=1 accepted=0 rejected=1`，0-RTT 数据按 1-RTT 重发且回显一致；③换 ticket key（PSK 不可用）：`resumed=0 offered=1 rejected=1`，完整握手后回显一致（`scripts/run-shadowquic-zerortt-selftest.sh`，2026-11-15）。`scripts/run-shadowquic-selftest.sh`、`run-shadowquic-udp-selftest.sh` 回归全 PASS；Release 构建 `BUILD SUCCEEDED`；提交 167f69f
- [x] masque：h2 的 CONNECT-UDP — 验证：本机 hyper-h2 参考服务端（初始 SETTINGS 声明 ENABLE_CONNECT_PROTOCOL）上，同一 h2 连接两条并发 CONNECT-UDP 流，32/1200/8192B 真实 UDP 中继回显一致；Swift MASQUEDialer.udpTransport 走 h2 同样 32/1200/8192B；服务端不开扩展 CONNECT 时客户端明确拒绝；同服务端 CONNECT-IP 与 HTTP/3 全形态回归通过（`scripts/run-masque-h2-selftest.sh`、`scripts/run-masque-selftest.sh`，2026-11-15）；提交 fe5b0e1
- [x] masque：IPv6 路由安装 — 验证：参考服务端 ADDRESS_ASSIGN 2606:4700:4700::2/128 + ROUTE_ADVERTISEMENT 2001:db8:100::/112 后，C 层配置与 IPv6 包回显（HTTP/3 与 h2）、MASQUEEngine.tunnelSourceAddress6 与 IPv6 deliver→onOutbound 回显均通过；NEIPv6Settings 的地址/前缀/路由（含 ::1 排除、无 v6 地址不建）由 makeIPv6Settings 自检覆盖；IPv6 地址改写与 UDP/扩展头 UDP/ICMPv6/TCP 校验和逐字节向量一致（`scripts/run-route-table-selftest.sh`、`run-masque-selftest.sh`、`run-masque-h2-selftest.sh`，2026-11-15）；按要求未启动 VPN，ifconfig utun/ping6 未实测；提交 e58a25d
- [x] masque：HTTP/3 与 h2 完全脱离 ngtcp2/nghttp3/nghttp2 — 验证：新写 Swift HTTP/3 层（控制流/QPACK 静态表/SETTINGS/GOAWAY/请求流 HEADERS+DATA/H3 datagram）与最小 HTTP/2 客户端（HPACK、扩展 CONNECT），CONNECT / CONNECT-UDP（RFC 9298）/ CONNECT-IP（RFC 9484）全部改用 Swift 栈；本机 aioquic 服务端下 CONNECT 1MB、CONNECT-UDP 100B/2000B/32B/20000B（datagram 与 capsule 两种模式）、CONNECT-IP v4/v6 与地址/路由、客户端证书与 pin 正负向、MASQUEEngine L3 全部 PASS（`scripts/run-masque-selftest.sh`，2026-11-15）；hyper-h2 服务端下同一连接两条并发 CONNECT-UDP 32/1200/8192B、h2 CONNECT-IP v4/v6、Swift udpTransport、未开扩展 CONNECT 的负向用例全部 PASS（`scripts/run-masque-h2-selftest.sh`，2026-11-15）；`grep -n "ngtcp2_\|nghttp3_\|nghttp2_" ne/Proxy/MASQUEC.mm` 为空；收尾时在 HEAD 的隔离 worktree（`git worktree add /tmp/masque-verify HEAD`，Vendor 用主树软链）里重跑两条自检脚本全 PASS，确认提交内容自洽；同一 worktree 里 Release 构建（`CONFIGURATION_BUILD_DIR=build/h3`、`CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO`）BUILD SUCCEEDED，SDPNE 里能看到 `MQCoreConnectionImpl` 并链接 Network/SDPTransport（worktree 为通过构建临时补入并行 WIP 的 QUIC 明文文件；主树当时的失败点只在 `QUICPlaintextServer.swift` / `ETQUICTransport.swift`，与 MASQUE 文件无关）。提交 98f1c99（H3 层）/ ac143ce（H3 三形态切换）/ 8079b53（h2）/ 6945b58（h3 自检脚本补链接 h2 适配文件）

## 已知缺陷（需修）

- [x] **IPv6 的 DIRECT 仍是 `writeToFlow`** — 验证：v6 `.direct` 改交给 `__direct__` 流式引擎（无出口时明确记日志丢弃）；`UDPPacket` 扩 IPv6 解析/构造/校验和（RFC 8200 伪首部，扩展头明确拒绝），`IPv6Prefix.destinationPort`，`DirectEgress` 按族选 `IPV6_BOUND_IF` 并给链路本地目标补 scope，hev 的 SOCKS5 ATYP=IPv6 与 v6 hint 生效。`scripts/run-ipv6-direct-selftest.sh` 不启 VPN：用 NEPacketTunnelFlow 替身当 utun，驱动真实 dispatcher→StreamProxyEngine(hev)→DirectEgress→本机 en0 链路本地 IPv6 echo，TCP 61B/UDP 回显一致、回程校验和正确、日志 `__stream__ DIRECT → fe80::…`；同链路 IPv4 TCP/UDP 直连回归通过。同一自检在旧代码（v6 `writeToFlow`）下收不到 SYN-ACK，能捕获该缺陷；`run-hy2-udp-flow-selftest.sh` 新增 IPv6 参考向量（Python 实现）与 v6 回程，`run-route-table-selftest.sh` 45 项通过，SDPNE Release 构建通过（2026-11-15）；提交 694e09c

## 中难度（3–7 天/项）

- [x] ssr：auth_sha1_v4 — 验证：原生客户端对**上游 Python SSR 3.4.0 服务端**（protocol=auth_sha1_v4、aes-256-cfb、plain）64/8192/65536B 回显一致；入库参考服务端 `Tools/SSRServer/ssr_server.py` 与上游 Python SSR 3.4.0 客户端互操作通过；`scripts/run-ssr-auth-selftest.sh` 覆盖 origin/auth_sha1_v4 × aes-128/192/256-cfb 与 64/1200/8192/65536B（2026-11-15）；提交 4482456
- [x] ssr：auth_aes128_md5 / auth_aes128_sha1 — 验证：原生客户端对**上游 Python SSR 3.4.0 服务端**（aes-256-cfb、plain）两种 protocol 各 64/1200/8192/65536B 回显一致；入库参考服务端与上游 Python SSR 3.4.0 客户端互操作通过；`scripts/run-ssr-auth-selftest.sh` 另覆盖 aes-128/192/256-cfb 与 uid:password 多用户形态（2026-11-15）；提交 04bae73
- [x] ssr：tls1.2_ticket_auth — 验证：原生客户端对**上游 Python SSR 3.4.0**（shadowsocks/server.py）origin / auth_sha1_v4 / auth_aes128_md5 × tls1.2_ticket_auth（含 `_compatible` 别名）各 64/1200/8192/65536B 回显一致（`scripts/run-ssr-obfs-selftest.sh`，服务端由 SSR_UPSTREAM_DIR 指向上游 checkout，2026-11-15）；SDPNE Release 构建通过；提交 f7e5985
- [x] ssr：http_simple / http_post / random_head — 验证：原生客户端对**上游 Python SSR 3.4.0**：origin / auth_sha1_v4 × http_simple / http_post / random_head（http_simple、random_head 另含 `_compatible` 别名）各 64/1200/8192/65536B 回显一致（`scripts/run-ssr-obfs-selftest.sh`，2026-11-15）；SDPNE Release 构建通过；提交 9fe24ad
- [x] vmess：alterId>0 — 验证：旧认证头（HMAC-MD5 alterKey + AES-128-CFB 请求头、4 字节旧响应头、MD5 派生响应数据密钥）与 Go sing-vmess 生成的固定向量逐字节一致；`scripts/run-vmess-selftest.sh` 用 mihomo v1.19.34 vmess inbound（users.alterId=8）+ 本机 TCP echo，alterId=8 × auto(aes-128-gcm)/chacha20-poly1305/none 各 64/1200/8192/65536B 回显一致，alterId=0 × auto/aes-128-gcm 回归通过（2026-11-15）；注：`aes-128-cfb` 旧数据层仍未实现，supports() 拒绝；SDPNE Release 构建通过；提交 b5192f8
- [x] vmess：ws/grpc 细节对齐 — 验证：`supports()` 不再一见 ws-opts/grpc-opts 就退回 Go；ws 走 `ws-opts.path`/`ws-path`，grpc 走 `grpc-opts.grpc-service-name`/`grpc-service-name`（TLS 下 ALPN=h2）；`v2ray-http-upgrade`/early data 未实现故明确拒绝（继续走 Go）。`scripts/run-vmess-selftest.sh` 用 mihomo v1.19.34 两个 vmess inbound（普通 TCP；ws-path=/vmessws + grpc-service-name=vmessgun）+ 本机 TCP echo：network=tcp/ws/grpc × alterId=0/8 各 64/1200/8192/65536B 回显一致，旧认证握手向量仍通过（2026-11-15）；SDPNE Release 构建通过；提交 01f8a2f
- [x] hysteria2：发送侧 Brutal — 验证：Hysteria2 的 QUIC 层切到 SwiftQUIC 后，`up` 映射为 Brutal TX 速率（bit/s），`down` 写 `Hysteria-CC-RX`。本机 hysteria2 2.14.0 服务端，plain/salamander/gecko/gecko+端口跳跃 各跑 TCP 64B+1MB 与 UDP echo；`up=20 Mbps` 时 qlog 实际发送 2.26–2.30 MiB/s（目标 2.38），`pacing_rate=2500000 B/s`、`cc=brutal`，1MB 上传 0.43–0.44s；同配置 NewReno 7.76–8.62 MiB/s（旧 ngtcp2/BBR 路径已随 v1 迁移一并删除；`scripts/run-hysteria-native-selftest.sh`，2026-11-15）。服务端日志 `client connected "tx": 12500000` 对应客户端声明 `down=100 Mbps`。提交 82f1940
- [x] hysteria v1：XPlus / wechat / 端口跳跃 — 验证：官方 hysteria v1.3.5 服务端（`"obfs": "xplus"`；`protocol: wechat` 无 obfs 与 +obfs 两种；多端口 UDP relay `--per-port-upstream` 让服务端看到源端口变化）下，TCP 64B/1MB 与 UDP 回显均一致；8s 一跳、跨过跳跃点后在同一 QUIC 连接上再拨 1MB 仍通（`scripts/run-hysteria-native-selftest.sh`，2026-11-15）。faketcp：官方 v1 `core/pktconns/faketcp/tcp_stub.go` 对 `!linux` 返回 not supported（mihomo 的同名实现也是同样的 stub），故不实现；`Hysteria1Dialer` 在配置阶段明确报错，自检断言该错误信息
- [x] hysteria v1：从 ngtcp2 迁到 SwiftQUIC — 验证：新写 `Hysteria1SwiftClient.swift`（控制流 version=3 + 速率/auth、TCP clientRequest/serverResponse、UDP 关联流 + DATAGRAM、fast-open、8s 端口跳跃），obfs（XPlus/wechat）留在包连接层复用 `HysteriaQUICC.mm` 的 HQObfsCodec，QUIC 层无感知。端口跳跃给 SwiftQUIC 加最小 hook `switchUDPPath(port:keepPreviousFor:)`：不触发 PATH_CHALLENGE 迁移，只换发送用 NWConnection，旧路径保留一个跳跃周期继续读迟到包。本机官方 hysteria v1.3.5 服务端，`scripts/run-hysteria-native-selftest.sh`：plain / xplus / wechat / wechat+xplus 的 TCP 64B+1MB 与 UDP 回显全部一致；hop-xplus 8s 一跳、等 10s 后同一 QUIC 连接再拨 1MB 一致，服务端日志只有一次 `Client connected` 且源端口从旧 socket 换到新 socket；faketcp 明确报错。`HysteriaQUICC.mm` 只保留 obfs codec，`grep -rn "ngtcp2_" ne/` 为空；hysteria2 回归（plain/newreno/salamander/gecko/gecko-hop）全 PASS；Release 构建（`CONFIGURATION_BUILD_DIR="$PWD/build/hy1-sq"`、`CODE_SIGNING_ALLOWED=NO CODE_SIGNING_REQUIRED=NO`）`BUILD SUCCEEDED`
- [x] vless：mux / XUDP — 验证：本机 Xray-core 服务端（tcp/ws/grpc/tcp+tls/REALITY 五个 inbound）+ 本机 TCP/UDP echo，客户端与 xray 之间加计数转发器：`mux-concurrency=8` 时 8 条并发逻辑流各 64KB 回显一致且只新建 1 条上游连接（`=4` 时 2 条），全部退出后再拨一条仍复用原连接；XUDP 32/1200/8192B 回显一致，mux 共享模式下与一条 TCP 流共用 1 条连接、xudp 单独模式下每个关联独占 1 条，Xray 日志确认 4 个 `XUDP new`，经 `UDPFlow` 的回程 IPv4/UDP 包地址/载荷正确；mux 另跑通 REALITY（无 vision）与系统 TLS；回归：非 mux tcp/ws/grpc/tcp+tls 64KB 与 `scripts/run-reality-selftest.sh`（vision Direct 双向切换 + AuthKey 向量）PASS；`scripts/run-vless-mux-selftest.sh`，2026-11-15；**mux 与 `flow: xtls-rprx-vision` 互斥**（`supports()` 返回 false，节点继续走 Go）；SDP Release 构建通过（干净 worktree）。未验证：mux 过 ws/grpc、XUDP 过 ws/grpc/REALITY、空闲 60 秒到时拆除的计时、>8192B 的 UDP 包（明确报错）。提交 9e36f3c / 0d97081
- [x] vless：REALITY 的 ws/grpc — 验证：ws / grpc 传输层从 `NWConnection` 改成在 `ProxyStream` 上工作（`WebSocket.swift`、`GRPCTransport.swift`、`TransportLayer.swift`），REALITY 时下层换成 `RealityTLSProxyStream`，与系统 TLS 共用同一份传输代码；`RealityTLSStream` 新增 `whenReady:` 作为握手完成同步点，先按 network 校验 ALPN（ws=http/1.1、grpc=h2）再开始 HTTP Upgrade / HTTP-2 preface，`network: ws` 走 `ws-opts.path`/`ws-path`（Host 默认 SNI）、`network: grpc` 走 `grpc-opts.grpc-service-name`/`grpc-service-name`，`tls: true + reality-opts` 由 reality-opts 触发自写 TLS。REALITY+grpc：本机 xray 26.3.27 的 `network: grpc` + `security: reality` inbound 64KB 回显一致（`scripts/run-vless-mux-selftest.sh`）；REALITY+ws：xray 26.3.27 的 REALITY 只支持 RAW/XHTTP/gRPC（`infra/conf/transport_internet.go` 对 ws inbound 直接拒绝启动），改用本机 sing-box 1.14.4 的 `transport: ws` + `tls.reality` inbound，64KB 回显一致（`scripts/run-reality-ws-selftest.sh`，需要 SING_BOX_BIN）。`VLESSDialer.supports` 对 REALITY+ws / REALITY+grpc 返回 true（原生接管，不再回退 Go）。ALPN：`Tools/RealityServer -mode alpnsnoop`（普通 TLS 1.3 服务端抓 ClientHello）确认 REALITY+ws 请求 `http/1.1`、REALITY+grpc 请求 `h2`；xray 与 sing-box 的 REALITY 服务端实测都不回 ALPN（`NextProtos` 为 nil，EncryptedExtensions 的 alpn 为空），此时按服务端决定继续（服务端按自己的 network 处理字节流），只有服务端回了与 network 不符的协议才明确报错；配置里 alpn 与 network 冲突（ws + 只有 h2）在握手前报配置错误。负向：`network: ws/grpc` + `flow: xtls-rprx-vision` 明确报配置错误（xray 的 XTLS 只认直接接在 TLS/REALITY 后面的连接）。回归：`scripts/run-reality-selftest.sh`（REALITY 裸 tcp + vision 1MB、AuthKey 逐字节向量、vision Direct 双向切换）、非 REALITY 的 vless tcp/ws/grpc/tcp+tls 64KB、trojan tcp/ws/grpc/h2/quic、vmess tcp/ws/grpc × alterId 0/8 全部 PASS（2026-11-15）；SDP Release 构建通过（`xcodebuild ... CONFIGURATION_BUILD_DIR="$PWD/build/reality-ws"`）；提交 86ef5a1
- [x] openvpn：comp-lzo — 验证：官方 OpenVPN 2.7.9 服务端 + `--dev-node unix:` userspace tun（不 root/不 utun、不启 VPN），comp-lzo adaptive 下 UDP/TCP 各 64/512/1200B ICMP 回显一致；LZO1X 与系统 liblzo2（OpenVPN 链接的同一实现）双向互验 19 组向量（swift 压缩→liblzo2 解压、liblzo2 压缩→swift 解压，含 M1/M2/M3/M4、长度扩展、1–12200B 边界）；1200B 可压缩包压缩后 ~296B，服务端日志 `LZO decompress 296 -> 1228` 证明压缩帧被官方服务端解压，回显正确。下载方向用「官方 2.7.9 源码仅恢复 2.6 发送压缩」的测试构建补测：服务端 `LZO compress 1228 -> 318`、客户端解压后回显一致（官方 2.7 起发送侧只发 stub 帧）。`scripts/run-openvpn-selftest.sh`，2026-11-15；提交 8d9f604
- [x] openvpn：IPv6 — 验证：官方 OpenVPN 2.7.9 服务端配 `server-ipv6 2001:db8:0:123::/64` + `push "route-ipv6 2001:db8:99::/48"`，UDP/TCP 两种传输下 PUSH_REPLY 的 `ifconfig-ipv6`/`route-ipv6`/`tun-ipv6` 都被解析：engine addresses 得到 `2001:db8:0:123::1000/64`，routes 含推送的 `2001:db8:99::/48` 与隧道子网 `2001:db8:0:123::/64`；`makeIPv6Settings` 据此生成 `NEIPv6Settings`（addresses=`2001:db8:0:123::1000`，routes=上述两条）；ICMPv6 echo 64/512/1200B 经服务端真实回显一致（用户态 tun 替身，不 root/不启 VPN；真实 utun 安装未实测）。`scripts/run-openvpn-selftest.sh`，2026-11-15；提交 39e07ce

## 后续（KCP 相关）

- [x] EasyTier KCP 代理（`enable_kcp_proxy` / `disable_kcp_input` / `disable_relay_kcp`）：把虚拟网内 TCP 流转成 KCP，经任意 peer transport 传输，对端不支持时回退 TCP。验证：`scripts/run-easytier-wire-kcp-proxy-interop.sh` 四个场景 PASS——Swift↔Swift 120KB TCP 经 KCP 17ms；官方作 KCP 目的端 12ms（KcpSrc/KcpDst 与 kcp-sys 互通）；官方 `--disable-kcp-input` 时 Swift 回退普通 TCP 且传输成功；8% 丢包 + 抖动下 KCP 开启 157–379ms/KCP 重传 47–49 次，关闭 4167–5664ms/TCP 层 105–111 次重传（多次运行）。ARQ 核心 `ETKCP.swift` 另用丢包/乱序/抖动自检（`scripts/run-easytier-kcp-unit.sh`、`scripts/run-easytier-kcp-proxy-selftest.sh`）。未覆盖：官方源侧需要 TUN（本机无 root）未端到端验证；目的侧子网 CIDR 映射、ACL、拥塞控制未实现。2026-11-16；提交 e01ba7a
- [x] Shadowsocks + kcptun 兼容层 — 验证：复用 `ETKCP` ARQ 核心，按 kcp-go/kcptun 线上格式实现 UDP 层（PBKDF2-SHA1(key, "kcp-go", 4096, 32)、nonce+CRC32 包头、AES-CFB 变体与 none/null）、smux v2（SYN/PSH/FIN/UPD/NOP + 流控）与 snappy framed 压缩；KCP 参数 fast3（nodelay=1 interval=10 resend=2 nc=1）、mtu 1350（扣除 crypt 包头）。`scripts/run-kcptun-selftest.sh` 用本机 kcptun 服务端（编译自 xtaci/kcptun a958ca5，`--datashard 0 --parityshard 0 --smuxver 2`）+ sing-box ss 服务端 + echo：aes/aes-128/aes-192/none × 64B/64KB/1MB 回显一致。10% UDP 丢包代理下 1MB 仍完成：无丢包中位 122ms、10% 丢包中位 364ms；同机直连 ss 中位 7ms 仅作基线——TCP 路径无法用 UDP 代理注入同等丢包，不是同条件对比。负向：错误 key、对端不是 kcptun 都按 6s 握手超时明确报错；crypt=salsa20 在配置阶段报错。未实现：FEC（要求服务端 `--datashard 0 --parityshard 0`）、smuxver=1、ss2022 叠 kcptun（经典 AEAD 才支持）；压缩按 kcptun 默认开启，只有订阅的 plugin-opts.nocomp 能关。Release 构建通过（CODE_SIGNING_ALLOWED=NO，`CONFIGURATION_BUILD_DIR=build/kcptun`）。2026-11-16；提交 1869f4e

## 高难度（架构级）

- [x] shadowquic：JLS 在 Swift 侧实现、QUIC 脱离 ngtcp2 — 验证：`QUICHandshakeProvider` 抽象出可替换握手，默认 BoringSSL；`QUICJLSHandshakeProvider` 在 Swift 里自写 TLS 1.3 1-RTT（ClientHello.random = AES-256-GCM(SHA256(password||authData), SHA256(username||authData), seed16)，ServerHello 反向认证），证书链用 BoringSSL X509 解析 + SecTrust 校验、CertificateVerify 用 EVP 验签；`ShadowQUICC.mm/.h` 删除，ShadowQuic 改走 `SwiftQUICConnection`。本机 Go JLS 服务端 `CONN jls=2 user="alice"`，TCP 64KB/1MB 与 UDP 32/1200/8192B 回显一致，错误口令被 JLS 拒绝，keep-alive 0 vs 7 包（`scripts/run-shadowquic-selftest.sh`、`run-shadowquic-udp-selftest.sh`，2026-11-15）；`grep ngtcp2 ne/Proxy/ShadowQUIC*` 无匹配。提交 d72cc33 / f7af29e / a7fefd6
- [x] swift-quic：可插拔握手、对端流、mTLS 与公钥 pin — 验证：`onPeerStream` / `takePeerUnidirectionalStream()` 交付服务端发起的双向/单向流并回补 MAX_STREAMS；BoringSSL 提供者支持客户端证书链/私钥与 leaf SPKI pin；`scripts/run-swift-quic-selftest.sh` 全量回归（含 0-RTT、Key Update、迁移）PASS（2026-11-15）；提交 d72cc33
- [x] openvpn：TLS 1.3（控制通道 TLS 换 BoringSSL + 自定义 BIO） — 验证：控制通道 TLS 由 SecureTransport 换成 BoringSSL `SSL_CTX`/`SSL` + 两个 memory BIO，TLS 记录仍封装在原 `P_CONTROL` 可靠通道里；`tls-version-min` 支持 1.0–1.3（默认 1.2）、上限 1.3，客户端证书/私钥直接由 PEM 载入，`ca` / `remote-cert-tls server|client`（KU+EKU）/ `verify-x509-name` 的 subject、name、name-prefix 均生效。官方 OpenVPN 2.7.9 服务端 + `--dev-node unix:` userspace tun（不 root/不启 VPN）：服务端/客户端都 `tls-version-min 1.3` 时 UDP/TCP 各 64/512/1200B ICMP 回显一致，客户端日志 `TLS version=TLSv1.3 cipher=TLS_AES_256_GCM_SHA384`，服务端 `Control Channel: TLSv1.3, cipher TLSv1.3 TLS_AES_256_GCM_SHA384`；服务端 `tls-version-max 1.2` 时回退 `TLSv1.2`（`ECDHE-RSA-AES256-GCM-SHA384`）全档 PASS，只写 `tls-version-min 1.2` 的原有服务端配置也仍 PASS；客户端 `tls-version-min 1.3` 对 1.2-only 服务端按预期握手失败。`remote-cert-tls server`、`verify-x509-name`（name / subject）正负用例与 CA 负向均符合预期；`tls-auth` / `tls-crypt` / `tls-crypt-v2` 在 TLS 1.3 下 PASS；`reneg-sec 5` 触发 3 个 TLS 1.3 会话后数据回显仍正确；客户端握手后主动发 TLS 1.3 KeyUpdate，后续 PUSH/数据面正常（`OVPN_TLS_SELFTEST_KEY_UPDATE_SENT` 标记确认路径执行）。`scripts/run-openvpn-selftest.sh`，2026-11-15；提交 44b0bd2
- [x] vless REALITY：ws/grpc 与 REALITY 组合 — 验证：见中难度「vless：REALITY 的 ws/grpc」。外层自写 TLS 之后接 ws（RFC 6455 HTTP/1.1 Upgrade，path 取 `ws-opts.path`、Host 取 SNI）与 grpc（HTTP/2 + `application/grpc`，服务名取 `grpc-opts.grpc-service-name`），传输层改为在 `ProxyStream` 上工作，非 REALITY 路径不受影响。服务端：grpc 用本机 xray 26.3.27、ws 用本机 sing-box 1.14.4（xray 的 REALITY 不支持 ws），各 64KB 回显一致；ALPN 按 network 请求 http/1.1 / h2，服务端不回 ALPN 时继续、回了不符的协议才报错；ws/grpc + `flow: xtls-rprx-vision` 明确报错。`scripts/run-vless-mux-selftest.sh`、`scripts/run-reality-ws-selftest.sh`，2026-11-15；SDP Release 构建通过；提交 86ef5a1
- [x] shadowquic：Brutal 自定义拥塞控制 — 验证：`up`/`down`（成对，支持 "20 Mbps" / "12.5 MB/s" / 纯数字 Mbps）映射到 SwiftQUIC 的 `.brutal`（tx=up、rx=down），`congestion-controller` 只接受 newreno/brutal，其它值由 `supports()` 交回 Go。本机 Go JLS 服务端：TCP 1MB + up=20 Mbps 时 `cc=brutal`、`pacing_rate=2500000 B/s`、elapsed 0.43s（2.31 MiB/s），同载荷 NewReno 0.06s；UDP 中继 up=8 Mbps、32×8192B 时客户端 pacing 1,000,000 B/s，中继日志 0.274s 转发 276775B = 0.964 MiB/s（`scripts/run-shadowquic-selftest.sh`、`run-shadowquic-udp-selftest.sh`，2026-11-15）；Release 构建 `BUILD SUCCEEDED`；提交 f1ddf75

## 明确不做（客户端不需要）

- [ ] EasyTier RPC portal
- [ ] EasyTier relay 服务器（只做使用方）
- [ ] EasyTier 子网代理服务器（只做使用方）
- [ ] EasyTier 端口转发
- [ ] EasyTier ACL 管理端
- [ ] EasyTier 多网络实例（用多个 `type: easytier` 节点替代）

## 验证约定

- 协议 E2E：优先用本机真实服务端（sing-box / mihomo / 官方实现 / 自写参考服务端）
- 逐字节向量：加密/密钥派生/帧格式先与参考实现对齐，再跑 E2E
- 不启动 VPN/隧道；只在本机 127.0.0.1 或独立测试 worktree 验证
- 每项完成必须构建通过（`xcodebuild ... CONFIGURATION_BUILD_DIR="$PWD/build/<item>"`）
