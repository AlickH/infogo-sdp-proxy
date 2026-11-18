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
> 最后更新：HEAD `0d78078`（2026-11-19）。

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
- [ ] H3 受信证书 E2E
- [ ] `client-fingerprint`
- [ ] `ech-opts`
- [!] 公网受信证书 TrustTunnel endpoint：当前测试环境没有，无法做真实公网 CA E2E
- [ ] pool/health 大并发压测

### VMess

- [x] tcp / ws / grpc / h2 / http / httpupgrade
- [x] HTTP/2 PUT 形态
- [x] ws early data（`Sec-WebSocket-Protocol` 形态）
- [x] 未实现修饰器 maps 明确拒绝
- [ ] HTTP/1.1 obfs 形态（框架已写，响应头 AEAD 未打通，`supports()` 明确拒绝）
- [x] `http-opts.headers` / `ws-opts.headers` 明确拒绝（未展开）
- [x] early data 追加到 path 的独立 E2E
- [ ] REALITY
- [ ] ShadowTLS / Restls / JLS / TLSMirror / mKCP / Mekya
- [ ] mux / xudp
- [ ] VMess UDP

### VLESS

- [x] tcp / ws / grpc / h2 / httpupgrade
- [x] REALITY + raw tcp / vision
- [x] XHTTP stream-one
- [x] XHTTP packet-up
- [x] XHTTP stream-up
- [x] XHTTP 1MB 流控修复（10/10）
- [x] XHTTP 4MB stream-up（1/1）
- [ ] XHTTP xmux / 连接复用
- [ ] `xhttp-opts.headers`
- [ ] REALITY + h2 / httpupgrade 独立 E2E
- [ ] ECH
- [ ] client-fingerprint
- [ ] ShadowTLS / Restls / JLS / TLSMirror
- [ ] vision 下 UDP
- [ ] XHTTP 自定义 headers

### Trojan

- [x] tcp / ws / grpc / h2 / quic
- [x] REALITY + raw tcp
- [x] REALITY 下 UDP
- [ ] REALITY + ws / grpc / h2 / quic
- [ ] ShadowTLS / Restls / JLS / TLSMirror / ECH
- [ ] client-fingerprint（目前仅 REALITY + chrome）
- [ ] REALITY 链式拨号

### Shadowsocks / SSR / Snell

- [x] SS 普通 AEAD / 2022
- [x] SS kcptun
- [x] SS simple-obfs（http/tls）
- [x] SS v2ray-plugin（ws + mux + TLS）
- [x] SS shadow-tls v3
- [ ] SS Restls / JLS
- [ ] SS shadow-tls v1/v2
- [ ] SS shadow-tls 目标站点证书链校验
- [ ] SS `udp-over-tcp`
- [ ] SS2022 + 插件
- [x] SSR origin / auth_sha1_v4 / auth_aes128_md5 / auth_aes128_sha1
- [x] SSR auth_chain_a / auth_chain_b
- [x] SSR tls1.2_ticket_fastauth
- [!] SSR `auth_chain_b + tls1.2_ticket_fastauth`：上游随机填充未对齐，明确拒绝
- [ ] SSR 其余 auth_chain 变体
- [ ] SSR UDP
- [x] Snell v1–6 plain / http/tls obfs / v6 unshaped
- [x] Snell ShadowTLS v3（需 `skip-cert-verify`；目标站点证书链未实现）
- [ ] Snell Restls
- [ ] Snell UUID over ShadowTLS
- [ ] Snell 剩余 obfs/模式
- [ ] Snell 大流量/半关闭回归

### QUIC 系

- [x] Hysteria v1 UDP/wechat/wechat-video/ports/hop
- [ ] Hysteria v1 faketcp
- [ ] Hysteria v1 ECH / client-fingerprint
- [x] Hysteria2 salamander/gecko/ports/hop
- [ ] Hysteria2 realm
- [ ] Hysteria2 ECH / client-fingerprint
- [x] TUIC TCP/UDP
- [x] TUIC udp-over-stream v1/v2
- [x] TUIC v5 UDP 分片修复
- [ ] TUIC `quic-stack=network` + SNI≠server
- [ ] TUIC ECH / client-fingerprint
- [x] ShadowQUIC TCP/UDP stream
- [ ] ShadowQUIC DATAGRAM / udp-over-stream
- [ ] ShadowQUIC ECH / fingerprint
- [x] MASQUE L3 CONNECT-IP（h3/h2）
- [x] MASQUE h3-l4proxy
- [ ] MASQUE remote-dns-resolve / dns / ip-stack / mtu / congestion / cwnd / bbr

### 其他流式

- [x] AnyTLS TCP
- [x] AnyTLS UOT UDP（8/16KB）
- [!] AnyTLS/mihomo UOT 32KB+：mihomo 服务端 buffer 限制，客户端帧支持到 65535
- [ ] AnyTLS ShadowTLS / Restls / JLS / ECH / client-fingerprint
- [x] GostRelay 基础 relay
- [ ] GostRelay TLS / mux / UDP
- [x] Mieru TCP / UDP
- [ ] Mieru 非 TCP transport / 其他 UDP 形态
- [x] Sudoku TCP
- [ ] Sudoku UDP
- [ ] Sudoku HTTP mask / multiplex 完整化
- [x] SSH `direct-tcpip`
- [x] HTTP/HTTPS CONNECT
- [ ] HTTP 明文转发 / 自定义 headers

### L3 / 控制

- [x] WireGuard / Tailscale / ZeroTier / EasyTier / OpenVPN 基础引擎
- [ ] WireGuard AmneziaWG / 多 peer / ip-stack 选项
- [ ] Tailscale exit node / accept-routes 选项
- [ ] ZeroTier orbit / identity 选项
- [ ] OpenVPN 剩余选项
- [x] direct / dns / reject 控制面等价
- [ ] rematch outbound

## 2. Transport / TLS 修饰器

- [ ] ws `headers` / early data 细节
- [ ] grpc `user-agent` / `ping` / max streams
- [ ] h2/httpupgrade 全协议覆盖
- [ ] XHTTP xmux / 连接复用
- [ ] REALITY 全协议接线（当前只有 VLESS 完整）
- [ ] ShadowTLS v3 全协议接线（当前只有 SS）
- [ ] ShadowTLS v1/v2
- [ ] Restls
- [ ] JLS（TLS 层，不只是 ShadowQUIC 的 QUIC JLS）
- [ ] ECH（通用 TLS）
- [ ] client-fingerprint / uTLS（通用）
- [ ] TLSMirror
- [ ] 通用 `smux` / `singmux`
- [ ] mTLS `certificate` / `private-key`
- [ ] mKCP / Mekya
- [ ] `udp-over-tcp`（SS）
- [x] TUIC `udp-over-stream`
- [ ] ShadowQUIC `udp-over-stream` / DATAGRAM
- [ ] `dialer-proxy` 解析 / 环路检测
- [ ] `underlying-proxy` 全协议链式
- [ ] `interface-name` / `tfo` / `mptcp` / `routing-mark` / `ip-version`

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
- [ ] VMess UDP
- [ ] SSR UDP
- [ ] Sudoku UDP
- [ ] GostRelay UDP
- [ ] SS `udp-over-tcp`
- [ ] ShadowQUIC DATAGRAM
- [ ] 本地代理 SOCKS5 UDP 的域名/IPv6 解析（目前只 IPv4 ATYP）

## 4. MITM / 抓包

- [x] ClientHello 解析
- [x] MITM host list
- [x] HTTP/1.1 head 解析
- [x] BoringSSL TLS 服务端 / per-SNI 证书
- [x] 抓包事务模型 / body / header store
- [x] HAR 1.2 导出 / 脱敏
- [x] MITM 自检 127 / 7 / 20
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

- [ ] `proxyFirst + L3` 目标 403（产品取舍 / PAC / 流式兜底）
- [ ] DoT 连接池
- [ ] 四个 Refresher 统一调度
- [ ] 真机 App/NE 端到端验收
- [ ] 大并发 / 长连接 / 半关闭稳定性
- [ ] 受信证书 / 公网 endpoint 验收清单

## 6. 当前外部限制（必须写进发布说明）

- [!] **公网受信 TrustTunnel endpoint**：当前环境没有，H3 受信证书与公网 CA 未验证；不能把自签 + `skip-cert-verify` 当作受信验证。
- [!] **AnyTLS/mihomo UOT 32KB+**：mihomo 服务端 UDP buffer 8/16KB 限制；客户端帧本身支持到 65535，但该服务端无法承载。
- [!] **`socks5-tls` UDP**：RFC 1928 没有统一 TLS-UDP 语义；本项目定义为 TLS 控制连接 + plain UDP relay，不承诺所有 TLS-SOCKS 服务端支持。
- [!] **SSR `auth_chain_b + tls1.2_ticket_fastauth`**：上游随机填充状态未对齐，明确拒绝。
- [!] **IPv6 测试环境**：SOCKS5 UDP 已用 `::1` 验证；其他协议的真实 IPv6 目标/双栈 E2E 需要对应 IPv6 端点。没有端点时标“未验证”，不能把代码里写了 IPv6 当完成。
- [!] **VMess HTTP/1.1 obfs**：框架存在但响应头 AEAD 校验失败，当前 `supports()` 明确拒绝，不能算完成。
- [!] **ShadowTLS 目标站点证书链**：当前实现只支持 `skip-cert-verify: true`，证书链校验未实现，不能标完整。
- [!] **部分服务端/端点缺失**：ShadowQUIC datagram、GostRelay UDP、Sudoku UDP 需要对应服务端或自建测试端；没有端点时只能标“未验证”，不能算完成。

## 7. 当前在跑 / 待收口

- [ ] VMess HTTP/1.1 obfs（AEAD 未打通，当前明确拒绝）
- [ ] VMess UDP
- [ ] TrustTunnel `client-fingerprint` / `ech-opts`
- [ ] H3 受信证书 E2E
- [ ] Restls / JLS / 通用 ECH / client-fingerprint / TLSMirror
- [ ] Hysteria2 realm/ECH
- [ ] Mieru 非 TCP
- [ ] Sudoku / GostRelay UDP
- [ ] 代理链 / 通用 mux
- [ ] MITM 数据面接入

## 8. 管理规则

1. 每完成一项：代码提交、构建、对应 E2E/自检、文档更新，四者齐了才把 `[ ]` 改 `[x]`。
2. 部分实现保持 `[ ]`，并在 `docs/COMPATIBILITY.md` 写清剩余部分。
3. `[!]` 项单独列进发布说明；不能因为“代码写了”就认为可交付。
4. 每次派子智能体必须带第 0 节模板，明确可参考源码、禁止照搬、必须真实 E2E、不静默降级。
5. 共享文件（`project.yml`、`pbxproj`、`DialerRegistry`、架构图/现有文档）保持单一写者；子智能体只改约定目录。
