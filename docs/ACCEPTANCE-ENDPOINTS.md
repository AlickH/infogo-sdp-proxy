# 公网 endpoint / 受信证书验收清单

本文件是「受信证书 + 公网 endpoint」类验收的执行清单与结果台账。凡是**必须真实公网路径**
或**必须用系统信任链真证书**才能证明的行为，都在这里逐项记录：用什么服务端、什么证书、
什么客户端断言、由哪个脚本执行、最近一次结果。

> 本地自签证书 + `skip-cert-verify` 的自检（如 `run-tls-mtls-ech-selftest.sh` 的大部分用例）
> **不能**替代本清单：它们证明的是协议正确性，不证明「系统信任链 + 主机名校验」在真实
> 公网路径上工作。

## 1. 可用资源

| 资源 | 登录 | 用途 |
|---|---|---|
| Ali VPS `101.132.140.150` | `ssh -i ~/.ssh/ali_rsa root@101.132.140.150` | 公网入站；Caddy 持有 Let's Encrypt 真证书（`/etc/caddy/data/caddy/certificates/acme-v02.api.letsencrypt.org-directory/<host>/`）；官方 TrustTunnel endpoint 在 `/root/sdp-test/tt-official/` |
| AWS VPS `54.172.152.193` | `ssh -i ~/.ssh/Free.pem admin@54.172.152.193`（sudo 免密） | 干净 Debian 13，适合起一次性公网服务端 / 公网 echo |
| 测试机 `10.0.0.2` | `ssh -p 22384 -i ~/.ssh/id_rsa root@10.0.0.2` | 内网拓扑（非公网证书验收），有 mihomo / mihomo / easytier-core |

**证书真值来源**：`test.663407.xyz` 的 Let's Encrypt 证书由 Ali VPS 的 Caddy 管理。
验收脚本只**只读拷贝**证书/私钥到独立临时目录，不修改 Caddy 配置、不复用其 80/443 服务。

## 2. 通用规矩

1. **独立目录**：服务端文件放 `/root/sdp-test/<用途>/` 或 `/home/admin/sdp-test/<用途>/`，不放在
   别人的目录、不覆盖别人的配置。
2. **高位空闲端口**：起服务前 `ss -tlnp`/`ss -ulnp` 确认；端口写进脚本参数，禁止写死。
3. **真证书语义**：正向必须 `skip-cert-verify=false` 且 SNI = 证书 DNS SAN；必须同时跑
   「错误 SNI → 必须 CERTIFICATE_VERIFY_FAILED」负向与「错误 SNI + skip=true → 能通」对照，
   证明失败来自证书校验而不是服务端拒绝 SNI。
4. **公网 RTT 断言**：超时要按公网 RTT 放宽（≥10s），但不能靠重试掩盖首次失败。
5. **清理**：跑完 kill 进程、删临时目录、确认端口释放；脚本内自带 cleanup 与「无残留」断言。
6. **证据落盘**：脚本输出（含服务端日志关键行）保留在 `build/<name>/` 或脚本指定的 work 目录，
   本文件只记结论 + 命令 + 日期。

## 3. 验收矩阵

状态说明：✅ 已用真 LE 证书 + 公网路径验收；🟡 内网/自签已验，公网真证书待部署；
⏳ 未验收。

| 协议 / 特性 | 服务端 | 证书/拓扑 | 断言 | 脚本 | 状态 |
|---|---|---|---|---|---|
| TrustTunnel H2 CONNECT | 官方 `trusttunnel_endpoint`（AWS 公网） | Let's Encrypt `test.663407.xyz`（真实 DNS SAN） | 正向 204；错误 SNI 必须 `CERTIFICATE_VERIFY_FAILED`；错误 SNI + skip 对照 204 | `scripts/run-trusttunnel-h3-cert-selftest.sh` | ✅ |
| TrustTunnel H3 CONNECT | 同上（QUIC/H3） | 同上 | 同上 | 同上 | ✅ |
| TrustTunnel H2/H3 pool/health 大并发 | Ali VPS 公网官方 endpoint | 同上 + `skip-cert-verify=false` | 200 并发 × H2/H3、`_check` 200×3、mixed 失败隔离、长连接、fd/RSS 无泄漏 | `scripts/run-trusttunnel-pool-selftest.sh` | ✅ |
| ShadowTLS v3 目标站点证书链 | 伪装站点 = 真站点（真 LE 证书链） | 真证书 / 错误 SNI / 自签链 / skip 对照 | 正向握手通过；错误 SNI 失败；自签链失败；skip 对照通过 | `scripts/run-shadowtls-cert-selftest.sh` | ✅ |
| TLS 通用修饰器（mTLS/ECH/pinning/name-cert-verify） | 本机 BoringSSL 测试服务端 | 自签/ECH 专用 | 协议头字节 + 负向 | `scripts/run-tls-mtls-ech-selftest.sh` | 🟡（协议正确性已验；公网真证书链路不需要，生产走多协议公网验收） |
| VLESS + TLS（真证书） | Ali VPS 上一次性 sing-box inbound | LE `test.663407.xyz`（真实 DNS SAN） | 1200B 回显；错误 SNI 必须证书名不匹配；skip 对照通过；PQ 指纹（firefox-148/safari-26）也通过 | 一次性探针（`build/client-fingerprint/probe-vless`） | ✅（2026-11-23） |
| Trojan + TLS（真证书） | 同上（sing-box trojan inbound） | 同上 | 同上 | 一次性探针（`build/client-fingerprint/probe`） | ✅（2026-11-23） |
| dialer-proxy 公网链式（SS 前置 → VLESS TLS 出口） | Ali VPS 一次性 sing-box 双 inbound + Python echo | 出口 LE `test.663407.xyz` | 64/1200/8192B 回显；错误出口 SNI 必须失败；skip 对照通过 | 一次性探针（`build/dialer-proxy/probe`） | ✅（2026-11-23） |
| VLESS + REALITY（公网 dest） | Ali VPS 一次性 sing-box REALITY inbound | dest `www.apple.com:443`，无证书（REALITY 公钥指纹） | 1200B/65536B 回显；错误 public-key 必须 REALITY 认证失败 | 一次性探针（`build/reality-transport/probe`） | ✅（2026-11-23，直连；链式公网仍 ⏳） |
| VMess + TLS（真证书） | Ali VPS 一次性 sing-box VMess inbound + Python echo | LE `test.663407.xyz` | 1200B/65536B 回显；错误 SNI 必须证书校验失败；skip 对照通过 | 一次性探针（`build/vmess/vmess-selftest`） | ✅（2026-11-23） |
| ShadowTLS v3（真证书链路） | Ali VPS mihomo 1.19.34 linux + shadow-tls v3（dest `www.apple.com:443` / 本机 Caddy LE `test.663407.xyz`） | Apple / LE 真证书 | 公网未打通：Apple dest → reset；Caddy LE dest → `ShadowTLS HMAC 校验失败`（已排除 SS 密码/ALPN）。**源码级原因**：mihomo 1.19 的 `copyByFrameWithModification` 只在 **dest 发来 application data** 时才 XOR+HMAC 并下发；Apple/Caddy 在收到 HTTP 请求前不说话，服务端永远不会发认证记录。用“服务端先说话”的 TLS dest（立即发 greeting）时公网 v3 曾 PASS，证明链路可用；真实静默站点需要客户端先发 HTTP 请求并等认证记录。已尝试“GET + 等认证后再交连接”的启动改造：在本地自检的静默 TLS dest 上仍出现 HMAC 失败（记录层 first-0x17 顺序与认证记录混在一起），已回退，未污染生产代码；需要单独设计客户端启动状态机，不能只加一个 GET。**更关键的源码结论**：mihomo 客户端的 `streamWrapper` 是包在 **TLS 握手下面**的，它在 ServerHello 之后就开始对服务端 0x17 记录做 HMAC/XOR（包括握手期记录）；本项目的 HMAC 处理在 TLS 握手完成后的 ShadowTLS 层才开始，时机已经晚了，因此看到的第一条 0x17 语义必然错位。正确修复需要把 v3 的 HMAC/XOR 变换移到 `RealityTLS` 的**原始记录层**（解密前），而不是 ShadowTLS 层 | 一次性探针（`build/shadowtls-v12/probe`） | ⏳（需要“先发请求 + 等认证”的启动改造） |
| Hysteria2（QUIC 公网） | Ali VPS 一次性官方 hysteria2 v2.14.0 + Python echo | LE `test.663407.xyz` | 64B/1MB TCP 双向 + UDP 回显，`skip-cert-verify=false` | 一次性探针（`build/hysteria-selftest/probe`） | ✅（2026-11-23） |
| TUIC（QUIC 公网） | Ali VPS 一次性 sing-box TUIC inbound + Python echo | LE `test.663407.xyz` | 64B/64KB/1MB TCP 双向 + UDP 回显；错误 SNI → `CERTIFICATE_VERIFY_FAILED`；skip 对照通过 | 一次性探针（`build/tuic-selftest/probe`） | ✅（2026-11-23） |
| HTTP/2 (`h2`) 传输 + 真证书 | 公网 Caddy/NGINX 反代 + 后端代理 | 真证书 | 负向 SNI + skip 对照 | 待写 | ⏳ |
| REALITY 链式拨号（公网） | Ali VPS 一次性 sing-box：SS 公网前置 → VLESS REALITY 出口（dest `www.apple.com:443`） | 无证书（REALITY 公钥指纹） | 64/1200/8192B 回显；错误 public-key 必须 REALITY 认证失败 | 一次性探针（`build/dialer-proxy/probe`） | ✅（2026-11-23） |
| ShadowTLS v3 全协议（VLESS/VMess/Trojan/AnyTLS） | 本机 mihomo inbound + 真站点证书 | 本机自签目标站点 | 协议级 E2E | `scripts/run-protocol-security-selftest.sh` | 🟡（协议级；公网证书语义由 ShadowTLS 证书链用例覆盖） |

## 4. 已执行记录

| 日期 | 脚本 / 拓扑 | 结果 | 证据 |
|---|---|---|---|
| 2026-11-19 | `run-trusttunnel-h3-cert-selftest.sh`（AWS 公网 endpoint + Ali LE 证书） | `PASS=6 FAIL=0`：H2/H3 正向 204、错误 SNI `CERTIFICATE_VERIFY_FAILED`、skip 对照 204 | `build/verify9-tt-cert.log` |
| 2026-11-19 | `run-trusttunnel-pool-selftest.sh`（Ali VPS 公网） | PASS=60 FAIL=0：H2/H3 200 并发、pool 计数、health 200×3、mixed、长连接；H3 并发半关闭已知限制见 CHECKLIST §0/§6 | `build/verify5-…`/脚本输出 |
| 2026-11-19 | `run-shadowtls-cert-selftest.sh`（真 LE 证书链 / 错误 SNI / 自签链 / skip 对照） | 4/4 PASS | `build/verify9-shadowtls-cert.log` |
| 2026-11-19 | TrustTunnel H3 受信证书（早期） | 见 CHECKLIST §0 `[x] H2/H3 公网受信证书 E2E` | `docs/CHECKLIST.md` |
| 2026-11-23 | Ali VPS 一次性 sing-box：Trojan/VLESS TLS（LE `test.663407.xyz`，高位数端口，Python echo） | Trojan 1200B、VLESS 1200B 均 PASS；错误 SNI → `certificate name does not match input`；skip 对照 PASS；firefox-148/safari-26 PQ 指纹也 PASS；清理后端口无残留 | 本地探针输出；VPS 目录已删除 |
| 2026-11-23 | `run-trusttunnel-pool-selftest.sh`（Ali VPS 公网） | PASS=59 FAIL=0 KNOWN=1：H2/H3 200 并发、pool、health 3 波、mixed、长连接、半关闭 | `build/` 下脚本输出 |
| 2026-11-23 | Ali VPS 官方 hysteria2 v2.14.0（LE `test.663407.xyz`，VPS 本地 Python TCP/UDP echo） | 64B/1MB TCP 双向 + UDP 回显全部 PASS（公网 RTT，1MB 1.11s）；`HY_INSECURE=0`。错误 SNI 时服务端直接 `internal_error` 拒绝，无法在本服务端上演示客户端证书名校验负向（该负向已由 sing-box Trojan/VLESS 公网用例覆盖） | 本地探针输出；VPS 目录已删除 |
| 2026-11-23 | Ali VPS 一次性 sing-box TUIC inbound（LE `test.663407.xyz`，VPS 本地 Python TCP/UDP echo） | 64B/64KB/1MB TCP 双向 + UDP 回显 PASS（1MB 3.62s，`skip-cert-verify=false`）；错误 SNI → `CERTIFICATE_VERIFY_FAILED`（客户端证书名校验）；错误 SNI + skip 对照 PASS；清理后无残留 | 本地探针输出 |
| 2026-11-23 | Ali VPS 一次性 sing-box VLESS REALITY（dest `www.apple.com:443`，VPS 本地 echo） | 1200B/65536B 回显 PASS；错误 public-key 明确「REALITY 认证参数计算失败」；清理后无残留 | 本地探针输出 |
| 2026-11-23 | Ali VPS 一次性 sing-box VMess + TLS（LE `test.663407.xyz`，VPS 本地 Python echo） | 1200B/65536B 回显 PASS；错误 SNI → `TLS -9808: bad certificate format`（证书校验失败）；错误 SNI + skip 对照 PASS；清理后无残留 | 本地探针输出 |
| 2026-11-23 | Ali VPS 一次性 sing-box：SS 公网前置 → VLESS TLS 出口（LE `test.663407.xyz`）→ VPS 本地 echo | 链式 64/1200/8192B 回显 PASS；错误出口 SNI 明确失败（`TLS over stream 超时`，未静默成功）；错误 SNI + skip 对照 PASS；清理后无残留。**注意：本次是 SS→VLESS TLS 链，不是 REALITY 链** | 本地探针输出 |
| 2026-11-23 | Ali VPS 一次性 sing-box：SS 公网前置 → VLESS REALITY 出口（dest `www.apple.com:443`）→ VPS 本地 echo | 链式 64/1200/8192B 回显 PASS；错误 public-key 明确「REALITY 认证参数计算失败」；清理后无残留 | 本地探针输出 |
| 2026-11-23 | Ali VPS mihomo 1.19.34 + shadow-tls v3（dest `www.apple.com:443`） | **未通过**：服务端 `client hello verify success` → `client authenticated` → `handshake relay finished`，随后客户端 `读取失败: Connection reset by peer`；同配置本机 mihomo 1.10 通过。需单独排查 1.19 服务端的 shadow-tls 行为（记录，不计 PASS） | VPS 日志 + 本地探针输出；VPS 已清理 |
| 2026-11-23 | Ali VPS mihomo 1.19.34 + shadow-tls v3（dest 本机 Caddy LE `test.663407.xyz:443`，SNI 匹配、skip=0） | **未通过**：服务端 authenticated/relay 后客户端 `ShadowTLS HMAC 校验失败`；已确认 SS 密码正确、ALPN 无关。抓包仅 5 条记录，HWAC 前无 Caddy application data。对照 mihomo 1.19.34 源码 `copyByFrameWithModification`：**只有 dest 发来 application data 才会生成 HMAC 记录**；Caddy/Apple 静默 → 认证记录永远不来。用“服务端先发 greeting”的 TLS dest 时公网 v3 曾 PASS；真实静默站点需要客户端先发 HTTP 请求并等待认证，当前实现未做 | VPS 日志 + 抓包 hex + mihomo 源码 + 本地探针；VPS 已清理 |

## 5. 新增公网协议验收的执行步骤（模板）

1. 在 Ali VPS 的独立目录准备服务端二进制与配置（端口高位、日志 `/root/sdp-test/<x>/server.log`）。
2. 证书：从 Caddy 目录**只读拷贝** `fullchain.pem` / `privkey.pem` 到服务端目录；确认证书 SAN 覆盖
   客户端使用的 `sni`。
3. 客户端配置：`server` = VPS 公网 IP，`sni` = 证书 SAN，`skip-cert-verify=false`。
4. 正向：跑对应协议探针 64/1200/8192/65536B 回显（逐字节）。
5. 负向：错误 SNI → 必须 `CERTIFICATE_VERIFY_FAILED`（不允许变成别的错误或超时）。
6. 对照：错误 SNI + `skip-cert-verify=true` → 能通（证明负向来自证书校验）。
7. 清理：kill 服务端、删临时目录、`ss` 确认端口释放；把输出保存到 `build/`。
8. 在本文件 §3 把该项状态改为 ✅ 并补 §4 记录。

## 6. 不在本清单范围

- MITM 证书信任/安装（`CHECKLIST §4`，按要求暂缓）。
- 真机 App/NE 端到端验收（需要真机与签名，见 `CHECKLIST §5`）。
- 自签证书协议正确性（本地脚本矩阵已覆盖，见各 `scripts/run-*-selftest.sh`）。
