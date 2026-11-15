# 许可证审计（2026-11-15）

范围：App + SDPNE + `tsbridge` Go framework + `SDPTransport` 静态库 +
Vendored SpotierCore。测试用的 sing-box / mihomo / Xray 二进制**不链接进产物**。

## 两种构建

| 构建 | 标签 | mihomo（GPLv3） | 用途 |
|---|---|---|---|
| full（默认） | `no_tailscale` | 链接 | 覆盖全部协议；分发需 GPLv3 合规 |
| lite | `no_tailscale,nomihomo` | **不链接** | App Store / 闭源分发；原生协议可用，长尾协议明确报错 |

## 关键组件

| 组件 | 版本 | 许可证 | 构建 | 说明 |
|---|---|---|---|---|
| Xray-core | v1.260327.0 | MPL-2.0 | lite+full | VLESS REALITY + Vision；源码可获取即可满足 MPL |
| zerotier-go | 20260813 | MPL-2.0 | lite+full | ZeroTier 引擎 |
| Tailscale (tsnet) | v1.104.5 | BSD-3-Clause | lite+full | Tailscale 引擎 |
| Hysteria core/extras | v2.13.0 | MIT | lite+full | HY2 TCP/UDP/混淆/带宽 |
| Hysteria v1 协议 | 按 app/v1.3.5 | MIT | lite+full | `tsbridge/hy1.go` 重写（v1 官方库的 quic-go v0.34 在 Go 1.21+ 编不过） |
| libssh2 | 1.11.1 | BSD-3-Clause | lite+full | SSH 出站（`Vendor/libssh2`，BoringSSL 后端） |
| golang.org/x/crypto | v0.58.0 | BSD-3-Clause | lite+full | Snell 的 argon2 密钥派生与 chacha20poly1305（SSH 已不再使用 x/crypto/ssh） |
| nghttp2（客户端会话） | v1.71.0 | MIT | SDPTransport | MASQUE `network: h2` |
| quic-go / utls | 传递依赖 | MIT / BSD-3 | lite+full | Xray/Hysteria 的 QUIC/TLS |
| BoringSSL | 0.20261105.0 | OpenSSL/SSLeay | SDPTransport | 静态库；未被 Swift 引用时不拉入 |
| ngtcp2 / nghttp3 / nghttp2 | 1.26.0 / 1.19.0 / 1.71.0 | MIT | SDPTransport | 静态库 |
| SpotierCore | vendored | MIT | lite+full | EasyTier Swift 内核 |
| mihomo | v1.19.34 | **GPLv3** | **仅 full** | 长尾协议回退 |
| Go stdlib | 1.27.x | BSD-3 | lite+full | |

## 可复核证据

- `go list -deps ./...`（full）包含 **119** 个 `metacubex/mihomo` 包；
  `go list -deps -tags 'no_tailscale nomihomo'` 为 **0**。
- full framework 348MB / SDPNE Release 84MB；lite framework 221MB / SDPNE Release 53MB。
- `strings` full framework 中 `metacubex/mihomo` 命中 **44,024** 次，lite 为 **0**；
  full SDPNE Release 命中 8,707 次，lite SDPNE 为 **0**。
- 许可证文本：`Vendor/Xray-core-LICENSE`、`Vendor/zerotier-go-LICENSE`、
  `Vendor/Hysteria-LICENSE`、`Vendor/Tailscale-LICENSE`、
  `Vendor/BoringSSL-LICENSE`、`Vendor/ngtcp2-LICENSE`、
  `Vendor/nghttp3-LICENSE`、`Vendor/nghttp2-LICENSE`；
  `Vendor/SpotierCore/LICENSE`。
- NOTICE：`Xray-core-NOTICE.txt`、`Zerotier-NOTICE.txt`、
  `Hysteria-NOTICE.txt`、`Tailscale-NOTICE.txt`、`TransportLibs-NOTICE.txt`。

## 义务

- **MPL-2.0**（Xray、zerotier-go）：允许静态链接进闭源 App；需保留 NOTICE，
  并让 MPL 覆盖文件的源码可获取（上游 URL 即可，未修改）。不要求 App 开源。
- **MIT / BSD / OpenSSL**：保留版权与许可文本即可。
- **GPLv3（mihomo，仅 full）**：公开分发 full 二进制需要整个 App 按 GPLv3
  开源；App Store 与 GPLv3 不兼容。**闭源分发只能发 lite**。

## 仍依赖 mihomo 的缺口（full）

- 协议：mieru、sudoku、shadowquic、openvpn、masque；
- Snell 的 http/tls obfs 与 v6；
- 其它未原生化的变体（VMess alterId>0、SS ChaCha 多用户、TUIC UDP/SNI 等）。

这些协议未被当前订阅使用；必须全部原生实现（或明确放弃）后，full 才能去掉
mihomo。当前建议：App Store / 闭源发布用 lite；full 只用于内部或 GPLv3 合规分发。

## 复核脚本

```bash
./scripts/audit-licenses.sh
```
