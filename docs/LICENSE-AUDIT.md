# 许可证审计（2026-11-18）

范围：App + SDPNE + `Tsbridge` Go framework + `SDPTransport` 静态库 +
Vendored SpotierCore。测试用的 sing-box / mihomo / Xray 二进制**不链接进产物**
（Xray 只作为 REALITY 自检的服务端，`Tools/XrayServer` 单独编译）。

## 唯一构建：lite（nomihomo）

mihomo（GPLv3）已从本项目移除，不再提供 full GPL 构建：

| 构建 | 标签 | mihomo（GPLv3） | 用途 |
|---|---|---|---|
| lite | `nomihomo` | **不链接** | 唯一发布构建；App Store / 闭源分发 |

`scripts/build-tsbridge.sh` 默认 `nomihomo`，并且只接受包含 `nomihomo` 的标签；
`scripts/build-xcode.sh` 在打包前检查 SDPNE 的 `metacubex/mihomo` 字符串必须为 0。

## 关键组件

| 组件 | 版本 | 许可证 | 说明 |
|---|---|---|---|
| zerotier-go | 20260813 | MPL-2.0 | ZeroTier 引擎 |
| Tailscale (tsnet) | v1.104.5 | BSD-3-Clause | Tailscale 引擎 |
| Hysteria 协议 | 按 app/v2.14.0、app/v1.3.5 | MIT | 只读线上格式；客户端自写 |
| libssh2 | 1.11.1 | BSD-3-Clause | SSH 出站（`Vendor/libssh2`，BoringSSL 后端） |
| golang.org/x/crypto | v0.58.0 | BSD-3-Clause | Tailscale 等的传递依赖 |
| nghttp2（客户端会话） | v1.71.0 | MIT | 已不再链接；MASQUE h2 用自写 `HTTP2Client.swift` |
| BoringSSL | 0.20261105.0 | OpenSSL/SSLeay | SDPTransport 静态库 |
| ngtcp2 / nghttp3 / nghttp2 | 1.26.0 / 1.19.0 / 1.71.0 | MIT | SwiftQUIC 迁移后不再编入 |
| SpotierCore | vendored | MIT | EasyTier Swift 内核 |
| QuickJS-ng | 0.10.1 | MIT | MITM 脚本引擎（`Vendor/QuickJS`；目前只用于独立自检，尚未编入 App 产物） |
| TrustTunnel 协议 | 公开协议（[trusttunnel/trusttunnel](https://github.com/trusttunnel/trusttunnel)） | Apache-2.0 | 原生实现只依据公开协议；未复制 mihomo/GPL 代码 |
| mihomo | — | — | **已移除**，不再链接 |
| Go stdlib | 1.27.x | BSD-3 | lite |

## 可复核证据

```bash
# 1) Go 依赖里不应再有 mihomo
go list -deps -tags 'nomihomo' ./... | grep -c metacubex/mihomo   # 0

# 2) 当前 Vendor framework 不应有 mihomo
strings Vendor/Tsbridge.xcframework/macos-arm64_x86_64/Tsbridge.framework/Versions/A/Tsbridge \
  | grep -c metacubex/mihomo                                       # 0

# 3) 最终 SDPNE 不应有 mihomo / TsbridgeProxy 符号
strings <SDPNE> | grep -c 'metacubex/mihomo'                      # 0
```

2026-11-18 实测：SDPNE Release `metacubex/mihomo` = 0，`TsbridgeProxy*` = 0；TrustTunnel H3（官方 endpoint，Ali VPS → AWS echo）公网 TCP/UDP E2E 通过；
`Vendor/Tsbridge`（lite）`metacubex/mihomo` = 0。

许可证文本：`Vendor/zerotier-go-LICENSE`、`Vendor/Hysteria-LICENSE`、
`Vendor/Tailscale-LICENSE`、`Vendor/BoringSSL-LICENSE`、
`Vendor/ngtcp2-LICENSE`、`Vendor/nghttp3-LICENSE`、`Vendor/nghttp2-LICENSE`、
`Vendor/SpotierCore/LICENSE`、`Vendor/QuickJS/LICENSE`。NOTICE：`Zerotier-NOTICE.txt`、
`Hysteria-NOTICE.txt`、`Tailscale-NOTICE.txt`、`TransportLibs-NOTICE.txt`。

## 义务

- **MPL-2.0**（zerotier-go）：允许静态链接进闭源 App；需保留 NOTICE，
  并让 MPL 覆盖文件的源码可从上游获取（未修改，给上游 URL 即可）。
- **MIT / BSD / OpenSSL**：保留版权与许可文本即可。
- **TrustTunnel（Apache-2.0）**：原生实现依据公开协议独立编写；保留协议来源说明。
- **GPLv3**：不再有 mihomo，产物中不再包含 GPLv3 代码。

## 已移除 mihomo 后的明确缺口

以下类型/变体没有原生实现，注册阶段会明确失败（不再静默走 mihomo）：

- VMess `v2ray-http-upgrade` / early data；
- VLESS XHTTP、部分 flow/REALITY 组合；
- Trojan 的部分 network；
- SSR 非 origin/plain 的 protocol/obfs 组合；
- Snell 的部分 obfs/v6 模式；
- Shadowsocks 非 kcptun plugin 与部分 kcptun 变体；
- Mieru 非 TCP transport；
- TUIC 的 `quic-stack=network` + SNI≠server 等变体。

这些限制以 `DialerRegistry` 的 `supports` 为准；导入到这类节点时日志会写
“无原生实现（type=…），拒绝注册”。

## 复核脚本

```bash
./scripts/audit-licenses.sh
```
