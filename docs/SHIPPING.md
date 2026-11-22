# 发行与真机验证

## 1. 选择构建

只有一种构建：lite（`nomihomo`）。mihomo 已移除，不再提供 full/GPL 构建。

```bash
./scripts/build-app-lite.sh
```

脚本先构建 lite framework，临时替换 `Vendor/Tsbridge.xcframework`，构建 App 后
恢复原 framework。产物：`build/lite/SDP.app`（未签名，2.9MB App + 53MB NE）。
`scripts/build-xcode.sh` 会在打包前检查 SDPNE 中 `metacubex/mihomo` 必须为 0。

### 签名 / 公证 / 安装

```bash
# 完整：Developer ID 签名 -> asc 公证 -> staple -> 安装
./scripts/sign-app-lite.sh
# 团队协议未生效、只做本地安装：
NOTARIZE=0 ./scripts/sign-app-lite.sh
```

- 证书：`Developer ID Application: Ning Huang (KLU8GF65GP)`；hardened runtime + timestamp。
- 2026-11-15 已签名并安装到 `/Applications/SDP.app`（旧版备份在 `/Applications/SDP.app.bak-*`）；lite NE mihomo strings 0。
- **公证/App Store API 当前被阻塞**：App Store Connect 团队协议未接受或已过期，Account Holder 需在 https://appstoreconnect.apple.com/agreements 接受；之后重跑脚本或上传。
- **Developer ID 导出的 NE entitlement 错误**：`xcodebuild -exportArchive` 的
  Developer ID profile 给的是 `packet-tunnel-provider-systemextension`（App ID
  的 System Extension 能力），而 appex 是 app extension，必须是
  `packet-tunnel-provider`；`neagent` 会报 Provider validation failed。
  Development 签名（Xcode Run）的 profile 是对的。修复需要改 App ID 的
  Network Extension 能力/Developer ID profile，这要 ASC API（被团队协议阻塞）
  或 Xcode/门户手工改。当前本机回退到 Development 构建可正常起 NE。

> 2026-11-18：原生 TrustTunnel（H2/H3 + TCP/UDP）已接入；mihomo 回退已删除。
> 公网 E2E：官方 endpoint（Ali VPS）→ AWS echo，H3 TCP/UDP 均通过。
> SDPNE Release `metacubex/mihomo` = 0，`TsbridgeProxy*` = 0。

未原生化、会明确报错/不注册的变体：SSR 非 origin/plain、Snell 部分 obfs/v6 模式、
部分 SS plugin、Mieru 非 TCP、TUIC 部分变体、mihomo 的 h2mux/yamux、ECH+fingerprint
叠加等。VMess http-upgrade/early data 与 VLESS XHTTP（stream-one/packet-up/stream-up）
均已原生，能力矩阵以 `docs/COMPATIBILITY.md` 为准。

## 2. 签名 / 分发

- 用自己的 Developer ID / App Store 证书签名 `SDP.app` 与内嵌的 `SDPNE.appex`；
- 附带 `Vendor/*LICENSE` 与 `*NOTICE*`（MPL/MIT/BSD 义务）；
- 不要重新引入 mihomo/full GPL 构建；`build-tsbridge.sh` 只接受 `nomihomo`。

## 3. 真机验证清单（必须做）

环境：**关闭 Surge 的增强模式/系统代理接管**，避免与 SDP 隧道冲突；安装签名后的 App。

1. 导入订阅，确认节点类型：vless(REALITY)、trojan、hysteria2、anytls、ss。
2. 启动隧道；在规则/全局模式下分别选中一个节点。
3. 每种类型至少测一次 **TCP**：打开 `https://www.apple.com`、`https://www.google.com`（按网络）。
4. **UDP**：
   - vless REALITY：访问 HTTP/3 站点或 `dig @1.1.1.1 example.com`（走隧道 DNS）；
   - HY2：同上；
   - trojan/ss：同上（SS 2022 仅 AES 单 PSK）。
5. 延迟：节点列表刷新，确认原生/Xray/Snell/HY2 的 RTT 都有值。
6. 日志：`~/Library/Group Containers/KLU8GF65GP.com.alick.sdp-proxy/sdpne.log`
   查 `[proxy]`/`[xray]` 以及 `[hysteria]`/`[snell]`（原生拨号器日志）是否有失败。
7. 半关闭 / 大文件：下载一个 >50MB 文件，确认不中断。
8. 未原生化的变体：选一个 VMess `v2ray-http-upgrade` 节点，应明确失败/不注册，不应静默直连。
9. 切回 Surge 前先停 SDP 隧道，避免双 TUN 抢路由。

## 4. 已自动化验证的部分

- 协议层：Go/Swift 自检（`scripts/run-*-selftest.sh`）、REALITY/HY2/Snell/Trojan/SS UDP 端到端；
- 引擎层：`StreamProxyEngine` 注册/拨号/回退、ZeroTier/EasyTier 引擎自检；
- 构建：SDPNE/SDP Release 构建、无 mihomo（`scripts/audit-licenses.sh`）。

NE 内的 hev + 分类器 + 系统扩展上下文无法在这台开发机上自动化（不能起 SDP 隧道），
所以第 3 节必须在真机上走一遍。
