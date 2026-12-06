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

## 5. LaunchServices 299 秒重注册窗口与部署期点图标杀 NE 根因

### 现象
使用 `scripts/deploy.sh` 或 `scripts/deploy-ui.sh` 重新部署到 `/Applications/Flame.app` 后，通过 Finder / Dock / Spotlight 点击 App 图标打开主窗口时，正在运行的 `FlameNE` 会被 `pkd` 强杀并触发隧道闪断重连（`NEVPNStatus=5 → 2`）；而从菜单栏点「打开主窗口…」或部署超过 5 分钟并完成一次重注册后则不再复现。

### 根因（`LaunchServices.framework` `_LSBundleNeedsRegistration`）
1. macOS `LaunchServices` 为防止刚拷贝进 `/Applications` 的 App 尚未写完就被提前注册，在 `_LSBundleNeedsRegistration` 中存在 299 秒（`0x12b`）防未写完重注册判定：
   ```c
   if (regTime >= modTime && (regTime - modTime) <= 299 && (flags & 0x2)) {
       // 输出: [needs-reg] bundle 0x... reg time ..., mod time ...
       return true; // 强制 lsd 重新注册
   }
   ```
2. 通过 Finder / Dock / Spotlight 点击图标会带 `flags & 0x2` 经由 `CoreServicesUIAgent` 触发上述检查（与是否 `Apple Development` 签名或公证无关；公证版与刚更新的第三方 App 均会命中）。
3. 常规部署顺序先 `cp -R`（`modTime ≈ T`）紧接着 `lsregister -f`（`regTime ≈ T + 2s`），导致库中记录的 `regTime - modTime <= 299s`。此后 5 分钟内每次点图标都会再次重注册并刷新 `regTime`；`lsd` 发出 `pluginsunregistered` → `pkd` 触发 `-[PKDatabase pluginsDidUninstall:]` → `launchd` 在派发 `reopen` 事件给常驻进程之前就直接杀掉正在运行的 `FlameNE`（`.appex`）。
4. 即使超过 5 分钟，只要库中上次保存的 `regTime - modTime` 仍 `<= 299s`，下一次点图标仍会最后触发一次重注册并杀一次 NE，直到把 `regTime` 推到 `modTime + 300s` 之后才会停止。

### 解决方案
在 `scripts/deploy.sh` 与 `scripts/deploy-ui.sh` 执行 `lsregister` **之前**，将 `/Applications/Flame.app` 及内嵌 `FlameNE.appex` 的文件系统 `mtime` 回拨 6 分钟（修改时间戳不破坏 `codesign` 签名），使注册完成后 `regTime - modTime ≈ 360s > 299s`：

```bash
touch -A -000600 "$DST"
[ -d "$DST/Contents/PlugIns/FlameNE.appex" ] && touch -A -000600 "$DST/Contents/PlugIns/FlameNE.appex"
```

此外，菜单栏主进程不得使用 `posix_spawn` 拉起自身二进制（沙箱内 `posix_spawn` 会产生 `anon<Flame>` 进程并触发 `lsd`/`pkd` 重载杀 NE），应由菜单栏主进程持 `menubar.lock` 常驻，并通过 `NSWorkspace.openApplication(createsNewApplicationInstance: true)` + 一次性 `open-ui.flag` + `ui.lock` 拉起 SwiftUI 主窗口子进程。
