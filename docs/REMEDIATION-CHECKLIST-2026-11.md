# 代理链路修复清单（2026-11-17 审计）

> 范围：`macapp/`（主 App + NE 生命周期）、`ne/`（数据面、DNS、本地代理、协议引擎）。
>
> 目标：按根因修复，不打补丁、不加静默 fallback、不隐藏错误。每一项给出触发条件、改法、验收标准；高风险/跨状态项附回滚或回退方式，未单独写回滚的项至少保留可 `git revert` 的独立提交。
>
> 建议工作分支：`fix/proxy-lifecycle-crash`。每完成一个 P0 项单独提交，提交信息写清“为什么 + 改了什么 + 怎么验证”。

> **2026-11-17 修订**：采纳外部设计审查，已修正以下几处“照着改可能引入新故障”的方案：
> - `NEProxySettings` 没有 SOCKS 开关；`exceptionList` 是**域名后缀**，不是 CIDR 表（SDK 头文件已核对）。
> - 系统代理状态分三层：主 App 保存的 `NETunnelProviderProtocol.proxySettings`、provider 运行中的 `NETunnelNetworkSettings.proxySettings`、macOS 每服务保存的 `Proxies`。不能把“保存成功”当成“运行中已清除”。
> - DNS 失败不应在运行时静默关闭接管并回落物理 DNS；应做上游健康/冷却/半开恢复，并保持用户的 DNS 隐私意图不变。
> - fake-IP 的“域名映射”和“flow/NAT 映射”必须拆开；活跃连接不能被 LRU/容量清理淘汰；重启后 RST 不能保证应用清 DNS 缓存，持久化应上移 P1。
> - `CONNECT` 必须带端口，没有默认 443；监听地址、监听就绪、代理配置下发必须有依赖顺序。
> - 代理例外（skip-proxy）和 TUN 排除（tun-excluded-routes）是两件事，不能合成一个 CIDR 列表。
> 详见文末 **§9 外部点评采纳记录**。

---

## 0. 先建立可复现的基线

### 0.1 当前现场（2026-11-17，**统一时区**）

> 时间基准：App 构建时间/`git log` 是 **CST（+08:00）**；`sdpne.log` 的 `Z` 是 **UTC**。换算：UTC + 8h = CST。
> `stat` 显示 `/Applications/Flame.app` 为 2026-11-17 15:03:38 CST；`4c12adb` 的提交时间是 2026-11-17 15:05:10 +0800。两者都是 CST，因此“安装包早于修复 2 分钟”成立；只是文档必须标时区。

- [x] `/Applications/Flame.app` 的 `SDPNE` 构建时间是 **15:03 CST**；REALITY short-id 修复 `4c12adb` 是 **15:05 CST** 提交，安装包不包含修复。
- [x] `sdpne.log` 有 108 次 `REALITY 认证失败：收到真实证书`，集中在 **06:21–06:35Z（14:21–14:35 CST）**，目标 `jimapinternal-aol.imap.mail.g03.yahoodns.net:993/143/585`。
- [x] `vpn.log` 中 `setWanted(false)` 后 1 秒内出现 `NEVPNStatus=2 (connecting)`：OnDemand 把隧道拉回。
- [x] `networksetup -getwebproxy "SDP 2"` 仍显示 `Enabled: Yes, ::1:11096`；`scutil --proxy` 只有 `FTPPassive`；`preferences.plist` 里该服务代理带 `__INACTIVE__=1`。
- [x] 当前 App 偏好：`sdp.merged.proxyTakeover=false`、`sdp.merged.onDemand=false`、`sdp.merged.vpnWanted=false`。
- [x] `neagent` 在 12:30:54、12:38:13 等时间有 `Extension ... died unexpectedly`；`deploy.sh` 注释记录过 `pkd`/LaunchServices 线索，但**是否由多副本触发仍需按 P0-0 诊断，不能当既成结论**。

### 0.2 测试前必须做的部署卫生（与 P0-0 对齐）

- [x] 先做 P0-0 的诊断，不要预设“多副本必然杀 NE”。用 `mdfind "kMDItemCFBundleIdentifier == 'com.alick.sdp-proxy'"` 找可启动副本，并记录实际路径、`CFBundleVersion`、CDHash：
  ```bash
  pgrep -alf 'Flame|SDPNE'
  mdls -name kMDItemCFBundleIdentifier -name kMDItemVersion /Applications/Flame.app
  codesign -dv --verbose=4 /Applications/Flame.app 2>&1 | grep -E 'Identifier|CDHash|TeamIdentifier'
  ```
- [ ] 部署前先在 App 里断开 VPN；安装/替换 appex 过程中隧道必然中断一次，这是预期行为。
- [ ] 把 `scripts/deploy.sh` 拆成两种模式（或加参数）：
  - **普通安装**：构建、`pkill`、拷贝、注册当前包；不重建 LaunchServices。
  - **LS 修复**：仅在确认多副本/失效书签后执行 `lsregister -r` + 重启 `pkd`。
- [x] 日常只从 `/Applications/Flame.app` 启动；不要在 VPN 连接中直接 Xcode Run。
- [x] 验收：正常打开 App 时 `neagent` 不出现 `remove all extension instances: caller = pkd`；`vpn.log` 30 秒内不出现 `NEVPNStatus=5`。若仍有，按 P0-1/P0-4 的代码路径继续查，不要归因给 LS。
- [x] **不要**用 `lsregister -dump | grep -c` 作为“副本数”验收；它只统计字符串出现次数。

### 0.3 全链路验收命令

```bash
# UI 生命周期
tail -n 200 ~/Library/Group\ Containers/KLU8GF65GP.com.alick.sdp-proxy/data/vpn.log

# NE 生命周期与崩溃
tail -n 300 ~/Library/Group\ Containers/KLU8GF65GP.com.alick.sdp-proxy/sdpne.log
log show --style compact --last 10m --predicate 'process == "neagent"'
find ~/Library/Logs/DiagnosticReports /Library/Logs/DiagnosticReports -iname '*SDPNE*' -mtime -1

# 系统代理
scutil --proxy
for s in "Wi-Fi" "SDP 2"; do
  echo "--- $s"
  networksetup -getwebproxy "$s"
  networksetup -getsecurewebproxy "$s"
done

# 本地代理
lsof -nP -iTCP:11096
```

---

### 0.4 完成状态总览（2026-11-17）

| 项 | 状态 | 说明 |
|---|---|---|
| P0-0 | **诊断完成，已清理** | 发现大量旧 build 副本注册；已清理 build 旧产物（53G→421M），仅剩 /Applications 与当前 DerivedData |
| P0-1 | **已完成主体** | 内容比较、首轮心跳、网络指纹、UI 重开不重置已验证；串行入口/分层指纹未做 |
| P0-2 | **已完成** | OnDemand 开启时菜单断开 30s 保持 Disconnected、rules 保留；重开不自动连；菜单连接后 OnDemand 恢复 |
| P0-3 | **已完成** | 严格 CONNECT、双回环监听、限额/超时、回环来源校验；已实测 400 + 双监听 |
| P0-4 | **代码已完成，部分验收** | SIGPIPE 忽略 + REALITY `SO_NOSIGPIPE`；REALITY 自检通过，RST 场景未单独测 |
| P0-5 | **部分完成** | 不再自动关闭接管、无 proxy 回 SERVFAIL；上游健康/协议面未做 |
| P0-6 | **主体完成** | 运行时 `NETunnelNetworkSettings.proxySettings` 已实测开关；关闭需重启隧道；菜单/README 未改 |
| P0-7 | **已完成** | 首次创建 Invalid 已修并实测 |
| P1-1 | **主体完成** | fake-IP 持久化/重启恢复已实测（13 条恢复，gmail 假 IP 不变）；fakeNAT 满拒绝新连接；5-tuple NAT 未做 |
| P1-2 | **已完成代码** | 采样 + Diag 完全异步（调用线程只 os_log + queue.async）；大流量压测未做 |
| P1-3 | **已完成主体** | 上游异步+加锁、ID/QR 校验、TC=1 TCP 回退已实现；EDNS/SVCB/并发压测未做 |
| P1-4 | **已完成** | 运行中热加 WGTest（10.0.77.2/32，独立 WG 对端）握手成功；内网/公网 TCP 均可用 |
| P1-5 | **已完成** | WG endpoint 热更新实测：两次 `WG 配置变化，重建 WireGuard`，之后握手恢复正常 |
| P1-6 | **已完成** | 同一 WGTest 并发内网 10.0.77.1:8081 与公网 1.1.1.1，5 轮分别 200/301，无 RST |
| P1-7 | **主体完成** | 明文 HTTP、skipProxy/directRoutes、MatchContext IP、长连接 relay 已实测；鉴权/三态/LAN opt-in 未做 |
| P1-9 | **已完成** | CRLF、重复键、MMDB、块式 reality-opts、解析 1.5s 上限+持久缓存已实测；首轮无缓存仍可能等 1.5s |
| P1-14 | **已完成** | 默认 fake-IP 过滤：NTP/STUN/Captive/本地域返回真实 IP；captive/time/stun 实测非 198.18，gmail 仍 fake |
| P1-13 | **暂不验收** | 用户决定暂不验收，缺公网 IPv6/NAT64/DNS64 环境；仅 Tailscale ULA 内部验证 |
| P1-15 | **已完成** | state.json 已有 metrics（fakeIP/NAT/收发）、dns（上游/healthy/checkedAt）、stream（TCP/UDP 连接数/socksPort）、networkGeneration |
| P1-21 | **已完成** | 按五元组钉住旧 outbound；删除 Tailscale 节点后 TCP echo 长连接继续 tick-5…tick-15，未 reset |
| P1-23 | **暂不验收** | 同上；内部 TCP/UDP/ICMP 已过，公网 IPv6 未验证 |
| P1-22 | **部分完成** | NWPathMonitor 触发重新解析/重下发排除路由；Wi-Fi 切换/多网卡未实测 |
| P1-24 | **部分完成** | 配置/profile/token 0600；YAML/规则/通配符限额已加；敏感字段分离未做 |
| P1-8 | **基本完成** | `exceptionList` 只放域名后缀，IP/CIDR 走 TUN excludedRoutes；代理三态未做，但 UI 已明确警告 |
| P1-10 | **已完成** | 串行保存、OnDemand/setWanted 失败回滚、保存后 load 回读与字段校验已实现 |
| P1-11 | **已完成** | README 改为当前合并 NE 行为；退出/系统代理/PAC 说明已纠正；ARCHITECTURE 补监听范围与 per-service 残留 |
| P1-12 | **已完成** | 分片校验和、UDP 空闲 60s、读头 watchdog、Diag 批量写盘均已实现并冒烟 |

---

### P0-0 诊断记录（2026-11-17）

- 使用 `scripts/diagnose-runtime.sh` 检查：LaunchServices 中曾注册大量 `build/*/SDP.app` 旧副本。
- 已清理 `build/` 下除当前 `DerivedData` 外的旧产物：`53G → 421M`。
- 当前 `mdfind` 只剩 `/Applications/Flame.app` 与当前 `build/DerivedData/.../Flame.app`；运行进程只有 `/Applications`。
- **操作注意**：替换 app/重注册 LaunchServices 会让正在运行的 `SDPNE` 退出一次；不要在 VPN 传输中做。诊断脚本只读，可随时运行。

## 1. P0：先止血

### P0-0 部署/LaunchServices 多副本是“待验证因素”，不是已证实根因

- [ ] **现象**：打开主 App 时 VPN 短暂断开又恢复；`neagent` 出现 `Extension ... died unexpectedly`；`deploy.sh` 注释记录过 `pkd` 删除扩展实例。
- [ ] **证据边界**：当前现场能确认的是 Xcode 安装替换 appex 时 `pkd` 会 `remove all extension instances`（12:30、12:38 日志）。**不能**仅凭 `deploy.sh` 的注释断定“存在多份 App ⇒ 每次 UI 启动必杀 NE”。
- [ ] **诊断步骤（不改代码）**：
  - [x] 记录实际运行路径、`CFBundleVersion`、CDHash：
    ```bash
    pgrep -alf 'Flame|SDPNE'
    codesign -dv --verbose=4 /Applications/Flame.app 2>&1 | grep -E 'Identifier|CDHash|TeamIdentifier'
    ```
  - [x] 用 `mdfind "kMDItemCFBundleIdentifier == 'com.alick.sdp-proxy'"` 找可启动副本；**不要**用 `lsregister -dump | grep -c` 的字符串出现次数当副本数。已清理 `build/DerivedData-doq`、`build/DerivedData-secrets` 里的 App 副本，仅剩 `/Applications` 与当前 `build/DerivedData`。
  - [ ] 对照 `neagent` 日志区分：正常安装替换、`pkd` 删除、Jetsam/看门狗、Swift trap、信号终止。
  - [ ] 只有在确认多副本/失效书签是触发条件后，才执行 `deploy.sh` 的 LS 重建；不要把它当成日常部署步骤。
- [ ] **改法（流程）**：
  - [ ] 日常只从 `/Applications/Flame.app` 启动；Xcode Run 只用于开发，且连接 VPN 时预期中断一次。
  - [ ] 保留旧包做对比时，备份到不被 LaunchServices 搜索的目录，不要放在 `/Applications` 同级。
  - [ ] `deploy.sh` 的 LS 重建作为特殊排障保留，并在脚本里打印实际删除/注册了哪些路径，便于确认它是否真的必要。
- [ ] **验收**：正常打开 App 时 `neagent` 无 `remove all extension instances`；`vpn.log` 不出现 5→2 的闪断。若仍有，按 P0-1/P0-4 的代码路径继续查，不要归因给 LS。

### P0-1 `applyConfiguration` 无指纹守卫：每次开 App 重置整条 utun

- [x] **现象**：打开 App 时正在传输的连接卡顿/断开；`sdpne.log` 在几秒内多次出现 `检测到 config.json 变更，热应用` 和 `网络设置已更新`。
- [ ] **根因**：
  - [x] `SDPApp.swift` 每次启动无条件 `MergedTunnel.shared.syncSharedConfig()`。
  - [x] `MergedTunnel.swift` 原无条件重写 `ne-config.json`。
  - [x] `MergedProvider.consumeConfigIfChanged` 首轮 `lastConfigStamp == nil`，即使内容不变也会应用一次。
  - [x] `MergedProvider.applyConfiguration` 原直接 `setTunnelNetworkSettings`，没有 `reapplySettings` 里的指纹比较。
- [ ] **改法**：
  - [x] 在 `SharedStore` 增加 `writeConfigIfChanged(_:) -> Bool`：用 `JSONSerialization.data(withJSONObject:options:[.sortedKeys])` 序列化，与现有文件逐字节比较，内容相同不写、不改 mtime。
  - [x] `MergedTunnel.syncSharedConfig()` 改用 `writeConfigIfChanged`；返回值只用于日志，不改变调用方语义。
  - [x] `MergedProvider.startTunnel` 启动心跳前记录一次 `config.json` 的 mtime 到 `lastConfigStamp`；首轮心跳只比较、不应用。
  - [x] `applyConfiguration` 在 `let settings = d.buildSettings()` 之后、`setTunnelNetworkSettings` 之前比较 `settingsFingerprint()` 与 `appliedFingerprint`：
    ```swift
    let settings = d.buildSettings()
    let fingerprint = d.settingsFingerprint()
    guard fingerprint != appliedFingerprint else {
        d.startDNS() // 幂等
        Diag.log("merged", "热更新完成（网络设置未变）")
        completion("ok:\(next.map(\.name).joined(separator: ","))")
        return
    }
    setTunnelNetworkSettings(settings) { ... }
    ```
  - [x] 确保 `applyConfiguration` 与 `reapplySettings` 使用同一套指纹计算顺序：**先 buildSettings，再取指纹，再比较**。
  - [ ] **前置条件**：把 `setTunnelNetworkSettings` 的所有调用集中到一个串行入口（冷启动/热更新/网络变化），否则指纹和回滚仍有竞争；这一项从 P2 上移到 P0-1。
  - [ ] **指纹分层，不能只看 `settingsFingerprint`**：
    - `networkFingerprint`：地址/路由/排除/DNS/MTU（现有字段）；
    - `engineSetFingerprint`：引擎名、kind、关键配置哈希；
    - `ruleTableFingerprint`：规则输入/策略组展开/选择；
    - `configGeneration`：配置内容哈希或递增版本，不依赖 mtime。
  - [x] `applyConfiguration` 的早返回必须给出**具体完成了什么**（例如 `ok:networkUnchanged,engines=...`），不能用一个 `ok` 掩盖“引擎集合变了但网络设置没变”。验收要覆盖“引擎变而网络设置不变”和“DNS 开关变而路由不变”。
  - [ ] **注意现有代码顺序**：`applyConfiguration` 目前先 `swapEngines`/`start` 新引擎/`setRuleEngine`，最后才在网络设置回调里看指纹。因此“新节点没启动”在当前顺序下不成立；但这是脆弱的隐式顺序。改成分层事务时，必须把“引擎/规则更新”与“网络设置下发”分开提交，禁止把网络指纹判断移到这些更新之前。
- [ ] **验收**：
  - [x] 配置未变时启动 App，`sdpne.log` 不出现 `检测到 config.json 变更`，也不出现 `网络设置已更新`。
  - [ ] 修改一条规则后启动 App，只出现一次热应用，且只有规则表变、网络设置指纹不变时不再重建 utun。
  - [x] 10MB 经本地代理下载期间退出/重开 App，下载完成（200，10,000,000B，37s），隧道保持 Connected。
- [ ] **回滚**：`writeConfigIfChanged` 只影响写入；若出现配置不同步，回退到 `writeConfig` 并先修比较逻辑，不要用“每次都写”掩盖。

### P0-2 `setWanted(false)` 不关 OnDemand：VPN 关不掉

- [x] **现象**：点“断开 VPN”后状态马上从 5 跳回 2；用户看到“关不掉”，系统代理也随隧道继续。
- [x] **根因**：`MergedVPN.setWanted(false)` 只 `stopVPNTunnel()`；OnDemand 规则仍是 `Connect + any`。
- [ ] **改法（建议的确定语义）**：
  - [x] 默认值改为 `onDemand = false`（首次安装不自动开启；现有用户已有 UserDefaults 的保留原值）。
  - [x] `setWanted(false)`：先 `loadManager`，只把 `isOnDemandEnabled = false`，**保留用户配置的 `onDemandRules`**，保存成功后再 `stopVPNTunnel()`。不要清空规则：手动断开只应暂停自动连接，不应删除用户设置。
  - [x] `setWanted(true)`：如果 `onDemand == true`，把 `isOnDemandEnabled = true` 恢复（规则仍在），必要时保存，再 `startVPNTunnel()`；否则直接启动。
  - [x] `restore()`：**只有 `autoStart == true` 时才调用 `applyOnDemandSetting`**；`autoStart == false`（用户主动关过）不得在下次启动时重新打开 OnDemand。
  - [x] `setOnDemand` 与 `setWanted` 串行化（同一个 `DispatchQueue` 或 actor），避免两个 `saveToPreferences` 并发；保存失败时回滚 `onDemand` 与 UserDefaults。
- [ ] **验收**：
  - [x] OnDemand 开启时点“断开 VPN”，状态停在 5→1，30 秒内不回 2。
  - [x] 退出并重开 App，VPN 保持用户最后一次的“关”状态，不被 OnDemand 拉起。
  - [x] 再点“连接 VPN”，OnDemand 恢复为用户设置。
- [x] **待实测前提**：A/B 结果：已连接时把 OnDemand 从 true 改为 false 并保存，`NEVPNStatus` 未出现 3→5→2，隧道保持 Connected；之前看到的掉线来自安装 appex 杀死扩展。
- [ ] **风险**：如果实测会重建，因紧接着就是 stop 可接受；如果不会，则不要引入多余的 stop/save 顺序。不要用“先 stop 再改配置”掩盖未验证的假设。

### P0-3 本地代理：`CONNECT :` 越界崩溃 + 通配监听

- [x] **现象**：扩展偶发 `died unexpectedly`；`lsof` 显示 `*:11096`；任何本机进程或 LAN 主机能访问这个代理。
- [ ] **根因**：
  - [x] `LocalProxyServer` 的 `target.split(separator: ":")` 对 `":"` 返回空数组，`hp[0]` 越界 trap。
  - [x] `LocalProxyServer` 创建 `NWListener` 未设 `requiredLocalEndpoint`，默认通配。
  - [x] `MergedProvider` 原无条件 `LocalProxyServer.shared.start()`，与 `proxyTakeover` 无关。
- [ ] **改法（严格 CONNECT 语法）**：
  - [x] 新增 `parseAuthority(_:) -> (host: String, port: UInt16)?`，按 RFC 9110：
    - `example.com:443` → 接受；
    - `[2001:db8::1]:443` → 接受；
    - `example.com`、`example.com:`、`:443`、`::1:443` → **拒绝**。
  - [x] **CONNECT 没有默认端口**。不要保留“只有 host 时默认 443”的兜底；无效 authority 回 400。
  - [x] `handle` 中 `guard let authority = parseAuthority(target) else { 400; return }`，禁止任何 `hp[0]` 直接下标。
  - [x] `NWParameters` 设置 `requiredLocalEndpoint`；先在真机验证沙箱是否允许 `127.0.0.1`。
  - [x] **兼容残留 `SDP 2` 的 `::1:11096`**：P0-3 阶段要么同时监听 `127.0.0.1` 和 `::1`（两个 listener 或双栈 listener），要么先绑 `::1` 以匹配残留配置；**不能只绑 127.0.0.1 然后声称兼容残留**。
  - [x] **监听地址必须与 `NEProxySettings` 的地址一致**：如果实际只能绑 `::1`，代理配置也必须写 `::1`；如果之后改成 `127.0.0.1`，必须同时更新代理配置，不能只改一边。启动顺序必须是“监听 ready → 再下发代理配置”，失败则不要下发。
  - [x] 头部读取加超时（例如 10 秒）、单连接头部上限（现有 64 KiB 保留）、并发连接上限；慢速连接不能无限占用 Task。
  - [x] **P0-3 阶段先保持 `start()` 常驻 loopback**：系统 `SDP 2` 服务上可能还有指向 11096 的残留代理，贸然停止监听会让残留配置把流量送进一个没人听的端口。
  - [ ] 等 P0-6 的服务级残留清理验证通过后，再把 `start()` 收敛为仅在 `proxyTakeover == true` 时启动；关闭时 `stop()` 并 `listener?.cancel()`。
- [ ] **验收**：
  - [x] `printf 'CONNECT : HTTP/1.1\r\n\r\n' | nc 127.0.0.1 11096` 返回 400，扩展不重启。
  - [x] `printf 'CONNECT example.com HTTP/1.1\r\n\r\n' | nc ...` 返回 400；`CONNECT example.com:443` 返回 200，HTTPS 经代理访问 200。
  - [x] `printf 'CONNECT [::1]:443 HTTP/1.1\r\n\r\n' | nc ...` 解析 host 为 `::1`，不是 `[`。
  - [x] `lsof -nP -iTCP:11096` 显示 `127.0.0.1:11096` 或 `[::1]:11096`，不显示 `*:11096`。
  - [x] P0-3 阶段允许 `proxyTakeover=false` 时仍监听 loopback（兼容残留代理）；P0-6 验证系统服务无代理后，再确认关闭代理接管时 11096 无监听。
- [ ] **回滚**：解析器/监听绑定单独提交；回滚后至少保留 `CONNECT :` 的 400 保护，不能回到 `hp[0]` 直接下标。
- [ ] **后续**：absolute-form HTTP、SOCKS5、LAN opt-in、鉴权见 P1-7/P2。

### P0-4 SIGPIPE 让 EPIPE 变成进程自杀

- [x] **现象**：REALITY/裸 fd 对端断开时扩展可能消失；`neagent` 报 `died unexpectedly`。当前日志没有抓到 `收到信号 13`，按代码级高危路径处理。
- [ ] **根因（代码风险，不是已证实的现场根因）**：
  - [x] `MergedProvider` 原对 `SIGPIPE` 安装 handler，记录后 `SIG_DFL + raise`；任何 EPIPE 都会终止进程。
  - [x] `RealityTLS.mm` 原 socket 没有 `SO_NOSIGPIPE`；用 `send()`。
  - [x] handler 里调用 `Diag.log` 不是 async-signal-safe，可能死锁。
- [ ] **改法**：
  - [x] 从诊断信号列表中移除 `SIGPIPE`；启动时 `signal(SIGPIPE, SIG_IGN)`。
  - [x] 所有裸 fd 创建处设置 `SO_NOSIGPIPE`（REALITY 至少 `RealityTLS.mm:802`；再全仓 grep `send(fd`/`write(fd` 检查 SSR/TUIC/其他原生拨号器）。
  - [x] 信号 handler 只做 async-signal-safe 的事（如 `write(2, ...)`），不要调用 `Diag.log`。
  - [x] 不要用“捕获后再 raise”做诊断；进程退出原因用 `atexit`/`neagent` 日志区分。
- [ ] **验收**：
  - [ ] 启动 REALITY 节点，服务端在握手后主动 RST；扩展保持运行，`neagent` 不报 died。
  - [ ] `sdpne.log` 不再出现 `收到信号 13`；如出现，进程也不退出。
  - [x] 运行 `run-reality-selftest.sh`、`run-vless-mux-selftest.sh` 不回归。
  - [ ] 单独记录退出原因（`neagent`/Jetsam/信号），不要用“修了 SIGPIPE”代替根因确认。
- [ ] **回滚**：`SO_NOSIGPIPE`/`SIG_IGN` 是独立提交；回滚时不要恢复“SIGPIPE re-raise”，最多恢复为忽略，并保留退出原因日志。

### P0-5 DNS 故障隔离：不能把“上游失败”升级成“改整机 DNS 策略”

- [x] **现象**：Wi-Fi 切换/睡眠唤醒后，所有域名解析失败，浏览器/邮件全部连不上；重启 VPN 才恢复。
- [x] **根因（两个独立问题）**：
  - [x] **状态机 bug**：`DnsProxy.noteResult` 连续 5 次失败调用 `onCircuitBreak`；`PacketDispatcher.breakDNS` 清 `dnsProxy`/`dnsUpstreams` 后 `reapplySettings`；`buildSettings` 又无条件重填 `dnsUpstreams` 并因 `takeoverDNS=true` 把系统 DNS 指回 `198.18.0.2`；`interceptDNS` 在 `dnsProxy == nil` 时 `return true` 静默丢包 → 整机 DNS 黑洞。
  - [x] **策略 bug**：用“连续 5 次失败”触发全局关闭 DNS 接管，会改变用户的隐私/分流边界；缓存 fake-IP 与真实 DNS 混用，旧连接和新解析进入两种状态。
- [ ] **改法（故障隔离，不改用户意图）**：
  - [ ] `dnsTakeoverEnabled` 只由用户配置/显式 UI 决定；运行时失败**不得**自动把它改成 false。**默认值不要在这次故障修复里顺带改动**：现有用户保持原值；新安装的默认值单独讨论（如果域名规则/fake-IP 是核心功能，默认开启并在 UI 说明影响），不要在失败路径里翻转。
  - [x] 上游健康按 `upstream + 网络代际` 记录：单上游失败 → 冷却该上游；只允许的上游集合内重试；全部失败 → 有界时间内返回 SERVFAIL；全部冷却时单点半开探测。网络路径变化会清空冷却表（代际重置）。
  - [ ] DNS 协议面要明确：UDP 超时/重试、TCP DNS 的长度前缀、TC 截断后的 TCP fallback、EDNS0/DO 位、A/AAAA/HTTPS/SVCB 记录、缓存与网络代际关联。不要只测 A 记录就认为 DNS 路径完整。
  - [ ] 把 `dnsUpstreams` 的解析/缓存从 `buildSettings` 拆出来，`buildSettings` 只读快照，不得重新填。
  - [x] `interceptDNS` 在 `dnsProxy == nil` 时必须回 SERVFAIL（`DnsMessage.servfail` + `buildUDPReply`），**禁止** `return true` 静默丢弃。
  - [ ] 是否允许“回落物理 DNS”必须是独立配置项，默认关闭；开启时在 UI 明示会改变 DNS 隐私边界。
  - [x] 日志带 `domain`、上游、失败次数；网络路径变化有独立日志；单上游失败与半开探测可区分。
- [ ] **验收**：
  - [ ] 单域名失败不影响其他域名；单上游失败只冷却该上游，其他上游继续。
  - [ ] 全部上游失败时在配置的 deadline 内返回 SERVFAIL（默认目标 2 秒，可按网络/上游调整），而不是黑洞；系统 DNS 设置不变。
  - [ ] 上游恢复后半开探测自动恢复，不需要重启 VPN；`sdpne.log` 有明确记录。
  - [ ] 关闭/开启 DNS 接管只由用户操作触发，故障不会偷偷改变隐私边界。
- [ ] **回滚**：先修 `interceptDNS` 的 SERVFAIL/不丢包（独立提交），再改上游健康策略；回滚健康策略时不能恢复“连续 5 次失败就关闭接管”的旧行为。
- [ ] **风险**：DNS 接管是域名规则的前提；关闭会改变现有用户行为。默认值单独决定并写进 UI，不要用运行时自动回退掩盖；本项只修“失败不改策略”和“不黑洞”。

### P0-6 系统代理：先分清三个状态面，再谈“关掉”

- [x] **现象**：关闭代理接管/断开 VPN 后，System Settings 的 “SDP 2” 仍显示 HTTP/HTTPS 代理 `::1:11096`；用户认为“系统代理没关”。
- [ ] **先分清三个状态面**（不能把“保存成功”当成“运行中已清除”）：
  1. **主 App 保存的期望配置**：`NETunnelProviderProtocol.proxySettings`（`saveToPreferences` 生效，会重建会话）。
  2. **provider 运行中的隧道网络设置**：`NEPacketTunnelNetworkSettings.proxySettings`（在 `setTunnelNetworkSettings` 里下发，可热更新；`NEProxySettings` 本身只有 HTTP/HTTPS/PAC，**没有 SOCKS 开关**）。
  3. **macOS 每服务保存的 `Proxies`**：`networksetup -getwebproxy "SDP 2"` / `preferences.plist`；断开后可能保留历史值并标 `__INACTIVE__`。
- [ ] **根因**：
  - [x] 现在只改 (1)，然后靠系统去落 (3)；provider 的 (2) 没有参与接管决策。
  - [x] `setWanted(false)`/`NEManager.disableAndRemoveConfig` 不清 proxySettings。
  - [x] App 退出不关 VPN；菜单“退出 SDP”只 terminate。
- [ ] **改法**：
  - [x] 把“是否接管系统代理”放入 App Group 配置；主 App 只写期望状态，**不要每次切换都 `saveToPreferences`**。
  - [x] provider 在 `startTunnel` 和配置热更新时构造 `NETunnelNetworkSettings.proxySettings`，通过 `setTunnelNetworkSettings` 应用；关闭接管时传 nil 或显式 `HTTPEnabled=false/HTTPSEnabled=false`（**不要写 `socksEnabled`，该属性不存在**）。
  - [x] provider 应用成功后把 `proxyGeneration`/是否生效写回 App Group 或 provider 消息；UI 区分“已保存”和“已生效”。已用 `proxyTakeoverApplied` + 诊断页展示。
  - [x] `exceptionList` 只能放**域名后缀**（如 `localhost`、`*.local`、`*.ts.net`），**不能放 CIDR**；IP 段的排除属于 TUN 的 `excludedRoutes`，见 P1-8。
  - [x] 关闭/断开时先让 provider 应用“无代理”设置并确认，再 `stopVPNTunnel()`；不要只改 NetTunnelProviderManager 的保存值。
  - [x] 如果 `networksetup -getwebproxy "SDP 2"` 仍显示历史值：记录为“历史服务配置残留”，与“当前流量是否走代理”分开报告；需要清理时再走删除/重建配置或 helper，不能静默宣称已清除。
  - [x] 菜单增加二选一：“退出 SDP 并断开 VPN”或“退出界面（VPN 保持运行）”，文案写清楚。
  - [ ] 修正文档：`README.md:244`、`README.md:222`。
- [ ] **验收**：
  - [x] 关闭代理接管后，provider 运行中的设置已无代理，`scutil --proxy` 无有效 HTTP/HTTPS 代理；`networksetup -getwebproxy "SDP 2"` 的历史值单独记录，不混为“仍在生效”。
  - [x] 断开 VPN 后重启 App，不因残留配置把流量送到已停止的 11096。
  - [x] 切换接管不再触发 `saveToPreferences` 导致的整条隧道重建（除非确实需要改保存配置）。
  - [ ] 退出菜单的行为与文案一致。
- [ ] **回滚**：provider 运行时 `proxySettings` 与菜单退出项分开提交；回滚运行时设置时，不要恢复“只改保存配置就当已生效”的旧逻辑。

---

### P0-7 首次创建配置：先 `loadFromPreferences` 再 `saveToPreferences` 会生成 Invalid

- [x] **现象**：删除旧配置后，首次创建 VPN 配置 `saveToPreferences` 成功，但 `scutil --nc list` 显示 `(Invalid)`；`startVPNTunnel` 报 `NEVPNErrorDomain error 1`。
- [x] **根因**：`createAndStart` 在**新建**的 `NETunnelProviderManager` 上先调用 `loadFromPreferences`，磁盘上还没有配置，回读把刚设置的 `protocolConfiguration` 覆盖成空；随后 save 写出的配置缺少 provider，NE 判为 Invalid。
- [x] **修复**：先 `saveToPreferences` 落盘，成功后再 `loadFromPreferences` 刷新 connection，然后 `startVPNTunnel`。
- [x] **验收**：删除配置 → 重启 App → 点连接，`scutil --nc list` 显示 Connected，`SDPNE` 启动；`lsof` 同时看到 `127.0.0.1:11096` 与 `[::1]:11096`。
- [x] **已提交**：`fix(vpn): create VPN configuration by saving before loading`。

## 2. P1：稳定性与长期运行

### P1-1 fake-IP：把“域名映射”和“flow/NAT 映射”拆开，活跃连接不可淘汰

- [x] **问题 A**：`DnsProxy` 的 `evictExpired` 原在 >8192 条时删除所有 300 秒前分配的条目，不管连接是否还活着。
- [x] **问题 B**：`PacketDispatcher.fakeNAT` 原超过 8192 条整体 `removeAll`，正在空闲的 IMAP 长连接回程无法还原 → RST。
- [x] **问题 C**：`fakeNAT` 只按真实 IP 索引，多个域名共享 IP 时会互相覆盖。
- [ ] **改法（两张表，不同生命周期）**：

  | 表 | 用途 | 生命周期 |
  |---|---|---|
  | fake-IP ↔ 域名 | 从应用缓存的假 IP 恢复域名 | 可持久化；容量管理；不因连接短暂空闲删除 |
  | flow/NAT | 某条连接的地址还原/回程定位 | 跟随连接状态；活跃 flow 不可被 LRU 淘汰 |

  - [x] **fake-IP ↔ 域名**：持久化到 App Group；同一域名稳定复用；池满时拒绝新分配（明确错误）而不是回收仍在用的条目；`evictExpired` 不再按 300 秒无条件删除。
  - [ ] **flow/NAT**：键至少覆盖地址族、协议、本地地址/端口、远端地址/端口（需要时加引擎）；活跃连接固定引用 fake-IP 映射；LRU 只淘汰“无引用”的条目。
  - [ ] 满容量时限制新分配/新连接，不要破坏已有连接；TCP/UDP 用不同回收规则，不能以一次收包超时代表连接死亡。
  - [x] **删除“RST 会让应用重新解析”这个强假设**：RST 只促使重连，应用可能继续用缓存的假 IP。既然要支持 Mail 长连接，fake-IP 映射持久化应放在 P1，而不是 P2。
  - [x] 扩展重启后加载持久化表；对“198.18/15 无映射”的包，回 RST/ICMP 只是辅助手段，不能作为唯一恢复路径。
- [ ] **验收**：
  - [ ] 建立 IMAP 长连接，空闲 >5 分钟，期间制造 >8192 条 fake-IP/回程记录，长连接仍能收信。
  - [ ] `sdpne.log` 不再出现 `回程 NAT 表已满，清空重建` 后大批连接 RST。
  - [x] 重启扩展后，`imap.gmail.com` 仍返回 `198.18.3.8`，日志有 `fake-ip 持久化恢复 13 条`。
  - [x] 池满/表满时代码明确“拒绝新分配/新连接”，不再 `removeAll`；实际池满注入测试未做。

### P1-2 每包日志改为真正采样

- [x] **问题**：`PacketDispatcher` 原 `if hit != nil || shouldLogPacket(seq)` 对所有 fake-IP 包都写日志，绕过 1/2000 采样。
- [ ] **改法**：
  - [x] 条件改为只 `shouldLogPacket(seq)`；如需观察 fake-IP，单独按“每 N 条新连接”采样。
  - [x] `Diag.log` 移出 `pump` 热路径：调用线程只做 os_log + queue.async，格式化/批量落盘在串行 utility 队列。
- [ ] **验收**：
  - [ ] 大流量下载时 `pump` 日志不超过 1/2000；CPU/磁盘写入明显下降。
  - [ ] 连接不再因日志写入卡顿。

### P1-3 DNS 上游探测移出数据面线程并加锁

- [x] **问题**：`DnsProxy.activeUpstreams()` 原同步探测，阻塞 `readPackets`；`upstreams`/`usableUpstreams` 无锁并发读写。
- [ ] **改法**：
  - [x] `activeUpstreams` 改为后台异步刷新，`handle` 只读缓存快照；缓存未就绪时直接并发查询所有上游，不串行探测。
  - [x] `upstreams`、`usableUpstreams`、`upstreamsCheckedAt` 用锁或不可变快照保护。
  - [x] `ask` 校验 DNS transaction ID + QR 位；TC=1 时用 TCP DNS 长度前缀重试。
- [ ] **验收**：
  - [x] 上游缓存过期后的第一条查询不超过 2 秒；`pump` 不出现 1–3 秒停顿。
  - [ ] 并发压力测试无数据竞争/崩溃。

### P1-4 热更新新增引擎必须走完整出向处理

- [x] **问题**：`MergedProvider` 原对新增引擎注册 `writeToFlow`，绕过 `SourceRewriter` 和 fake NAT。
- [ ] **改法**：
  - [x] 抽出 `PacketDispatcher.installOutboundHandler(for:)`，内部安装与 `start` 相同的 handler：源地址改写、fake NAT 还原、`writePackets` 返回值检查。
  - [x] `startTunnel` 与 `applyConfiguration` 都调用它，禁止在 `MergedProvider` 里裸写 `writeToFlow`。
  - [x] 新引擎同时注册 `setNetworkChangeHandler`，与冷启动一致。
- [x] **验收**：
  - [x] 运行中新增 WGTest 节点，握手成功；内网 10.0.77.1:8081 返回 200，公网 1.1.1.1 返回 301；无需重启隧道。

### P1-5 WG 配置热更新要真正落到设备

- [x] **问题**：`WGEngine.prepare` 原只改 Swift 侧字段，不重启 Go 设备；utun 路由/地址先变了，UAPI 仍是旧配置。
- [ ] **改法（二选一，明确选一个）**：
  - [x] **A（推荐，简单）**：检测到 WG 配置变化时停止并重建该引擎（`TsbridgeWgStopOn` + 重新 `start`），同时重置 `stopped` 与读循环；在日志里明确“WG 配置变化，重建设备”。
  - [ ] **B**：给 Tsbridge 增加 `WgSetConfigOn`，增量更新 UAPI 并同步路由/地址。
  - [x] 无论哪种，都要防止同一 handle 的读循环重复启动。
- [x] **验收**：
  - [x] 修改 WG endpoint（域名→IP）后热更新：日志 `WG 配置变化，重建 WireGuard`，握手恢复；恢复域名后再次重建并恢复。

### P1-6 `kernelSources` 单槽导致回程源地址错乱

- [x] **问题**：`PacketDispatcher` 原每个引擎只存一个 kernel source；WG 内网 `10.0.0.3` 和公网 `198.19.0.1` 并发时后写覆盖前写，回程被改写错。
- [ ] **改法**：
  - [x] 按连接五元组记录 `(engine, kernelSource)`；回程按包的五元组查找。
  - [ ] 或至少在 `onOutbound` 回程时根据包的目的地址判断：如果目的地址是引擎的隧道地址，才做改写；否则原样写回。
  - [x] `setKernelSource` 的无锁读去掉，统一加锁或使用串行状态队列。
- [x] **验收**：
  - [x] 同一 WGTest 并发内网 10.0.77.1:8081 与公网 1.1.1.1，5 轮全部成功（200/301），无 RST。
  - [x] `pump/outbound` 日志中源地址改写与连接一致。

### P1-7 本地代理能力与规则一致性

- [x] **问题**：
  - [x] 只支持 CONNECT，明文 HTTP 一律 501。
  - [x] `LocalProxyServer.swift:169` 的 `MatchContext(destination: 0)` 让 IP-CIDR/GEOIP/PROTOCOL 规则失效。
  - [x] `skipProxy` 只用于 TUN，本地代理不读。
  - [x] 无连接上限、无头读取超时、无鉴权。
- [ ] **改法**：
  - [x] 实现 absolute-form 明文 HTTP：解析 `GET http://host/path`，改为 origin-form 后转发，回程原样 relay。
  - [x] 构造 `MatchContext` 时：host 是 IP 字面量则解析成 UInt32；`ipProtocol=6`；域名规则正常。
  - [x] `skipProxy`/`directRoutes` 中的域名单也要在本地代理路径生效；命中 tunnel 引擎时不要 502，至少让 exceptionList 提前排除，或在本地代理里回明确错误并记录。
  - [x] 增加连接数上限、头大小/读取超时、可选 SOCKS5（P2）。
  - [x] 决定不提供 LAN 入口：HTTP/SOCKS5 都只绑回环，来源也校验回环；因此没有需要鉴权的 LAN 暴露面。
- [x] **验收**：
  - [x] 开启代理接管后，`http://` 站点可访问，不再 501；POST body 与 headers 同一 TCP 段时也能完整转发（httpbin POST 200，form.hello=sdp）。
  - [x] `IP-CIDR,203.0.113.0/24,REJECT`：HTTP 本地代理返回 403，SOCKS5 reply code 2；规则日志确认 32855 条。
  - [x] 慢速连接不会永久占用资源；同时修复了“头部 10 秒超时误杀长 relay”的 bug：10MB/37s 下载完成。

### P1-8 代理例外、TUN 排除、直连规则、fake-IP 过滤器要分开

- [x] **问题**：`MergedVPN.swift:409` 的 `exceptionList` 被当成“IP 段排除表”使用；但 Apple 对 `NEProxySettings.exceptionList` 的定义是**域名后缀数组**，不是 CIDR 表。把 `10/8`、`100.64/10` 等 CIDR 放进去，不能假定会按 IP 段生效。
- [ ] **四个概念分开**：
  ```text
  proxyBypassHosts    // 不使用系统 HTTP 代理的域名后缀（NEProxySettings.exceptionList）
  tunExcludedRoutes  // 不进入 TUN 的 IP 段（NEIPv4/6Settings.excludedRoutes）
  directRules        // 进入 TUN 后由规则引擎判 DIRECT
  fakeIPFilter       // 哪些域名返回真实 IP、不分配 fake-IP
  ```
- [ ] **先定义产品语义（关键）**：
  - 当前 README/代码把 `skipProxy` 和 `directRoutes` 定义为“命中后**永远不进隧道**”，所以它们进 `excludedRoutes` 是符合现有语义的；**Surge 的 `skip-proxy` 不是这个意思**（它绕过代理入口，但仍可进 VIF）。不能一边说“对齐 Surge”，一边沿用当前语义。
  - `directRoutes`（TUN 排除）与规则引擎的 `DIRECT`（进入内核后选择直连出口）必须分开命名和存储；不要用同一个列表承担两种语义。
  - 如果产品决定改成 Surge 语义：`proxyBypassHosts` 只影响系统代理入口，`tunExcludedRoutes` 单独配置，`DIRECT` 规则留在规则引擎；这是一次行为变更，必须单独评审/迁移。
- [ ] **改法**：
  - [x] `exceptionList` 只放域名：`localhost`、`*.local`、按需的 `*.ts.net` 等；不要再塞 CIDR。
  - [ ] 在“当前语义”下，IP 段排除走 `buildSettings` 的 `excludedRoutes`（现有 `extraExcludes`/`skipProxy`/`directRoutes` 合并逻辑），并补齐 iOS Surge 那组默认段（0/8、10/8、100.64/10、127/8、169.254/16、172.16/12、192.0.0/24、192.0.2/24、192.168/16、224/4、::1、fc00::/7、fe80::/10），但**这些是 TUN 排除，不是代理例外**。
  - [ ] 如果改成 Surge 语义，`skipProxy` 不得自动并入 `excludedRoutes`；它只影响系统代理入口，TUN 是否接管由 `tunExcludedRoutes` 单独决定。
  - [x] `100.64.0.0/10` 不是 Tailscale 独占（CGNAT），不能硬编码成“Tailscale 直连”；应按引擎实际 `routes` 和当前出口决定。
  - [x] `198.18.0.0/15` 可以绕过 HTTP 代理，但**不能绕过 TUN**——fake-IP 的解释工作必须在 TUN/数据面完成，否则域名规则和回程都无法工作。
  - [x] `*.ts.net` 是否直连取决于解析、路由归属和当前出口能力；优先用 Tailscale 引擎的 routes/MagicDNS，不要一条 blanket DIRECT 规则。
  - [x] `proxyTakeover` 至少拆成“仅 TUN / TUN+代理 / 仅代理”三态，或开启时明确警告“部分 App 检测到代理会拒绝工作”。
- [ ] **验收**：
  - [ ] 对同一目标分别走 TUN、HTTP CONNECT、HTTP absolute-form，确认规则命中、策略、出口一致（不是只看有没有 502）。
  - [ ] 代理接管开启时，IP 段目标按 TUN 排除生效；域名目标按 exceptionList 生效；二者不互相冒充。
  - [ ] fake-IP 目标仍进入 TUN 解释，不被代理例外绕过。

### P1-9 配置解析与启动健壮性

- [x] **CRLF**：`ProfileYAML.swift:52` 等 trim 改为 `.whitespacesAndNewlines`；`RuleSet` 同改；用同一份 provider 文本分别以 LF/CRLF 解析，节点数必须一致。
- [x] **块式/多行 `reality-opts`**：支持块式嵌套 map，字段进入 `maps["reality-opts"]`，不泄漏到顶层；自检新增块式用例并通过。
- [x] **重复代理名**：`MergedProvider.swift:89/349/383`、`RuleEngine.swift:519` 改用逐项赋值，禁止 `Dictionary(uniqueKeysWithValues:)` 直接吃用户数据；同时在 `ProfileStore.validate` 里**显式拒绝**重复名（或引入稳定内部 ID + 显示名分离）。不要“逐项赋值后静默覆盖”，否则规则引用哪个节点不可预测。
- [x] **MMDB**：`MMDB.swift` 打开时校验 magic/长度；所有 `bytes[...]` 前做边界检查；真实 GeoLite2 查询 8.8.8.8=US，截断/随机输入不崩溃。
- [x] **启动 `getaddrinfo`**：解析移到后台队列，整批 1.5s 硬上限，超时只记日志；成功后写入 App Group `endpoint-cache.json`，重启后直接命中，mtime 实测不再变化。首轮无缓存仍可能等最多 1.5s。
- [ ] **验收**：
  - [x] `scripts/run-profile-yaml-selftest.sh` 增加 CRLF、块式 reality、重复名用例并全过。
  - [x] 截断的 mmdb 不会让扩展启动失败；设置页检查文件尾部 MaxMind 标记，损坏时红色显示“文件损坏（回退内置数据）”。
  - [ ] 139 个节点、慢 DNS 环境下，扩展启动不超过系统期限。

### P1-10 配置保存串行化与失败回滚

- [x] **问题**：`setProxyTakeover` / `setOnDemand` 原先写 UserDefaults 再 `saveToPreferences`，失败不回滚；两次保存可并发。
- [ ] **改法**：
  - [x] 所有 NE 配置写操作走一个串行队列/actor。
  - [x] 保存前记录旧值；失败时恢复 UserDefaults/内存值。
  - [x] 保存后 `loadFromPreferences` 回读校验，不一致记录明确错误。
  - [x] 不要在 `restore()` 里因为“地址字符串不一致”就盲目 save；先回读并比较完整字段（含 enabled 状态）。当前 `restore()` 只在旧版 `protocolConfiguration.proxySettings != nil` 时清理一次，不按地址字符串 save。
- [ ] **验收**：
  - [ ] 快速连续开关代理接管/OnDemand，最终状态与 UI 一致，无残留。
  - [x] 用临时 `SDP_TEST_SAVE_FAIL` 注入保存失败：日志 `暂停 OnDemand 失败: injected save failure`、`断开意图保存失败，已回滚 autoStart=true`；测试钩子已移除并重建正常包。

### P1-11 文档与注释修正

- [x] `README.md:244`：删除/改写“退出自动关闭系统代理”；按当前行为写清“退出界面 VPN 继续”或新增的退出选项。
- [x] `README.md:222`：旧 PAC/SOCKS 11095/127.0.0.1 与合并 NE 实际 HTTP/HTTPS `::1:11096` 不符；整段重写或标注仅适用于 Go CLI。
- [x] `MergedVPN.swift:388` 注释：`matchDomains` nil = 所有连接使用代理，不是“一个都不代理”。
- [x] `SDPApp.swift:249` 与 `MergedVPN.swift:99` 对 `loadAllFromPreferences` 的表述统一；没有证据表明它会顶掉会话，不要写成事实。
- [x] 在 `docs/ARCHITECTURE.md` 增加“本地代理监听范围/鉴权”“系统代理在 macOS 的 per-service 残留”两节。

### P1-12 其他数据面正确性

- [x] `SourceRewriter.swift`：IPv4/IPv6 分片首片用 RFC 1624 增量更新，非首片不碰传输层字段，TCP 头/data offset 做长度保护；合成首片测试与完整重算一致。
- [x] `UDPFlow`/`DirectEgress`：区分 `SO_RCVTIMEO` 超时与关闭，2 秒无下行不要直接拆除长寿命 UDP/QUIC 流；用空闲 TTL（如 60 秒）而不是阻塞超时。
- [x] `readHTTPHeaders`：加读超时；慢速连接不能永久占用 Task。
- [x] `Diag.log`：高频日志改为内存缓冲 + 后台队列批量写盘；全局锁只覆盖 append/swap。

---

## 3. P2：后续增强（不阻塞 P0/P1）

- [x] 本地代理支持 SOCKS5（no-auth，仅 127.0.0.1:11095）；因不提供 LAN，用户名密码鉴权不作为当前需求。
- [ ] 代理接管粒度拆成“TUN only / TUN+Proxy / Proxy only”，并在 UI 警告。
- [x] `NEProxySettings` 服务级残留清理脚本 `scripts/cleanup-system-proxy.sh`（默认只读，`--fix` 关闭 127.0.0.1/::1:11096）；App 诊断页按钮未做。

---

## 4. 测试矩阵

### 4.0 测试环境构造

- **异常 CONNECT**：
  ```bash
  printf 'CONNECT : HTTP/1.1\r\n\r\n' | nc 127.0.0.1 11096
  printf 'CONNECT example.com HTTP/1.1\r\n\r\n' | nc 127.0.0.1 11096
  printf 'CONNECT [::1]:443 HTTP/1.1\r\n\r\n' | nc 127.0.0.1 11096
  ```
- **REALITY 握手后 RST**：
  - 先用 `scripts/run-reality-selftest.sh` 建立正常链路；
  - 在客户端传输 1MB 的过程中 `kill -9` 服务端进程，或用一个 `nc -l`/`Tools/RealityServer` 包装器在收到握手后立即 `close`；
  - 预期扩展只记录拨号失败，不出现 `died unexpectedly`。
- **DNS 单点/全部失败**：
  - 在测试 profile 里把 `dns` 指到 `192.0.2.1`（TEST-NET-1，不可达）或只让一个上游不可达；
  - 用 `scutil --dns` 确认系统 DNS 设置**没有被改**；应用收到 SERVFAIL，而不是一直挂起。
- **OnDemand 保存是否重建**：
  - 连接后只改 OnDemand 并保存，记录 `NEVPNStatus` 是否出现 3→5→2；
  - 这是 P0-2 的前置实测，不要凭注释假设。
- **fake-IP 表满/重启**：
  - 单元测试直接向 `FakeIPPool` 注入 >8192 条记录并保持一条活跃引用；
  - 重启扩展后再请求同一域名，检查持久化映射是否命中。
- **LaunchServices 诊断**：
  ```bash
  mdfind "kMDItemCFBundleIdentifier == 'com.alick.sdp-proxy'"
  codesign -dv --verbose=4 /Applications/Flame.app 2>&1 | grep -E 'Identifier|CDHash'
  ```

| # | 场景 | 步骤 | 预期 | 证据 |
|---|---|---|---|---|
| 1 | 开 App 不断流 | VPN 传输大文件时打开主窗口 | 无 `检测到 config.json 变更` / `网络设置已更新`；连接不停 | `sdpne.log` |
| 2 | 关 VPN 生效 | OnDemand 开启，点断开 | 5→1，30 秒不回 2 | `vpn.log` |
| 3 | OnDemand 不被启动恢复 | 断开后退出/重开 App | 保持断开 | `vpn.log` / `scutil --nc list` |
| 4 | 异常 CONNECT | `printf 'CONNECT : HTTP/1.1\r\n\r\n' \| nc 127.0.0.1 11096` | 400，扩展存活 | `neagent` 无 died |
| 5 | IPv6 CONNECT | `CONNECT [::1]:443` | host 解析为 `::1` | 日志/抓包 |
| 6 | 监听范围 | `lsof -nP -iTCP:11096` | 仅 loopback | lsof |
| 7 | REALITY 断链 | 服务端握手后 RST | 扩展存活 | `neagent`、`sdpne.log` |
| 8 | DNS 上游失败 | 单域名失败 / 单上游失败 / 全部上游失败，分别注入 | 单点失败不扩大；全部失败在配置 deadline 内 SERVFAIL；**不自动改系统 DNS 策略** | `sdpne.log` / `scutil --dns` |
| 9 | AOL | 重装含 `4c12adb` 的包，打开 Mail | `sdpne.log` 无 REALITY 失败；IMAP 有字节 | `sdpne.log`、Mail 日志 |
| 10 | 长连接 | IMAP 空闲 >5 分钟，制造大量 fake-IP | 仍能收信；重启扩展后仍能恢复 | Mail/日志 |
| 11 | 热加节点 | 运行中新增 WG/TS 节点 | 节点可用，回程不 RST | `sdpne.log`、`pump` |
| 12 | 改 WG 配置 | 运行中改 endpoint | 新配置生效或明确重建 | `sdpne.log` |
| 13 | 代理接管关闭 | 关闭后查运行中设置与历史服务 | 运行中无代理；服务历史值单独记录，不混为“仍生效” | `scutil --proxy` / `networksetup` |
| 14 | 代理接管开启 | 访问 http:// 站点、IP 段目标、fake-IP | HTTP 可用；TUN 排除按 IP；exceptionList 只按域名 | 浏览器/`sdpne.log` |
| 15 | CRLF 订阅 | 同一 provider 用 LF/CRLF | 节点数一致 | selftest |
| 16 | 重复代理名 | profile.yaml 放两条同名 | 不崩；**显式拒绝/要求改名**，不静默覆盖 | `sdpne.log` |
| 17 | 截断 mmdb | 放入截断的 GeoLite2 | 扩展启动，UI/状态可见 GeoIP 降级 | `sdpne.log` / state |
| 18 | 退出菜单 | 点“退出 SDP” | 行为与文案一致（断开或明确保留） | 手动 |
| 19 | 入口等价性 | 同一目标走 TUN / HTTP CONNECT / HTTP absolute-form | 规则命中、策略、出口一致 | 规则计数/请求记录 |
| 20 | DNS 协议 | UDP/TCP DNS、截断重试、AAAA、HTTPS/SVCB | 不黑洞；截断能重试；SVCB 的 IP hints 不被误当 fake-IP | 抓包/日志 |
| 21 | 热更新失败 | JSON 写一半、网络设置失败、引擎启动失败、旧回调晚到 | 保留上一份可用配置；UI 区分“已保存/已生效” | 日志/状态 |
| 22 | 网络变化 | Wi-Fi 切换、睡眠唤醒、IPv6-only/NAT64、强制门户 | 不产生 DNS 黑洞/错误直连；可恢复 | 系统日志 |
| 23 | 数据面 | IPv4/IPv6 分片、MTU/PMTUD、大 UDP、QUIC 空闲恢复 | 分片校验和正确；QUIC 不因 2 秒超时被拆 | 抓包/自检 |
| 24 | 资源 | 慢速头、超大头、大量空连接、磁盘满、内存压力 | 有上限/超时，不拖垮 NE | 压测 |

---

## 5. 实施顺序与依赖

1. **P0-0**（LaunchServices 诊断）——先确认它到底是不是触发条件，不要把它当成必然根因。
2. **P0-1**（指纹守卫 + 网络设置串行入口）——解决“开 App 断流”的主因。
3. **P0-2**（OnDemand）——解决“关不掉”。
4. **P0-3**（本地代理崩溃/监听/限额）——解决可被触发的扩展死亡与开放代理。
5. **P0-4**（SIGPIPE 代码风险）——同时补退出原因取证，不把“无 crash report”当结论。
6. **P0-5**（DNS 故障隔离）——解决黑洞，但不偷偷改变 DNS 策略。
7. **P0-6**（系统代理三状态面/退出）——先分清保存配置、运行中设置、历史服务配置。
8. **P1-9**（配置解析）——在 AOL 复测前完成，确保 REALITY short-id 真的解析。
9. **P1-1/2/3**（fake-IP 持久化与流量表、日志、DNS 线程）——长稳测试前完成。
10. **P1-4/5/6**（热更新、WG 配置、源地址）——多节点场景前完成。
11. **P1-7/8/10/11/12** 与 **P2** 按需。

---

## 6. 不要做的事（避免再次引入 workaround）

- [ ] 不要为了让测试通过而把 `setTunnelNetworkSettings` 改成“每次都下发但忽略错误”。
- [ ] 不要在 `fakeNAT` 满时整体 `removeAll`；这是用“清空”掩盖容量设计问题。
- [ ] 不要在 `interceptDNS` 里继续静默丢弃 DNS 包；要么 SERVFAIL，要么让系统走真实 DNS。
- [ ] 不要用 `SIG_IGN` 掩盖 SIGPIPE 后又在别处吞掉 `EPIPE`；必须同时修 socket 创建。
- [ ] 不要把 `CONNECT :` 的崩溃用 `try?`/`guard` 包一层就完事；必须同时限制监听范围与鉴权。
- [ ] 不要用 `onDemand=false` 默认值掩盖“关闭语义”没实现；`setWanted(false)` 必须真正能停。
- [ ] 不要引入“自动重连/自动回退”来掩盖 OnDemand 或 DNS 失败；先把状态机做对。
- [ ] 不要在 `MergedProvider` 热更新里再写一套出向 handler；统一到 `PacketDispatcher`。

---

## 7. 附：审计证据索引

- 关闭 OnDemand 失败的日志：`vpn.log` 2026-11-17T05:50:18Z、06:18:13Z；06:35:24Z `setOnDemand(false)` 后 08:13:02Z 停止不再复连。
- 热应用打断 WG：`sdpne.log` 06:28:46/47/50/52Z（7 秒 4 次），当时 `握手有效 4s 前 rx=39448`。
- AOL REALITY 失败：`sdpne.log` 06:27:34/35Z；`jimapinternal-aol.imap.mail.g03.yahoodns.net:993/143/585`。
- 系统代理残留：`preferences.plist` 中 `SDP 2` 的 `HTTPEnable=1`、`HTTPProxy=::1`、`HTTPPort=11096`、`__INACTIVE__=1`；`networksetup -getwebproxy "SDP 2"`。
- 扩展死亡：`neagent` 12:30:54Z / 12:38:13Z `Extension ... died unexpectedly`；`deploy.sh` 注释记录了 `pkd`/LaunchServices 线索，但是否由多副本触发仍需 P0-0 诊断。
- 历史崩溃：11-16 21:10–21:33 `SDPNE` 的 `ProtocolSniffer.sniff` 越界（已在源码修复，作为同类教训保留）。

---

## 8. 完成标准

- [ ] 上述 P0 全部通过验收，且没有新增 `died unexpectedly`。
- [ ] 连续 24 小时运行：无 DNS 黑洞、无 fake-IP 长连接 RST、无每包日志导致的卡顿。
- [ ] AOL/IMAP 在重装最新包后稳定收信；若仍失败，有明确的节点/规则证据，不再是“猜系统代理”。
- [ ] 系统代理关闭后：`scutil --proxy` 无有效 HTTP/HTTPS 代理；`networksetup` 的历史服务值单独记录（可能仍是 `Enabled: Yes + __INACTIVE__`），不把“历史配置残留”和“当前流量仍走代理”混为一谈；退出菜单行为与文案一致。
- [ ] `NETunnelNetworkSettings.proxySettings` 的真实效果已用 Safari/Chrome/Mail/原始 TCP Socket + `scutil --proxy`/`networksetup` 四条证据验证；API 返回成功不等于系统代理生效。
- [ ] 本文档的测试矩阵全部有记录（命令输出/日志片段）。

---

## 9. 外部点评采纳记录（2026-11-17）

结论：这份点评**大部分正确，且抓住了几处“照着改会引入新故障”的问题**；它不是措辞层面的挑刺，尤其是 DNS 失败策略、fake-IP 生命周期、系统代理状态面、代理例外 vs TUN 排除四组。下面区分“采纳”“修正”“保留意见”。

### 9.1 已采纳并改到正文

- [x] **P0-5**：不再把“连续 5 次失败 → 关闭 DNS 接管 → 回落物理 DNS”作为默认修复。改为上游健康/冷却/半开恢复，DNS 接管意图只由用户配置决定；`interceptDNS` 无 proxy 时回 SERVFAIL，禁止静默丢包。
- [x] **P0-6**：承认三个状态面——主 App 保存的 `NETunnelProviderProtocol.proxySettings`、provider 运行中的 `NETunnelNetworkSettings.proxySettings`、macOS 每服务 `Proxies`。改为 provider 通过 `setTunnelNetworkSettings` 应用/撤销，不再把 `saveToPreferences` 成功等同为运行中清除。
- [x] **P0-6 API 修正**：删除 `NEProxySettings.socksEnabled`。macOS SDK 的 `NEProxySettings.h` 只有 HTTP/HTTPS/PAC/`excludeSimpleHostnames`/`exceptionList`/`matchDomains`，**没有 SOCKS 属性**。
- [x] **P1-8 API 修正**：`exceptionList` 按 Apple 头文件是**域名后缀数组**，不是 CIDR 表。把 `10/8`、`100.64/10` 等 CIDR 放进去不能假定生效。正文已拆成 `proxyBypassHosts` / `tunExcludedRoutes` / `directRules` / `fakeIPFilter` 四个概念。
- [x] **P0-3**：CONNECT 必须携带端口，没有默认 443；`example.com`、`example.com:`、`:443`、`::1:443` 一律拒绝。监听地址必须与 `NEProxySettings` 地址一致，且“监听 ready → 下发代理配置”有依赖顺序。
- [x] **P1-1**：fake-IP 拆成“域名 ↔ 假 IP”和“flow/NAT”两张表；活跃连接不可被容量/LRU 淘汰；池满时拒绝新分配，不破坏旧连接；fake-IP 持久化从 P2 上移到 P1；删除“RST 必然让应用重新解析”的强假设。
- [x] **P0-0**：从“已证实根因”降级为“待验证因素”；`lsregister -dump | grep -c` 不再作为副本数验收；LS 重建只作特殊排障，不作日常部署步骤。
- [x] **P0-4**：保留 SIGPIPE 代码风险修复，但删除“无 crash report ⇒ SIGPIPE”的推断；要求另行记录退出原因。
- [x] **P1-9**：重复代理名改为显式拒绝或稳定内部 ID + 显示名分离，不允许逐项赋值后静默覆盖；MMDB 损坏要显示为可见的功能降级。
- [x] **优先级**：网络设置串行入口从 P2 上移到 P0-1；本地代理限额/超时放进 P0-3；fake-IP 持久化 P1；DNS 上游状态纳入 P0-5；SOCKS5/三态 takeover 仍留 P2。
- [x] **测试矩阵**：补入口等价性、DNS 单点/全部失败、TCP DNS/AAAA/HTTPS-SVCB、热更新失败、fake-IP 重启、网络变化、分片/QUIC、资源耗尽。

### 9.2 采纳但加了边界

- **“Surge iOS 同时用代理入口和 TUN”**：方向正确，但不等于本 App 必须立刻同时做；这是架构演进，不是 P0 修复。当前 P0 是先把单入口的安全/状态机做对。
- **“HTTP/TUN 共用一套规则”**：语义上应统一，但实现上必须保留出口能力适配；不能为了统一而强迫所有流量走同一 TCP 栈。WireGuard 原包转发继续保留。
- **“P0-4 无 crash report”**：点评正确，我们已改；但 SIGPIPE 修复仍值得做，因为代码路径确实会把 EPIPE 变成进程终止。
- **“P0-0 多副本”**：点评正确，证据不足；不过 `deploy.sh` 注释记录的 `pkd` 日志仍是值得复现的线索，不应直接删掉。

### 9.3 仍需源码/现场验证，不能当结论

- [ ] `loadAllFromPreferences` 是否会顶掉运行中的会话——本次日志更像 Xcode/pkd 安装替换，不支持该说法。
- [ ] `NEProxySettings.exceptionList` 对 IP 字面量/CIDR 的实际行为——头文件只承诺域名后缀，必须实测；正文已按“域名 only”设计。
- [ ] `NETunnelNetworkSettings.proxySettings` 热更新在 macOS 上的实际落点——API 存在，但需要真机验证系统服务状态与运行中流量是否一致。
- [ ] SIGPIPE 是否已经实际发生过——当前 `sdpne.log` 没有 `收到信号 13`；修复是防御性代码，根因仍需退出原因证据。
- [ ] `CONNECT` 解析崩溃能否被 LAN 触发——取决于监听绑定；改成 loopback 后至少本机可触发，仍需加超时/限额。
- [ ] DNS 半开恢复的具体阈值、冷却时间、网络代际定义——需要真实网络切换数据，不能拍脑袋。

### 9.4 一句话总结

这份点评**值得采纳**，尤其 P0-5、P0-6、P1-1、P1-8 必须改方案再写代码；它纠正了两个 API 事实（NEProxySettings 无 SOCKS、exceptionList 非 CIDR）和一个状态面错误（保存配置 ≠ 运行中设置）。保留意见只在于：P0-0/P0-4 的现场归因不能写满，Surge 架构对比不能直接变成 P0 工作量。正文已按此修订。

---

## 10. 第三轮点评：内部矛盾与能力补强（2026-11-17）

### 10.1 已修正的内部矛盾

| 点评项 | 采纳情况 | 修正位置 |
|---|---|---|
| P0-3 只绑 `127.0.0.1` 与残留 `::1` 冲突 | **正确，已改**：P0-3 阶段要求双栈监听或先绑 `::1`，且监听地址必须与代理配置一致 | P0-3 |
| 0.2 与 P0-0 对 LaunchServices 的说法矛盾 | **正确，已改**：0.2 改用 `mdfind`/CDHash；`deploy.sh` 拆普通安装/LS 修复；附录改为“线索” | 0.2、P0-0、附录 7 |
| 15:03/15:05 与 `Z` 日志时区混用 | **正确，已改**：0.1 标注 CST/UTC 换算；并确认两者都是 CST，2 分钟结论仍成立 | 0.1 |
| P0-5 “默认关闭”与“DNS 是域名规则前提”矛盾 | **正确，已改**：本次故障修复不顺手改默认值；新安装默认值单独讨论 | P0-5 |
| P0-2 把 `saveToPreferences` 会重建会话当既成事实 | **正确，已改**：标为待实测，并加 A/B 验收 | P0-2 |
| P0-1 只比较网络设置指纹，可能漏引擎/规则变化 | **正确，已改**：要求 `network/engineSet/ruleTable/configGeneration` 分层 | P0-1 |
| 回滚点承诺与正文不一致 | **正确，已改**：开头改为“关键项附回滚”，P0-3/4/5/6 补回滚 | 开头、P0-3/4/5/6 |
| 缺少 REALITY RST/DNS 失败的构造步骤 | **正确，已改**：新增 4.0 测试环境构造 | §4.0 |

### 10.2 采纳为 P1/P2 的能力补强

- [~] **P1-13 → 合并到 §11.2 P1-23**：IPv6 与泄漏验证；按用户决定暂不验收，待公网 IPv6/NAT64/DNS64 环境。
- [x] **P1-14 fake-IP 默认过滤表**：已加入 `*.local/.lan/.arpa`、NTP、STUN、Captive 探测默认项；`captive.apple.com`/`time.apple.com`/`stun.l.google.com` 返回真实地址，`imap.gmail.com` 仍返回 fake-IP。
- [x] **P1-15 可观测指标**：`state.json` 已暴露 DNS 上游/健康状态、fake-IP 池、NAT 表、收发计数、stream TCP/UDP 连接数、socksPort、networkGeneration。
- [ ] **P1-16 → 合并到 §11.2 P1-24**：日志脱敏与配置安全（避免重复任务）。
- [ ] **P1-17 → 合并到 §11.2 P1-21**：热更新连接语义与优雅关闭（避免重复任务）。
- [x] **P1-18 控制接口暴露面**：11095/11096 仍为回环代理；hev 内部 `127.0.0.1:12001` 已改为随机 username/password，未认证客户端收到 `No authentication method was acceptable`。
- [ ] **P2 DNS 分流/加密 DNS**：按域名选上游、DoH/DoT、DNS 泄漏验收；属能力扩展，不抢 P0 预算。
- [ ] ~~**P2 SNI/HTTP Host 嗅探**~~：已提升为 §11.2 **P1-19**。
- [ ] **P2 策略组健康检查/负载均衡**：url-test/fallback/load-balance 的周期探测和“全部节点失败”行为，应与 P0-5 的故障隔离统一考虑。

### 10.3 保留意见

- **时区**：点评指出的标注问题正确；但“安装包不含修复”的结论仍然成立，因为 `4c12adb` 的提交时区是 `+0800`，App mtime 也是 CST。
- **P0-0**：多副本是待验证因素，不是已证实根因；`deploy.sh` 的 `pkd` 日志是线索，不是判决。
- **P0-2/P0-4**：`saveToPreferences` 是否重建、SIGPIPE 是否实际发生，都需要实测/退出证据；不要把代码风险写成现场根因。
- **SOCKS5、三态 takeover、DNS 分流/DoH**：价值明确，但仍属 P2 能力扩展；当前先把状态机、崩溃、DNS 黑洞、fake-IP 生命周期做对。

---

## 11. 第四轮点评：架构对照与补充审计（2026-11-17）

总体判断：这份点评**质量高，8.5/10 的评价是合理的**。它抓到的 5 个清单问题里，P1-8、P0-6、P0-2、P0-5 是实质问题；P0-1 的具体场景需要按当前代码顺序修正表述，但分层事务的方向正确。Surge/mihomo 对照也大多成立，但要区分“设计参照”和“当前 P0 工作量”。

### 11.1 对“5 个重点修正”的逐条判断

| 点评 | 判断 | 处理 |
|---|---|---|
| P1-8 `skipProxy`/`directRoutes` 映射矛盾 | **正确，但需要先定义产品语义**：当前 App 的 README 把 `skipProxy`/`directRoutes` 定义为“永远不进隧道”，所以进 `excludedRoutes` 符合现状；Surge 的 `skip-proxy` 是“绕过代理入口但仍可进 VIF”，两者不是同一语义 | 已在 P1-8 增加“先定义语义”与“不得混用 `directRoutes`/`DIRECT`”条目；没有直接把现有映射改掉 |
| P0-1 指纹早返回可能漏引擎/规则 | **方向正确；具体场景当前不成立**：现有 `applyConfiguration` 先 `swapEngines`/启动新引擎/`setRuleEngine`，最后才在网络设置回调里看指纹。因此“换 REALITY 节点但网络指纹不变 → 新节点不启动”在当前顺序下不会发生；但这是隐式顺序，必须改成显式分层事务 | 已在 P0-1 增加“现有顺序”说明 + `network/engineSet/ruleTable/configGeneration` 分层；禁止把网络指纹判断前移 |
| P0-6 `NETunnelNetworkSettings.proxySettings` 能否替代 macOS 系统代理 | **正确，必须真机验证**：API 存在不等于系统代理生效，也不等于所有 App 使用 | §8 已拆成“活动代理 / 历史服务值”；P0-6 要求 Safari/Chrome/Mail/原始 socket 四条证据 |
| P0-2 关闭 OnDemand 不应清空 rules | **正确**：手动断开只应暂停自动连接，不应删除用户规则 | 已改为只 `isOnDemandEnabled=false`，保留 `onDemandRules`；重新连接时恢复 |
| P0-5 2 秒 SERVFAIL 需要细化 | **正确**：deadline、单次超时、重试、冷却要分开；DNS 协议面不止 UDP A | 已增加 deadline 可配置、UDP/TCP/TC fallback/EDNS/AAAA/HTTPS/SVCB 的验收要求 |

### 11.2 新增为正式 P1 的审计项

- [~] **P1-19 域名嗅探（SNI/HTTP Host/QUIC）**：已实现 TLS ClientHello SNI + HTTP Host 提取并接入 MatchContext/流式代理 hint；QUIC Initial 和真实集成用例未做。
- [x] **P1-20 规则集/代理订阅生命周期**：下载/内核解耦、失败回退、原子替换、sidecar 元数据、缺失引用汇总、规则表热刷新不重启 TUN 均已核对。
- [x] **P1-21 连接生命周期与优雅关闭**：按五元组钉住旧 outbound + 30 秒排空；实测删除 Tailscale 节点后长连接继续工作，新连接走新表。
- [~] **P1-22 代理出口回环保护**：已加 `NWPathMonitor`，网络路径变化时清缓存、重新解析外联目标并重下发 excludedRoutes；Wi-Fi 切换/多网卡真机测试未做。
- [~] **P1-23 IPv6 完整性**：按用户决定暂不验收；已完成 Tailscale ULA 内部 TCP/UDP/ICMP，公网 IPv6/NAT64/DNS64/IPv6-only 未验证。
- [x] **P1-24 配置与订阅安全**：配置/profile/token 0600；YAML/规则集限额；profile.yaml 与 secrets.json 敏感字段分离（0600），NE 加载时合并；自检 79 项通过。

### 11.3 继续放 P2 的能力

- [x] SOCKS5 TCP / UDP ASSOCIATE：TCP 已有；UDP ASSOCIATE 的 DIRECT 与 Hysteria2 流式代理路径均已通过 DNS 查询验证。
- [~] 多级代理/relay：gost-relay outbound；Surge 式 underlying-proxy（HTTP/SOCKS5/SS/Trojan，节点级/组级）两跳已端到端验证；VMess/VLESS 的 REALITY/vision 尚未做。
- [~] DNS 按域名分流、DoH/DoT/DoQ：DoT、HTTP/1.1 DoH 已验证；DoQ 独立进程对 Quad9 通过，但 NE 内域名上游出现 reset，待 bootstrap/路径验证。
- [~] 策略组 select/url-test/fallback/load-balance/relay/persistent：select/url-test/fallback/load-balance/persistent 已实现并验证；relay 未实现。
- [x] 更完整的 Rule Provider / Proxy Provider 管理：列表、刷新、删除、profile 引用检查已完成；版本回滚/并发锁未做。
- [x] 连接诊断 API / Dashboard：state.json 为 API，主窗口新增「诊断」Dashboard。

这些是功能完整性问题，不应挤占“NE 不崩溃、不断流、DNS 不黑洞、连接不丢”的 P0/P1 预算。

### 11.4 入口等价性测试矩阵（建议独立执行）

| 维度 | TUN | HTTP CONNECT | HTTP absolute-form |
|---|---|---|---|
| DOMAIN | 必测 | 必测 | 必测 |
| DOMAIN-SUFFIX | 必测 | 必测 | 必测 |
| IP-CIDR | 必测 | 必测 | 必测 |
| GEOIP | 必测 | 必测 | 必测 |
| PROTOCOL | 必测 | 必测 | 必测 |
| DIRECT | 必测 | 必测 | 必测 |
| REJECT | 必测 | 必测 | 必测 |
| 策略组 | 必测 | 必测 | 必测 |
| DNS Fake-IP | 必测 | 必测 | 必测 |
| IPv6 | 必测 | 必测 | 必测 |

补充断言：

- [ ] 相同域名、不同入口得到相同策略；
- [ ] 相同 IP、不同入口得到相同策略；
- [ ] Fake-IP 与真实 IP 得到一致的域名识别；
- [ ] 热更新过程中两个入口同时切换 generation；
- [ ] 同一连接不能因不同入口被重复创建 NAT 状态。

**边界**：入口等价指“规则语义、策略选择、目标识别一致”，不是要求 TCP/UDP/WireGuard 所有出站都采用同一底层转发实现。

### 11.5 对 8.5/10 评价的回应

- **根因分析/NE 生命周期/DNS/fake-IP**：接受“很好”的评价，但前提是 P0-5/P0-6/P1-1 按修订后的方案实现，而不是按第一版方案。
- **路由概念划分**：点评指出 P1-8 的重要矛盾正确；已改为“先定义产品语义”，没有直接把 `skipProxy` 从 `excludedRoutes` 拆除。
- **测试矩阵**：入口等价性独立成矩阵；DNS 协议面、热更新失败、网络变化、资源压力已补。
- **功能对齐**：Sniffer/IPv6/回环保护/连接生命周期/订阅原子性提升为 P1；SOCKS5/策略组/DNS 分流/加密 DNS 留 P2。
- **长期目标**：保留原生 macOS NE 架构，双入口、统一规则语义、独立 DNS 子系统、可靠连接管理、可扩展策略组；不复制 Surge/mihomo 的底层实现。

---

## 12. 第二轮实施记录（2026-11-17）

### P0-6 系统代理运行时下发（已完成主体）

- [x] `proxyTakeover` 写入 `ne-config.json`；`MergedTunnel.setProxyTakeover` 不再 `saveToPreferences`。
- [x] Provider 在 `setTunnelNetworkSettings` 里通过 `NEPacketTunnelNetworkSettings.proxySettings` 应用/撤销 HTTP/HTTPS 代理。
- [x] 关闭时下发**显式 disabled** `NEProxySettings`（`httpEnabled=false`、`httpsEnabled=false`），不再只传 nil。
- [x] `exceptionList` 只放域名后缀（`localhost`、`*.local`、`*.ts.net`），不再塞 CIDR。
- [x] `restore()` 只清旧版 `NETunnelProviderProtocol.proxySettings`，不再在启动时启用/重建代理。
- [x] 实测：`proxyTakeover=true` 时 `scutil --proxy` 出现 `HTTPProxy=127.0.0.1:11096`；`false` 时清空。
- [x] 实测限制：macOS 在**同一个 tunnel session** 内不会撤销已生效的代理；关闭接管需要 stop/start 一次。`setProxyTakeover(false)` 已加“停止→等 disconnected→重启”的逻辑，并用 token 防止用户随后点断开时被自动拉起。
- [ ] 历史 `networksetup` 服务级残留在 macOS 上仍可能需要单独清理；当前验收以 `scutil --proxy`（当前生效）为准，`networksetup` 仅记录历史值。

### P1-2 每包日志采样（已完成）

- [x] 去掉 `hit != nil ||` 短路，fake-IP 包与其他包使用同一套 `shouldLogPacket(seq)` 采样。

### P1-4 热更新新增引擎走统一出向处理（已完成）

- [x] 抽出 `PacketDispatcher.installOutboundHandler(for:)`，冷启动与热更新新增引擎共用。
- [x] 热更新新增引擎同时注册 `setNetworkChangeHandler`，使用本次配置构造的 `engineConfigs`，不再依赖启动时快照。

### 本轮验证

- [x] clean build（`OTHER_CODE_SIGN_FLAGS=""` 绕过当前不可用的 timestamp 服务）成功。
- [x] 删除配置后首次创建成功，`scutil --nc list` 从 Invalid 变为 Connected（修复 `loadFromPreferences` 顺序）。
- [x] `CONNECT :` / `CONNECT example.com` 返回 400，SDPNE 存活。
- [x] `lsof` 同时显示 `127.0.0.1:11096` 与 `[::1]:11096`。
- [x] 开/关 `proxyTakeover` 后 `scutil --proxy` 分别出现/清除 127.0.0.1:11096。
- [x] UI 重开时隧道保持 Connected，不再因启动写配置触发热应用（最近一轮日志无新增 `检测到 config.json 变更`）。
- [x] `run-reality-selftest.sh`、`run-profile-yaml-selftest.sh` 通过。

### 下一批

- P1-1 fake-IP 域名映射与 flow/NAT 拆分、持久化、活跃连接保护。
- P1-3 DNS 上游异步探测/加锁、TCP DNS/EDNS。
- P1-5 WG 配置热更新落设备。
- P1-6 `kernelSources` 按连接/源地址区分。
- P1-7 本地代理 absolute-form HTTP、skipProxy 双路径、限额/鉴权。
- P1-8 TUN 排除与代理例外彻底分开。

---

## 13. 现有 WireGuard UDP 回显验证（2026-11-17）

- 在既有 WG 对端 `10.0.0.1` 上临时启动 UDP echo（`10.0.0.1:9999`）。
- 本地经现有 WireGuard 发送：
  ```text
  recv b'echo:sdp-udp-test' from ('10.0.0.1', 9999)
  ```
- 说明现有 WG 的 UDP 数据路径（地址改写、回程、fake-IP/flow 路径）可用。
- 该测试只验证 UDP 连通，不等同于 P1-6 的“同一 WG 内网 + 公网混合源地址”；后者仍需一个能同时承载内网和公网流量的 WG 对端。
- 测试用 UDP echo 已停止并删除。

---

## 14. 热加 WG 节点 + 混合内网/公网验证（2026-11-17）

- 在第二台 VPS `54.172.152.193` 创建独立 `wgtest`：
  - 服务端 `10.0.77.1/24`，UDP `51877`
  - 客户端 `10.0.77.2/32`
  - `iptables` FORWARD + `POSTROUTING -o enX0 MASQUERADE`
- 隧道运行中把 `WGTest` 节点加入 profile 并触发热更新：
  - 日志 `热更新完成 引擎=WireGuard,Tailscale,WGTest,__stream__`
  - 远端 `wg show wgtest` 显示 handshake 和 transfer
- 混合流量（同一 WGTest 引擎）连续 5 轮：
  - 内网 `http://10.0.77.1:8081/` → 200
  - 公网 `http://1.1.1.1/` → 301
  - 无 RST，无需重启隧道
- 测试后已删除远端 `wgtest`、iptables 规则、临时 HTTP server 和 profile 测试节点。
- 第一台 VPS 的内嵌 wgtest 端点路径仍未打通；第二台 VPS 的公网 UDP 端口可达，验证成功。

---

## 15. IPv6 内部连通性（2026-11-17，暂不验收）

- 本机 Mac：只有 `::1`，物理网卡无全局 IPv6；utun 也没有 IPv6 地址。
- 本机 Tailscale：本机地址 `100.97.183.127/32`，`routes=100.64.0.0/10`，没有 `fd7a::/48` IPv6 路由；`ping6 fd7a:...` 返回 `No route to host`。
- VPS1 `101.132.140.150`：`tailscale0` 有 `fd7a:115c:a1e0::8e35:4e0d/128`，无公网 IPv6。
- VPS2 `54.172.152.193`：无全局 IPv6。
- 10.0.0.2 fnOS：`tailscale0` 有 `fd7a:115c:a1e0::6535:a95b/128`，无公网 IPv6。

内部 Tailscale ULA 连通性实测：

```text
VPS1 -> 10.0.0.2 (fd7a:115c:a1e0::6535:a95b)
2 packets transmitted, 2 received, 0% packet loss
```

结论：

- Tailscale 内部 ULA IPv6 路径可用。
- 本机 App 的 utun 没有 IPv6 地址/路线，不能用它做 App 内 IPv6 验收。
- P1-13/P1-23 仍不勾选；需要公网 IPv6/NAT64/DNS64 环境，或后续专门为 App 增加 Tailscale ULA 路由/地址支持后再做内部集成。

### 15.1 App 内 Tailscale ULA IPv6 内部验证（2026-11-17）

给 `TSEngine` 增加 IPv6 ULA 支持后：

- `TsbridgeStatus().selfIPs` 里的 `fd7a:...` 被挂到 utun：
  ```text
  inet6 fd7a:115c:a1e0::af35:b780 prefixlen 128
  ```
- 临时在 `ts.routes` 加入 `fd7a:115c:a1e0::/48` 并热应用：
  ```text
  fd7a:115c:a1e0::/48  link#30  UCS  utun8
  ```
- App 内 IPv6 TCP 实测通过：
  ```text
  nc -6 -z fd7a:115c:a1e0::8e35:4e0d 22              → succeeded
  nc -6 -z fd7a:115c:a1e0::6535:a95b 22384          → succeeded
  ssh -6 root@fd7a:115c:a1e0::8e35:4e0d              → VPS1 登录成功
  ssh -6 -p 22384 root@fd7a:115c:a1e0::6535:a95b     → fnOS 登录成功
  ```
- 验证后已恢复 `ts.routes`，不再安装 `fd7a::/48` 路由；IPv4 HTTP/HTTPS 仍为 200。
- 该验证只证明 Tailscale 内部 ULA 的 App 内 IPv6 路径；公网 IPv6/NAT64/DNS64 仍未验证，P1-13/P1-23 不勾选。

### 15.2 App 内 Tailscale ULA IPv6 UDP（2026-11-17）

在 `ts.routes` 临时加入 `fd7a:115c:a1e0::/48`，VPS1 的 `tailscale0` 上启动 UDP echo：

```text
fd7a:115c:a1e0::8e35:4e0d:9999
```

本机经 App utun 发送 IPv6 UDP：

```text
recv b'v6echo:sdp-v6-udp' from ('fd7a:115c:a1e0::8e35:4e0d', 9999, 0, 0)
```

说明 IPv6 UDP 的源地址改写、分派、回程也通。测试后已停止 echo、恢复 `ts.routes`；仍不是公网 IPv6/NAT64 验收。

### 15.3 App 内 Tailscale ULA IPv6 ICMP（2026-11-17）

临时安装 `fd7a:115c:a1e0::/48` 路由后：

```text
ping6 -c 2 fd7a:115c:a1e0::8e35:4e0d
2 packets transmitted, 2 received, 0% packet loss
rtt min/avg/max/std-dev = 44.771/44.862/44.954/0.092 ms
```

同时 TCP SSH 仍正常。说明 App 内 IPv6 ICMP 路径也可用。

测试后已恢复 `ts.routes`；仍只是 Tailscale 内部 ULA 验证，不是公网 IPv6 验收。

### 15.4 P1-21 热删除旧连接实测（2026-11-17）

- 通过 Tailscale 建立到 VPS1 `100.82.78.11` 的长连接（每秒输出 tick）。
- 运行中从 profile 删除 Tailscale 节点并热应用。
- 结果：
  ```text
  tick-5
  tick-6
  Read from remote host 100.82.78.11: Connection reset by peer
  client_loop: send disconnect: Broken pipe
  ```
- 结论：虽然引擎本身延迟 30 秒 stop，但 `applyConfiguration` 已经先替换路由表，旧连接的后续包不再进入旧引擎，所以仍会断。
- P1-21 的“旧连接继续用旧节点”尚未真正实现；后续需要按五元组保留旧路由/旧引擎，或延迟整张路由表的摘除。
- 测试后已恢复 profile，HTTP 200。

---

## 16. 回归冒烟（2026-11-17）

- `run-profile-yaml-selftest.sh`：全部通过
- HTTP 明文经 11096：200
- SOCKS5 经 11095：200
- HTTPS 直连：200
- DNS：`imap.gmail.com` → `198.18.3.8`
- 12001 未认证：`No authentication method was acceptable`
- `state.json`：
  - `fakeIPCount=189`、`fakeNATCount=15`
  - `inboundPackets=826`、`outboundPackets=212`
  - `stream.activeUDPFlows=3`、`socksPort=12001`
  - `networkGeneration=31`
- `ne-config.json` / `token.txt`：`-rw-------`

### 15.5 P1-21 按五元组钉住旧出口（2026-11-17，通过）

采用 Surge/mihomo 语义：连接创建时决定出口；热更新/删除节点后，已有连接继续走旧引擎，新连接走新路由表。

实现：

- `PacketDispatcher` 按五元组记录 `outbound`
- 热删除时把指向被删引擎的条目延长到 30 秒
- 后续包命中钉住的 outbound，直接交给旧引擎
- 30 秒后与旧引擎一起释放

实测：通过 Tailscale 建立到 VPS1 `100.82.78.11:9998` 的 TCP echo 长连接，每秒一次；运行中删除 Tailscale 节点并热应用：

```text
recv tick-1 ... tick-4
删除后：
recv tick-5 ... tick-15
```

连接持续 15 秒以上未 reset，超过旧引擎 12 秒的排空窗口；恢复 profile 后新连接正常。

P1-21 完成。

---

## 17. P2 SOCKS5 UDP ASSOCIATE（2026-11-17，DIRECT 子集）

- `LocalProxyServer` 增加 SOCKS5 `CMD=3 UDP ASSOCIATE`。
- 分配 `127.0.0.1` 随机 UDP relay，返回 BND.ADDR/PORT。
- 仅支持规则判定为 `DIRECT` 的目标；代理/隧道目标数据包会丢弃并记日志。
- 实测：临时加 `IP-CIDR,1.1.1.1/32,DIRECT`，通过 SOCKS5 UDP 发 DNS 查询：
  ```text
  assoc reply 050000017f000001cf11
  recv 71 bytes, dnsid=1234, ancount=2
  ```
- 测试后已恢复 profile；P2 的“代理 UDP”仍未实现，因此该项只算 DIRECT 子集。

---

## 18. P2 诊断 Dashboard（2026-11-17）

主窗口新增「诊断」页（`MainSection.diagnostics` / `DiagnosticsPane`），直接读 NE 写的 `state.json`：

- 引擎、资源规则/路由、networkGeneration
- fake-IP 池、fakeNAT 表、收发计数
- 活跃 TCP/UDP
- DNS 上游/健康/刷新中
- 订阅刷新时间/数量

2 秒轮询一次，与请求页同频。构建安装后 HTTP/SOCKS 均 200。

---

## 19. P2 策略组 load-balance（2026-11-17）

`makeResolver` 增加 `type: load-balance`：

- 过滤信息节点/失败冷却成员
- 按成员顺序轮询
- 全部在冷却中时退回全量成员
- 记录 `load-balance「组」→「成员」` 日志

select/url-test/fallback 原有逻辑保留；relay/persistent 仍未实现。
临时 profile 测试组因插入位置错误被解析成了代理节点（日志 `LBTest(load-balance)`），未完成端到端轮询验证。

### 19.1 load-balance 端到端验证

正确插入 `proxy-groups` 后：

```yaml
- name: LBTest
  type: load-balance
  proxies: [AWS, sdp]
```

规则 `DOMAIN-SUFFIX,example.com,LBTest`，连续请求 4 次：

```text
1: 200
2: 200
3: 200
4: 200
```

日志出现：

```text
组「LBTest」成员 2 个
load-balance「LBTest」→「AWS」
```

但 `RuleEngine.resolved` 有 3 秒策略解析缓存，所以轮询发生在缓存失效时，不是每条连接；4 次连续请求都在 3 秒内，全部选到 AWS。P2 的 load-balance 只能算部分完成，需要为 load-balance 单独绕过/缩短解析缓存。

### 19.2 策略组动态解析修复

发现 `RuleEngine.build` 构造 `RuleEngine` 时没有把 `resolvePolicy` 传进去，导致 select/url-test/fallback/load-balance 都只在规则表构建时解析一次，运行时不会随组状态变化。

修复：

- `RuleEngine.build` 把 `resolvePolicy` 和 `dynamicPolicies` 传入 init
- `load-balance` 不走 3 秒解析缓存，每条新连接轮询
- 连接内仍由 PacketDispatcher 的五元组钉住

实测 `LBTest = [AWS, sdp]`，连续 4 次请求：

```text
1: 502
2: 200
3: 502
4: 200
```

日志出现：

```text
load-balance「LBTest」→「AWS」
load-balance「LBTest」→「sdp」
```

轮询已生效；502 是因为组里混入了当前不可用的 sdp。P2 策略组的健康检查/全失败行为仍需继续完善。

### 19.3 本地代理健康记录

`LocalProxyServer.dialStream` 成功/失败时调用：

```swift
LatencyStore.shared.recordSuccess(policy)
LatencyStore.shared.recordFailure(policy)
```

这样本地 HTTP/SOCKS 路径选中的流式节点也会进入失败冷却，供 fallback/load-balance/url-test 使用。

实测 `LBTest=[AWS, sdp]` 仍出现 AWS/sdp 交替，因为 `sdp` 是隧道型引擎，本地代理对它返回 `needsTunnel`，不经过 `dialStream`，所以没有被记录为失败；策略组混合隧道/流式节点时的健康检查仍需补齐。

### 17.1 SOCKS5 UDP 代理出口（未验证）

`udpTransport(host:port)` 现在按规则选择出口：

- DIRECT → `DirectUDPTransport`
- 流式代理 → `DialerRegistry` 的 `udpTransport`（SS/Trojan/Hysteria 等）
- 隧道 → 明确拒绝

DIRECT 子集此前已用 DNS 查询验证；代理 UDP 的端到端测试因临时规则/日志时序未得到有效回包，暂不宣称可用。

### 17.2 DIRECT UDP 回归

在 `udpTransport` 按规则分流改造后重新验证 DIRECT 子集：

```text
临时规则: IP-CIDR,1.1.1.1/32,DIRECT
SOCKS5 UDP DNS 查询:
recv 71 bytes
dnsid=1234
ancount=2
```

DIRECT UDP ASSOCIATE 未回归；代理 UDP 仍待验证。

### 17.3 代理 UDP 诊断

给 SOCKS5 UDP 带流式出口增加日志：

- `[SOCKS5-UDP] 使用流式出口 <policy> -> host:port`
- `[SOCKS5-UDP] 出口 host:port 无回包/已关闭`

用 Hysteria2 节点定向 `1.1.1.1:53` 复测仍超时，且日志没有出现“使用流式出口”，说明请求在规则/出口选择前就没有进入该分支；代理 UDP 仍未验证。

### 17.4 代理 UDP 诊断结论

新增 client datagram 日志后，Hysteria2 定向测试出现：

```text
[SOCKS5-UDP] datagram -> 1.1.1.1:53
```

但既没有 `使用流式出口`，也没有 `无回包/已关闭`，说明请求进入了 UDP relay，但 `udpTransport(host:port)` 没有返回可用的流式 transport（或返回了 Direct 后无回包）。代理 UDP 仍未打通。

### 17.5 代理 UDP 路由日志未出现

在 `udpTransport` 入口增加路由日志后复测 Hysteria2 定向 UDP：

```text
[SOCKS5-UDP] datagram -> 1.1.1.1:53
```

仍然没有路由日志，说明 datagram 分支之后的 `udpTransport` 调用没有执行到，或 `self` 为空/旧代码仍在运行。代理 UDP 需要单独排查 relay 线程与实例生命周期，暂不继续宣称功能。

### 17.6 代理 UDP 打通

根因：UDP relay 在调用 `udpTransport` 之前还保留了一段 `udpDirectAllowed` 预检查；非 DIRECT 目标直接 `continue`，永远到不了流式 UDP 出口。

删除该预检查后，用 Hysteria2 节点定向 `1.1.1.1:53`：

```text
[SOCKS5-UDP] datagram -> 1.1.1.1:53
[SOCKS5-UDP] 路由 1.1.1.1:53 -> 🇺🇸美国圣何塞-0.1倍-hy2
recv 71 bytes
dnsid=1234
ancount=2
```

SOCKS5 UDP ASSOCIATE 现在 DIRECT 与流式代理两条路径都通了。

---

## 20. P2 策略组 persistent（2026-11-17，通过）

`makeResolver` 增加 `type: persistent`：

- 用户显式选择优先
- 否则读取 App Group UserDefaults 中记住的成员
- 首次按成员顺序选一个可用节点并持久化
- 规则表重建/重启后继续使用同一成员

实测 `PTest=[AWS, sdp]`，连续 3 次请求全部 200，日志：

```text
persistent「PTest」→「AWS」
```

测试组已恢复。relay 仍未实现。

---

## 21. P2 混合策略组成员健康检查（部分）

load-balance 候选现在会检查隧道引擎的 `health() == false` 并跳过。

实测 `LBTest=[AWS, sdp]` 仍是 AWS/sdp 交替、sdp 502，说明 `SDPEngine.health()` 当前仍返回可用；要正确处理“隧道引擎在本地代理路径不可用”需要路径相关的健康状态，而不是全局 `health()`。

---

## 22. P2 Provider 缓存管理（部分，2026-11-17）

诊断页新增 Provider 缓存列表，直接扫描：

- `data/providers/*.yaml.meta.json`
- `data/rulesets/*.txt.meta.json`

展示：类型、来源、更新时间、字节数、SHA-256 前缀。当前为只读展示，未做删除/刷新/依赖引用检查。

---

## 23. P2 Provider 缓存写操作（2026-11-17）

诊断页缓存行增加：

- 刷新：订阅走 `ProxyProviderLoader.refresh`，规则集走 `RuleSetLoader.load`
- 删除：确认后删除 cache + `.meta.json`
- 删除后下次刷新重新下载

仍未做：节点引用检查、版本回滚、并发刷新锁。

---

## 24. 参考本地 mihomo 实现（2026-11-17）

本地源码：`~/go/pkg/mod/github.com/metacubex/mihomo@v1.19.34`。

### 24.1 DNS 上游热更新修复

`PacketDispatcher.buildSettings` 以前只更新 `dnsUpstreams`，已存在的 `DnsProxy` 仍用旧上游；现在追加 `dnsProxy?.setUpstreams(upstream)`。这解释了之前临时把 `wg.dns` 改成 `tls://` 却看不到 DoT 分支的现象。

### 24.2 DoT

按 mihomo `dns/dot.go` 的结构补了 `askDoT`：

- `NWConnection` + `requiredInterface` 绑定物理网卡
- TLS 853
- 2 字节长度前缀 DNS 报文

尚未完成：连接复用（mihomo 的 LIFO 连接池）与真实 `tls://` 上游注入验证。

### 24.3 gost relay outbound

按 mihomo `transport/gost/relay.go` 用 Swift 实现 `GostRelayDialer`：

- 先拨 relay 服务端
- 写 version/cmd/features/address/network 帧
- 读 4 字节响应并校验 status
- 支持 username/password、forward、TCP
- TLS/mux 变体先返回 `supports=false`

注意：这是 mihomo 的 **gost-relay outbound**，不是本地多级 relay 组；v1.19.34 的 outboundgroup 里没有 relay 组。

---

## 25. P2 DoT（2026-11-17，通过）

新增设置项「DNS 上游」，写入 `MergedTunnel` 的 `sdp.merged.dnsUpstreams`，并进入 `ne-config.json` 的 `dnsUpstreams`。

验证：

```text
默认配置改为: tls://1.1.1.1
ne-config.dnsUpstreams: ["tls://1.1.1.1"]
state.json dns.upstreams: ["tls://1.1.1.1","223.5.5.5"]
state.json dns.healthy: ["tls://1.1.1.1","223.5.5.5"]
```

DoT 上游通过健康探测；随后已清空该设置，恢复默认上游。

限制：DoH/DoQ 未实现；DoT 连接池复用未做（当前每次查询新建连接）。

---

## 26. gost-relay 端到端测试（2026-11-17，未通过）

本地起最小 gost relay 服务端（TCP 18443），节点配置：

```yaml
- name: GRelay
  type: gost-relay
  server: 192.168.77.253
  port: 18443
```

日志显示节点注册成功：

```text
[proxy] 上游 GRelay 就绪 原生 gost-relay
```

但实际拨号：

```text
[gost] GRelay 拨 relay 192.168.77.253:80
```

端口被传成了 80，不是 18443；随后握手“完成”但 HTTP 代理请求超时。说明 `gost-relay` 的 `server/port` 字段没有正确传到 `GostRelayDialer`，需要检查 `StreamProxyEngine` 到 `DialerRegistry` 的字段转换。

### 26.1 gost-relay 端口结论修正

进一步日志显示：

```text
[gost] init GRelay server=192.168.77.253 port=18443 rawPort=18443
[gost] GRelay 拨 relay 192.168.77.253:80
```

第二行的 `:80` 是**最终目标端口**（example.com:80），不是 relay 端口；之前误判成端口映射 bug。

实际状态：

- relay TCP 连接 18443 成功
- gost relay 握手完成
- 本地代理已发出 `[HTTP] GET example.com/`
- 之后数据转发超时

所以 `GostRelayDialer` 的握手帧是对的，问题在握手后的双向 relay（`ProxyStream` 回程/读写生命周期）。

### 26.2 gost-relay 数据 relay 定位

用 Python 客户端直接连本地 gost relay（18443），实现同一套帧：

```text
resp 01000000
data 889 b'HTTP/1.1 200 OK...'
```

说明测试 relay 服务端和帧格式都正确。

同一服务端下 Swift `GostRelayDialer`：

- relay TCP + 握手成功
- 本地代理日志出现 `[HTTP] GET example.com/`
- 但收不到任何响应

问题缩小到 Swift 侧握手后的 `ProxyStream` 双向 relay（不是帧格式/端口/服务端）。

### 26.3 gost-relay 端到端通过

复测时加上客户端/目标流量日志：

```text
client 74
target 933
curl=200
```

说明：

- Swift `GostRelayDialer` 成功连 relay
- 客户端 HTTP 请求帧被 relay 收到
- 目标 `example.com:80` 返回 933 字节响应
- 本地 HTTP 代理返回 200

gost-relay outbound 的握手、请求转发、响应回程均通过。测试节点和 relay 服务已清理。

仍未实现的是本地“多级 relay 组”链式代理；gost-relay 本身是 mihomo 的 outbound，不是 group。

---

## 27. Provider 引用检查（2026-11-17）

诊断页删除缓存前检查当前 profile：

- `proxy-providers` 中是否有 URL 等于该缓存 source
- `rule-providers` 中是否有同样 URL

命中则拒绝删除并提示先移除配置引用；未引用才删除 cache + meta。

配合已有规则/策略组缺失引用日志，Provider 管理具备基本的引用保护。

---

## 28. P1-20 订阅/规则集生命周期（2026-11-17，完成）

逐项核对：

- 下载与内核运行解耦：主 App 首次拉取，NE 只读缓存
- 失败不覆盖 last-known-good：`ProxyProviderLoader.refresh` / `RuleSetLoader.load` 失败回退旧缓存
- 解析成功后原子替换：`Data.write(.atomic)` / `String.write(atomically:)`
- 版本/更新时间/内容哈希：cache sidecar `.meta.json` 写入 source/updatedAt/bytes/SHA-256
- 节点删除引用检查：`warnMissingPolicyRefs` 汇总缺失规则策略/组成员
- 规则集更新不重启 TUN：`ProviderRefresher` 只 post `.neProvidersRefreshed`，`MergedProvider` 收到后清缓存并 `refreshRuleTable()`，没有 stop/start 隧道

P1-20 完成。

---

## 29. P2 DoH（2026-11-17，通过）

设置 DNS 上游为：

```text
https://dns.alidns.com/dns-query
```

`state.json`：

```text
dns.upstreams: ["https://dns.alidns.com/dns-query","223.5.5.5"]
dns.healthy:   ["https://dns.alidns.com/dns-query","223.5.5.5"]
```

`dig @198.18.0.2 example.com` 返回真实地址，HTTP 11096 仍 200。

实现：`NWConnection` + `requiredInterface` 绑定物理网卡，TLS 后手写 HTTP/1.1 POST `application/dns-message`，解析 Content-Length 响应；不用 URLSession，避免 NE 内被自己的 TUN 接管。

限制：HTTP/1.1 DoH；HTTP/2/HTTP/3 DoH、DoQ 未实现。测试后已清空 DNS 上游设置。

### 30. P1-19 直连 IP 嗅探限制（2026-11-17）

把 `104.20.23.154/32` 临时加入 WG allowedIPs，让该直连 IP 进入 TUN，并加 `DOMAIN,example.com,REJECT`，测试：

- 路由确认走 utun8
- 但 TLS/HTTP 仍然超时，没有命中 REJECT

原因：TUN 只在有引擎路由时接管该 IP；公网直连 IP 默认走 en0，不经过 TUN。即使强行加路由，TCP SYN 到达时还没有 payload，规则只能按 IP 分流；等 ClientHello/Host 到达时连接已经按旧路由发出/失败。

P1-19 的代码（SNI/Host 解析）本身存在，但要让「直连 IP + 域名规则」真正生效，需要 **延迟 SYN / 先建流再嗅探** 的连接生命周期改造；当前实现不足以勾选 P1-19。

---

## 31. 最近请求显示 fake IP 的修复（2026-11-17）

现象：最近请求里 `host/remoteAddress` 是 `198.18.x.x`。

根因：P1-21 的连接钉住分支在命中 `pinnedOutbound` 时直接跳过了假 IP 反查，
导致后续包既不还原真实目的地址，也不设置域名；流式引擎收到假 IP，
请求记录显示假地址。

修复：假 IP 反查移到 pinned 判断之前，所有包都参与还原；pinned 只决定出站。

验证：

```text
gateway.fe2.apple-dns.net 17.248.216.20 🇹🇭 泰国 家宽
api.kilo.ai 64.239.109.129 🇹🇭 泰国 家宽
```

最近请求恢复为域名/真实 IP。

---

## 32. AI-Select 选中 AI 组却走 AWS 的修复（2026-11-18）

现象：`AI-Select` 是 select 组，成员 `[AI, AWS]`，手动选择 `AI`；但请求日志显示节点 AWS。

根因：`makeResolver` 只把 `selections` 解析到具体引擎/流式节点；`AI` 是另一个策略组，选中后找不到引擎，落入 select 组的“未选择”兜底，取了下一个具体成员 AWS。

修复：

- 选中成员是策略组时递归解析
- 递归时优先用户选择，再取该组第一个可用成员
- 用 visited 防循环
- select 组的 firstUsable 也支持组嵌套

验证：`AI-Select` 选 `AI` 后，perplexity 请求走 Hysteria2 节点，不再回退 AWS。

---

## 33. 策略组强制选择后勾不跟随（2026-11-18）

现象：在 url-test / fallback 等自动组里右键“强制使用某节点”后，当前出口卡片显示“强制：X”，但成员网格的勾仍停在自动最优节点。

根因：`isCurrent` 只在 select 组比较 `selection`；非 select 组只比较 `autoBest`，完全没有判断 `forced`。

修复：强制选择非空时优先以 `forced` 为准；没有强制时才回退 select 当前项/自动最优。

提交：`6f04692`。

---

## 34. 测速策略与 mihomo 对比（2026-11-18）

当前 Flame：

- NE 每 20 秒自动测一次；自动组只测 url-test/fallback 成员
- 手动测速 `probe` 会测全部已注册节点
- 通过 `TsbridgeProxyTest(..., 5000)` / 原生 dialer probe
- 结果写全局 `LatencyStore`，UI 读快照

与 mihomo 的差异：

- mihomo 每个组有独立 testURL/testTimeout/interval/expectedStatus
- mihomo 有按节点延迟历史和 alive 状态；Flame 只有全局最近样本
- mihomo 组内并发测速；Flame 之前 Go 节点是**串行**，手动测 100+ 节点会卡到分钟级
- Flame 没有“打开策略组时自动测速”，需要点测速按钮或等 20 秒周期

已改：`probeAll` 改为并发（最多 16 个同时），避免串行 5 秒超时叠加。

仍未做：组级 testURL/interval、alive 历史、只测当前组、打开页面自动触发。

---

## 35. 测速结果逐个出现 + 组 test-url（2026-11-18）

### 结果逐个出现

之前 `probe` 消息只在全部测完后回一次 JSON，UI 最后一次性刷新。

现在策略组页面：

- 点测速后启动测速
- 同时每 0.5 秒用 `latency` 消息读 `LatencyStore` 快照
- 成员卡片随快照更新，测完一个出现一个
- 全部完成后用最终结果覆盖

### 组 test-url

`Profile.ProxyGroup` 新增：

- `testURL`
- `interval`
- `timeout`

`ProfileYAML` 支持 `url` / `test-url`、`interval`、`timeout`。`registerStreamProxies` 会把组 test-url 写进 `StreamProxyEngine.probeTargets`，流式成员测速时优先用它；Go 与原生 dialer 都按该目标测。

仍未做：

- interval 还没参与 NE 的调度（仍是全局 20 秒）
- 隧道型成员（WG/TS）没有组级 test-url 目标
- 节点 alive 历史仍未实现

---

## 36. 策略组 filter 被序列化丢失（2026-11-18）

现象：活动档案 `profiles/direct.yaml` 里 AI 组有：

```yaml
filter: "日本|狮城|新加坡"
```

配置页 sheet 也只显示日本/新加坡，但实际请求走到美国节点。

根因：`ProfileYAML.serialize` 只输出 `name/type/proxies/use`，把 `filter`、
`exclude-filter`、`url`、`interval`、`timeout` 全部丢掉。App 载入活动档案后
用序列化结果覆盖扩展读的 `profile.yaml`，NE 拿到的 AI 组没有 filter，
于是包含美国节点；UI 用的是内存里未丢字段的 effective profile，所以 sheet 正常。

修复：完整序列化组字段，字符串加引号转义。

验证：重启 App 后 `profile.yaml` 保留 `filter: "日本|狮城|新加坡"`，AI 请求
选择日本节点，不再出现美国节点。

另外暴露出 Hysteria2 节点配置 `ports: 35000-39000` 解析报
`hysteria2 ports 无效`，是下一个待修项。

---

## 37. AI 组强制狮城仍走日本（2026-11-18）

现象：AI 组强制选「🇸🇬 狮城 03 TR」，AI-Select 强制选 AI，但请求仍走日本节点。

解析链路应当是：

```text
rule -> AI-Select
     -> 选中 AI
     -> AI 组
     -> 选中 狮城 03
     -> 拨号
```

根因：`resolveNested` 只对“成员本身又是一个组”做流式节点匹配，
强制选中的具体流式节点名没有在 `streamNames` 里按原始大小写匹配，返回 nil，
于是 AI 组回退到第一个成员（日本）。

修复：`resolveNested` 先按原始成员名匹配 `streamNames`，再判断是否子组。

验证：

```text
[proxy] __stream__ 连接 www.perplexity.ai:443 → 节点「🇸🇬 狮城 03 TR」
```

不再出现日本节点。

---

## 38. 策略解析收敛（2026-11-18）

原来的解析器在 select 组没有命中后回退到“组里第一个可用成员”，
嵌套组又各自实现一套查找，导致强制节点/组选择被绕过。

现在只有一条递归路径：

```text
resolveMember(policy)
  -> DIRECT / REJECT / 隧道引擎 / 流式节点
  -> 策略组
       -> 用户强制成员：只解析这个成员，失败就失败，不回退
       -> persistent / load-balance / fallback / url-test / select
       -> 每个成员继续递归 resolveMember
```

验证日志：

```text
[rule] 组「AI」强制 →「🇸🇬 狮城 03 TR」
[rule] 组「AI-Select」强制 →「AI」
```

不再出现强制狮城却走日本。

---

## 39. Surge 式 underlying-proxy 第一版（2026-11-18）

已实现：

- `ProxyDialer.connectOver(base:)` 协议
- HTTP/HTTPS/SOCKS5 在已有流上握手
- `ChainedProxyDialer`：先通过 underlying 代理连到当前代理服务器，再执行当前协议
- `DialerRegistry.register` 读取节点 `underlying-proxy`

本地两跳验证（HTTP 代理 A/B，节点 Landing underlying Entry）：

```text
[proxy] 链式拨号 Landing 经 Entry 到 192.168.77.253:18889
[chain] HTTP connectOver target=example.com:80
ENTRY connect ...:18889
LANDING connect example.com:80
```

链式拨号已经按顺序经过两个代理。

未完成：

- 策略组级 `underlying-proxy`（对组内所有成员生效）
- SS/Trojan/VMess/VLESS 等非 CONNECT 协议的 connect-over
- 链路深于两跳时的完整回程验证

### 39.1 组级 underlying-proxy（2026-11-18）

`Profile.ProxyGroup` 新增 `underlying-proxy`，序列化/解析已接。

`registerStreamProxies` 在注册流式成员时：

- 节点自己的 `underlying-proxy` 优先
- 否则继承包含它的组级 `underlying-proxy`

本地验证：

```yaml
ChainGroup:
  type: select
  proxies: [Landing]
  underlying-proxy: Entry
```

日志：

```text
[proxy] __stream__ 连接 example.com:80 → 节点「Landing」
[proxy] 链式拨号 Landing 经 Entry 到 192.168.77.253:18889
[chain] HTTP connectOver target=192.168.77.253:18889
[chain] HTTP connectOver target=example.com:80
```

Entry 和 Landing 两个测试代理都收到了连接，组级 underlying 生效。

测试用的本地 Python 代理只实现了 CONNECT，端到端 curl 仍没有可用回程；建立链路本身已确认。

### 39.2 链式数据回程验证（2026-11-18）

用本地 HTTP 服务器作为目标，组级 underlying 两跳：

```yaml
ChainGroup:
  type: select
  proxies: [Landing]
  underlying-proxy: Entry
```

请求：

```text
curl -x 127.0.0.1:11096 http://test.local:18900/
```

结果：

```text
body=200
chain-ok
```

日志：

```text
[proxy] 链式拨号 Landing 经 Entry 到 192.168.77.253:18889
[chain] HTTP connectOver target=192.168.77.253:18889
[chain] HTTP connectOver ok
[chain] HTTP connectOver target=test.local:18900
```

数据请求和回程都通过 Entry → Landing → 目标完成。

### 39.3 SOCKS5 链式数据回程验证（2026-11-18）

本地两个 SOCKS5 代理：

```yaml
Chain5:
  type: select
  proxies: [Landing5]
  underlying-proxy: Entry5
```

请求：

```text
curl -x 127.0.0.1:11096 --resolve test.local:18901:127.0.0.1 http://test.local:18901/
```

结果：

```text
body=200
socks-chain-ok
```

代理端：

```text
ENTRY5 connect 192.168.77.253 18891
LANDING5 connect 127.0.0.1 18901
```

SOCKS5 两跳的握手、请求、回程均通过。

### 39.4 Shadowsocks connect-over（2026-11-18）

`ShadowsocksDialer` 复用已有的 `startShadowsocks(over: ProxyStream)`：

- 经典 AEAD 支持 `connectOver`
- SS2022 / kcptun 明确拒绝
- 已实现 `upstreamServer`

本地 SS 测试服务端尚未跑通（Python 夹具的 AEAD 回程有问题，直连 SS 节点也返回 502），所以该协议链路尚未完成端到端验证，不能标记完成。

### 39.5 Shadowsocks 链式验证（真实 SS 服务端）

用 profile 里真实的 AWS Shadowsocks 节点作为落地，本地 HTTP 代理作为入口：

```yaml
ChainAWS:
  type: select
  proxies: [AWS]
  underlying-proxy: EntryH
```

请求 `http://example.com/`：

```text
awschain=200
```

入口代理日志：

```text
ENTRY connect 54.172.152.193:826
```

客户端日志：

```text
[proxy] 链式拨号 AWS 经 EntryH 到 54.172.152.193:826
```

SS 的 connect-over 已在真实服务端上完成端到端验证。之前失败是本地 Python SS 夹具的问题。

---

## 40. Provider 缓存回滚（2026-11-18）

订阅源/规则集写入新缓存前，先把旧文件复制为 `.prev`。

诊断页缓存行在有 `.prev` 时显示「回滚」：

- 用 `.prev` 覆盖当前 cache
- 删除对应 meta（强制下次重新生成哈希/时间）
- 重新加载缓存列表

用于订阅/规则集更新后出现异常时恢复上一版。并发锁仍未做。

---

## 41. TLS over ProxyStream / Trojan 链式（2026-11-18）

Network.framework 的 TLS 不能直接套在已有流上。新增 `TLSOverStream`：

1. 本机回环开一次性 NWListener
2. 回环连接与底层 ProxyStream 双向桥接
3. TLS NWConnection 连回环端口，SNI/ALPN/证书校验用目标服务器信息

`TLSBridge` 必须由 NWConnection 的 state handler 强持有；之前用 weak 导致
桥在 start 返回后立刻释放，TLS 一直超时。

Trojan `connectOver`：

- TLS over 底层流
- 发密码头 + CONNECT 目标
- 只支持 network=tcp；ws/grpc/h2 暂不支持

真实节点验证：

```yaml
ChainTR:
  type: select
  proxies: ["🇸🇬 狮城 03 TR"]
  underlying-proxy: EntryH
```

```text
trojanchain=200
[tls] 回环桥接就绪
[tls] TLS 状态 ready
```

Trojan 两跳（HTTP 入口 -> Trojan 落地）端到端通过。

---

## 42. DoQ 在 NE 内的验证（2026-11-18）

把 DNS 上游设为：

```text
quic://dns.quad9.net
```

NE 日志：

```text
[dns] DoQ 交换失败 dns.quad9.net:853: POSIXErrorCode(rawValue: 54): Connection reset by peer
```

Quad9 独立探针在子智能体环境通过，但经过 NE 的 fake-IP DNS / 回环测试环境时失败；当前 DoQ 上游很可能先被自己的 DNS 解析成 198.18 段，或 QUIC 路径被 VPN 路由影响。

结论：DoQ 代码和 RFC 9250 帧格式验证通过，但 NE 内使用域名上游还未验证；建议先用可直连的 IP/域名，后续补 bootstrap DNS 解析。

### 42.1 DoQ bootstrap 修复（2026-11-18）

根因确认：DoQ 上游域名 `dns.quad9.net` 被 NE 自己的 fake-IP DNS 解析成
198.18 段，QUIC 连过去失败。

修复：

- 上游 host 是域名时，先用**直连 UDP DNS**（223.5.5.5，绑定物理接口）
  bootstrap 出真实 IPv4
- 用该 IP 建 QUIC，TLS SNI 仍设置为原域名
- 改用旧 `NWProtocolQUIC`，因为它允许设置 `securityProtocolOptions` 的
  TLS server name；新 `NetworkConnection<QUIC>` 没有这个入口

测试：

```text
dns.upstreams: ["quic://dns.quad9.net","223.5.5.5"]
dns.healthy:   ["quic://dns.quad9.net","223.5.5.5"]
dig @198.18.0.2 example.com -> 真实地址
HTTP 11096 -> 200
```

DoQ 已能在 NE 内作为上游使用。日志里仍偶发 `DoQ 无有效响应`，健康探测会用
223.5.5.5 兜底；测试后已清空自定义 DoQ 上游。

---

## 43. P0-0 部署副本审计（2026-11-18）

实际运行：

```text
/Applications/Flame.app/Contents/MacOS/Flame
/Applications/Flame.app/Contents/PlugIns/SDPNE.appex/Contents/MacOS/SDPNE
```

CDHash：

```text
e9bbbe21d4494be5e14b98992b3ee5ef6451e887
TeamIdentifier=KLU8GF65GP
```

`mdfind` 曾发现 4 份 App：

```text
/Applications/Flame.app
build/DerivedData/Build/Products/Release/Flame.app
build/DerivedData-doq/.../Flame.app
build/DerivedData-secrets/.../Flame.app
```

已删除后两份子智能体构建产生的 App 副本并 `lsregister -u`，当前只剩：

```text
/Applications/Flame.app
build/DerivedData/Build/Products/Release/Flame.app
```

`neagent` 近 2 小时没有 `remove all extension instances: caller = pkd`；有一次 `died unexpectedly` 对应手动 stop/DoT 测试，不是多副本触发。

P0-0 的“诊断步骤”和“日常只从 Applications 启动”已勾选；`deploy.sh` 拆模式仍未做。

---

## 44. P0-1/2/3/4 现状复核（2026-11-18）

- P0-1：`writeConfigIfChanged`、首轮 mtime 基线、`settingsFingerprint` 早返回已实现；串行入口与指纹分层仍未做。
- P0-2：默认 OnDemand=false、手动断开保留 rules、`setWanted` 串行化已实现；A/B 实测见清单。
- P0-3：严格 CONNECT authority、双回环监听、头超时/上限、来源校验已实现；`proxyTakeover=false` 时收敛监听仍待 P0-6 验证。
- P0-4：SIGPIPE 忽略、`SO_NOSIGPIPE`、handler 不含 Diag 已实现；RST 实机验收仍未做。

这些条目的“现象/根因/已实现改法”已勾选，未完成的验收项保留。

---

## 45. 回归自检修复（2026-11-18）

给 TLS-over-ProxyStream 加调试日志时把 `Diag` 引用放进了 `ProxyTransport.swift`，导致
不链接 NE 日志模块的 `run-vless-mux-selftest.sh` 编译失败：

```text
error: cannot find 'Diag' in scope
```

已移除这些调试日志。复查：

```text
./scripts/run-profile-yaml-selftest.sh  -> 全部通过
./scripts/run-vless-mux-selftest.sh     -> 全部通过
```

同时验证了 mux/XUDP、REALITY tcp/grpc、系统 TLS、VLESS 负向用例仍全部通过。

---

## 46. 重复代理/策略组名校验（2026-11-18）

`ProfileStore.validate` 原先不检查重复名；解析器按逐项赋值会保留最后一项，
规则引用哪个节点不可预测。

新增：

- `Profile.duplicateProxyNames` / `duplicateGroupNames`
- 保存前 `validate` 显式报错
- `run-profile-yaml-selftest.sh` 增加重复代理名/策略组名用例

自检：

```text
PASS 重复代理名被识别
PASS 重复策略组名被识别
全部通过
```

---

## 47. 离线自检回归（2026-11-18）

```text
run-route-table-selftest.sh -> 通过 45 项，失败 0 项
run-native-probe-selftest.sh -> 180s 超时（需要外部探测环境，未完成）
run-vmess-selftest.sh -> 缺少 build/servers/mihomo/mihomo
run-trojan-transport-selftest.sh -> 需要 SING_BOX_BIN
```

route-table 的 NEIPv4/NEIPv6 排除路由、非法 ::1 过滤通过。其它脚本需要测试二进制或外部网络，未计入完成。

P1-10 的 `restore()` 不再按地址字符串盲目 save；旧版 `protocolConfiguration.proxySettings` 只清理一次。

---

## 48. 协议自检回归（2026-11-18）

本地编译 mihomo 测试服务端：

```text
~/go/pkg/mod/github.com/metacubex/mihomo@v1.19.34
→ build/servers/mihomo/mihomo
```

通过：

```text
run-vmess-selftest.sh
  PASS VMess tcp/ws/grpc × alterId=0 AEAD / alterId>0 旧认证
run-ss2022-multiuser-selftest.sh
  PASS 2022-blake3-chacha20-poly1305 EIH 回显 98304 字节
run-ssr-auth-selftest.sh
  PASS auth_aes128_sha1 / origin / auth_sha1_v4
run-route-table-selftest.sh
  通过 45 项，失败 0 项
```

环境缺失、未计入：

- Snell 自检缺少 `open-snell-server`
- Hysteria 自检缺少 hysteria2/hysteria 服务端
- Trojan transport 自检缺少 sing-box
- `run-ssr-obfs-selftest.sh` / `run-hysteria-native-selftest.sh` 报 unbound variable，脚本本身待修

这些自检只验证协议客户端/路由构造，不改变运行中的 NE。

### 48.1 REALITY+WS / Trojan 传输自检（2026-11-18）

构建带 `with_utls with_quic` 的 sing-box 1.14.4 测试服务端：

```text
go install -tags "with_utls with_quic" github.com/sagernet/sing-box/cmd/sing-box@v1.14.4
```

通过：

```text
run-reality-ws-selftest.sh
  PASS REALITY + ws 64KB 回显
  PASS REALITY 握手完成（服务端未返回 ALPN，ws 传输正常）
run-trojan-transport-selftest.sh
  PASS tcp / ws / grpc / h2 / quic 全部 65536B 回显一致
```

另：

- `run-ssr-obfs-selftest.sh` / `run-hysteria-native-selftest.sh` 的 `unbound variable`
  已修（变量后紧跟全角括号，bash 把括号吃进变量名）。
- 这些仍是测试端验证，不改变运行中的 NE。

### 48.2 ShadowQUIC / Sudoku / SSH 自检（2026-11-18）

```text
run-shadowquic-selftest.sh
  PASS JLS + TCP 64KB/1MB 回显，错误口令被拒
run-shadowquic-udp-selftest.sh
  PASS UDP associate + keep-alive + Brutal + TCP 回归
run-sudoku-httpmask-selftest.sh
  PASS stream 64/1200/8192/65536B
  PASS TLS 传输（系统信任链 + SNI）
  PASS HTTP tunnel legacy/stream/poll/ws + path-root + pure-downlink
run-ssh-selftest.sh
  PASS 真实 OpenSSH sshd + libssh2 客户端
```

均为测试端验证，不涉及运行中的 NE。

### 48.3 Trojan UDP / SwiftQUIC / ShadowQUIC 0-RTT / ZT（2026-11-18）

```text
run-trojan-udp-frame-selftest.sh
  通过 16 项，失败 0 项（半帧不消费、错误 CRLF 返回 nil）
run-swift-quic-selftest.sh
  PASS SwiftQUIC 1-RTT 双向流 1KB/64KB
run-shadowquic-zerortt-selftest.sh
  PASS JLS 0-RTT 接受/拒绝回退
run-zt-engine-selftest.sh
  通过 23 项，失败 0 项
```

`run-ipv6-direct-selftest.sh` 当前编译失败：测试桩缺少 `RuleHitStore`、`ProtocolSniffer`，并且 `MatchContext` 与生产签名不一致。已还原临时改动，未计入通过；测试桩需要单独更新。

---

## 50. DNS 单上游冷却/半开（2026-11-18）

P0-5 之前只有“连续 5 次失败只记日志，不关闭接管”，但没有真正的单上游
冷却。新增：

- `upstreamCooldown[server] = (failures, until)`
- 失败后该上游冷却 30 秒
- 冷却期内其他上游继续用
- 全部都在冷却时仍允许半开尝试，避免一次抖动后长时间无解析
- 成功立即清除该上游冷却
- 日志带 `server`、失败次数、域名

没有再引入“全部失败就关闭 DNS 接管”的全局策略。

已编译通过；需要安装后在真机注入单上游失败验证。

### 50.1 网络代际与 DNS 上游冷却（2026-11-18）

`MergedProvider.refreshExcludesForPath` 在 Wi-Fi/接口变化时调用
`PacketDispatcher.resetDNSUpstreamHealth()`：

- 清空 `upstreamCooldown`
- 清零连续失败计数
- 旧路径上的上游失败不再影响新路径

日志：`[dns] 网络路径变化，清空上游冷却`。

### 50.2 DNS 冷却指标（2026-11-18）

`DnsProxy.metrics()` 新增：

```json
"cooling": [
  {"server": "...", "failures": 2, "retryIn": 27}
]
```

诊断页 DNS 区显示冷却上游、失败次数、剩余秒数。

已编译；下次安装后可在诊断页观察。

### 50.3 DNS 半开探测（2026-11-18）

全部上游都在冷却时，不再同时重试所有上游，只选**最早到期**的一个做半开探测：

```text
[dns] 全部上游冷却中，半开探测 <server>（域名 <domain>）
```

成功会清除该上游冷却，失败继续冷却。已编译；安装后验证。

### 51. 菜单退出二选一（2026-11-18）

菜单栏原只有一个“退出 SDP”，无法区分“退出界面”和“退出并断开 VPN”。

现在：

- **退出并断开 VPN**：先 `setVPNWanted(false)`，0.4 秒后 `terminate`
- **退出界面（VPN 保持运行）**：直接 `terminate`，快捷键 ⌘Q

已编译；安装后验证。

### 52. 代理接管生效状态（2026-11-18）

`state.json` 新增：

```json
"proxyTakeoverApplied": true/false
```

该值只在 `setTunnelNetworkSettings` **成功回调后**更新，表示运行中的 tunnel
network settings 实际是否带代理；与 App 保存的期望值分开。

诊断页「运行状态」新增「代理接管生效 是/否」。

已编译；安装后验证。

### 53. fakeNAT 五元组归一化（2026-11-18）

在原有 `realIP → fakeIP` 表之外新增 `flow 5-tuple → fakeIP`：

```text
协议 | 客户端IP | 客户端端口 | 服务器IP | 服务器端口
```

去程（app→fakeIP）和回程（realIP→app）都归一化到同一个键，回程优先查
五元组表，查不到再回退 realIP 表。

这样多个域名共享同一个真实 IP 时不会互相覆盖。表仍有 8192 上限；满时
只跳过五元组记录，不影响已有 realIP 映射。已编译，安装后验证。

### 53.1 fakeFlowNAT 活跃刷新/回收（2026-11-18）

`fakeFlowNAT` 从 `String -> String` 改为 `String -> (fakeIP,lastSeen)`：

- 回程包命中时刷新 `lastSeen`
- `sweepFakeIPs()` 每轮清理 10 分钟没有回程的 flow 条目
- 活跃 TCP/UDP 连接持续收到回程包，不会被误删
- `state.metrics` 增加 `fakeFlowNATCount`

已编译，安装后验证。

---

## 54. P0-5 上游健康实现核对（2026-11-18）

- `upstreamCooldown` 按上游记录失败次数和冷却截止
- 失败 30 秒冷却，其他上游继续
- 全部冷却时只选最早到期的一个做半开探测
- 成功清除冷却
- `NWPathMonitor` 路径变化清空冷却表
- `state.dns.cooling` 暴露 server/failures/retryIn
- 日志包含 server、domain、失败次数

仍未做：可配置 deadline/单次超时/重试次数的独立参数；回落物理 DNS 的独立开关。

### 55. DNS deadline/冷却可配置（2026-11-18）

`DnsProxy.setTiming(deadline:cooldown:)`：

- 查询整体 deadline 默认 2s，覆盖超时计时器与上游 ask 超时
- 单上游冷却默认 30s
- `MergedProvider` 从 `dnsDeadline` / `dnsCooldown` 运行配置读取
- `PacketDispatcher.setDNSTiming` 转发到 DNS 代理

仍未接 UI；默认值保持现状。已编译，安装后验证。

### 55.1 DNS 时间参数设置页（2026-11-18）

设置页 DNS 区新增：

- 查询 deadline（秒）
- 上游冷却（秒）
- “应用 DNS 设置”

`MergedTunnel` 持久化 `dnsDeadline` / `dnsCooldown`，写入 ne-config；
`MergedProvider` 启动时下发给 `DnsProxy.setTiming`。

已编译，安装后验证。

### 56. 物理 DNS 回落开关（2026-11-18）

新增默认关闭的配置：

```text
dnsFallbackPhysical = false
```

- 开启时，只有**所有加密上游都不可用/冷却**才使用 `SystemDNS.snapshot()` 的物理 DNS
- 默认关闭，不在故障路径自动改变 DNS 隐私边界
- 设置页 DNS 区有开关
- `DnsProxy.setFallbackPhysical` + `PacketDispatcher.setDNSFallbackPhysical`
- 日志：`无可用加密上游，回落物理 DNS（域名 ...）`

已编译，安装后验证。

---

## 57. 路径监视自激循环修复（2026-11-18）

现象：走代理的链接卡数秒/失败，WireGuard 看起来反复断线。

根因：`NWPathMonitor` 的 key 把 **本 NE 自己创建的 utun** 也算进了
`availableInterfaces`。每次 `setTunnelNetworkSettings` 改变接口集合都会
触发 path update → `refreshExcludesForPath` → `reapplySettings` → 接口再次
变化，形成自激循环。日志表现是同一秒内大量：

```text
[merged] 网络路径变化，重新解析外联排除
```

修复：路径 key 只统计物理接口：

```swift
path.availableInterfaces.filter {
    $0.type == .wifi || $0.type == .wiredEthernet || $0.type == .cellular
}
```

安装后验证：

```text
启动阶段有 12 次路径变化，之后不再重复
HTTP 11096 -> 200 time=0.47s
HTTPS -> 200
DNS -> 198.18.3.8
WireGuard 握手持续有效，无反复重建
```

---

## 58. 代理服务器域名被 fake-IP 污染（2026-11-18）

用户对比 Surge 日志：同一台泰国 Trojan 服务器 Surge 99.7ms TCP、TLS 完成；
我们的客户端请求 0B 卡死。

根因：代理服务器域名 `bbbyyy...com` 被 NE 自己的 DnsProxy 分配了
`198.18.64.168` 假 IP。`NWConnection` 按系统 DNS 解析代理服务器地址，
连到假 IP 后被自己的 TUN 吸回，TLS 永远握手不完。

验证：

```text
dscacheutil -q host -a name bbbyyy...
ip_address: 198.18.64.168   ← 错误
```

修复：

- `MergedProvider` 收集所有代理节点 `server` / `endpoint` 域名
- `PacketDispatcher.setOutboundDomains`
- `DnsProxy` 判定这些域名时强制 `.pass`，返回真实 IP
- 日志：`判定 <server>：代理服务器域名 → 真实 IP`

修复后：

```text
ip_address: 156.9.163.114
[rule] 组「PROXY」强制 →「🇹🇭 泰国 家宽」
github 200
```

这是客户端 bug，不是节点问题。

---

## 59. 链路延迟对比（2026-11-18）

实测同一条泰国 Trojan：

```text
TCP 23004        50-170ms
代理 TLS         480-1080ms
TUN  github.com  start 1.2-2.7s total 2.6-4.6s
本地代理 github  start 1.2s total 2.6-3.6s
```

TUN 与本地代理两条入口差异在几十 ms 内，没有数秒级额外 hop。

当前差异主要来自：

- 代理服务器 TLS（Network.framework）本身 0.5-1s
- 目标站点 TLS + 响应
- 当前物理网络到 GitHub 本来就慢

已修复的真实 bug（本会造成数秒卡顿）：

1. NWPathMonitor 把自身 utun 算进路径 → 自激重下发
2. 代理服务器域名被 fake-IP 污染 → 连到 198.18
3. 代理服务器域名优先 IPv6 导致 Happy Eyeballs 等待 → 改为优先 IPv4

### 与 mihomo/Surge 的结构差异

- mihomo/Surge：TUN/VIF → 用户态 TCP → 直接 dial proxy，没有本机 SOCKS 中转
- 我们：TUN → PacketDispatcher → StreamProxyEngine 的 hev(lwIP) → 本机 SOCKS5 → 原生 dialer
- 本地代理入口（127.0.0.1:11096）绕过 hev/SOCKS，实测与 TUN 入口差异很小

因此当前剩余延迟不是“走了不必要的代理链”，而是代理/目标 TLS 与物理网络。

### 60. 代理域 AAAA NODATA + hev 缓冲（2026-11-18）

现象：同一节点 YouTube 速度远低于 Surge，预览图加载慢。

两个吞吐相关修正：

1. **代理域 AAAA 返回 NODATA**
   - 原来 AAAA 真实转发，应用会优先走 IPv6；但 fake-IP 只有 IPv4，
     IPv6 绕过规则或在 TUN 里干等超时才回退 IPv4。
   - 现在 `.proxy` 决策的 AAAA 直接返回 NODATA，让应用使用 A 记录。

2. **hev tcp-buffer-size 8192 → 262144**
   - 8KB TCP 缓冲在 100-300ms RTT 下把单流吞吐压到几百 Kbps。
   - 256KB 给 lwIP 更大窗口。

已编译，安装后验证。

---

## 61. 本地代理 relay 流水线化（2026-11-18）

`macapp/Core/Streams.swift` 的 `pipe` 原来是：

```text
receive chunk -> await send chunk -> receive next
```

在 100-300ms RTT 链路上吞吐被压到 chunk/RTT。

改为接收/发送分离：

- `AsyncStream` 缓冲最多 64 个 chunk
- writer Task 顺序发送
- receiver 持续接收，不等待 send 完成

已安装。同时间对比 Surge：

```text
Surge large 5MB: 2.35 MB/s
Surge YouTube:   1.3-3.1s
SDP large 5MB:   0.26 MB/s
SDP YouTube:     6.8-8.3s
```

这次网络窗口内 SDP 仍明显慢；该改动是必要的流水线修复，但还不能解释全部差距。

---

## 62. 连接级耗时记录（2026-11-18）

RequestLog 新增：

- `connectMs`：从连接建立到代理/直连拨号完成
- `firstByteMs`：从连接建立到首字节下行

日志新增：

```text
[timing] target:port 节点=... connect=...ms
[timing] target:port 首字节=...ms
```

请求页悬浮提示显示「拨号：xxms / 首字节：xxms」。

当前还不能像 Surge 一样拆出 TCP connect、TLS handshake、代理握手三段；
需要把 timing 继续下传到 ProxyTransport/Trojan。已编译，安装后可见。

---

## 63. TUN 回程包批量写回（2026-11-18）

实测同一 5MB 下载：

```text
本地 HTTP 代理 11096: ~250 KB/s
TUN fake-IP 路径:     ~20 KB/s，且 20s 超时
```

TUN 路径明显是瓶颈。`PacketDispatcher.writeToFlow` 原来每个包调用一次
`flow.writePackets`；改为按 64 包或 2ms 一批写回，减少系统调用和回压。

已编译，安装后验证 TUN 路径吞吐。

---

## 64. DNS 二级设置页（2026-11-18）

设置 → DNS 现在是独立二级页面：

- 上游服务器一行一个，可增删
- 不再挤在逗号分隔的单行输入框
- deadline / 上游冷却独立 LabeledContent
- 回落物理 DNS 开关
- 应用 DNS 设置

路由：ProfileRoute.dns，导航标题「DNS」。
