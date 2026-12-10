# 配置格式兼容清单

本项目的配置以 **Surge 分段语法**为自有格式（`[General]` / `[Proxy]` /
`[Proxy Group]` / `[Rule]` / `[MITM]` …）：它比 YAML 直观，Loon /
Quantumult / Shadowrocket 用户也熟。Surge `.conf` 与 Clash/mihomo YAML
导入后**转换**成这个格式，之后 App 只读写自有格式。

这份清单记录**每一项设置的处理状态**，用于回答三类问题：

- 导入外部配置时，哪些内容会丢？
- 某项设置现在能不能用？还是只是「存着但引擎不读」？
- 后面要补什么？

状态含义：

| 标记 | 含义 |
|---|---|
| ✅ 已实现 | 解析 → 模型 → 序列化 → 引擎生效，全链路可用 |
| 🟡 仅保存 | 解析、序列化都不丢，但引擎侧还没接，改了不生效 |
| ⬜ 未实现 | 模型里没有位置，导入时**会丢失** |
| ➖ 不适用 | 本项目的架构里没有对应概念 |

---

## 1. `[General]` 段

### 1.1 已全链路生效 ✅

| Surge 键 | 说明 |
|---|---|
| `dns-server` | 上游 DNS；`tls://` `https://` `quic://` 自动归入加密 DNS |
| `encrypted-dns-server` | 加密 DNS（DoH / DoT / DoQ） |
| `skip-proxy` | 代理绕过名单（macOS 下写入系统代理设置） |
| `http-listen` | 本地 HTTP 代理监听，支持 `[password@]addr[:port]` |
| `socks5-listen` | 本地 SOCKS5 监听 |
| `allow-wifi-access` | 局域网可访问代理服务 |
| `tun-excluded-routes` | 隧道绕过网段 |
| `proxy-test-url` / `internet-test-url` / `test-timeout` | 连通性测试 |
| `geoip-maxmind-url` | GeoIP 数据库来源 |
| `read-etc-hosts` | 读取 `/etc/hosts` |
| `exclude-simple-hostnames` | 无点主机名不走代理 |
| `udp-policy-not-supported-behaviour` | UDP 不支持时的行为 |
| `hijack-dns` | 劫持指定 DNS 查询 |
| `loglevel` | 日志级别（设置页「日志级别」可做本机覆盖；选「默认」时跟随此项） |
| `takeover-mode` / `compatibility-mode` | 接管模式（`full` / `proxyFirst` / `standard`）；未显式声明 `takeover-mode` 时兼容映射 Surge `compatibility-mode`（`0`/`3`/`5` → `full`，`1`/`2`/`4` → `proxyFirst`） |

### 1.2 仅保存，引擎未接 🟡

这些键**导入导出都不丢**，但改了不起作用。补它们需要改 NE 侧。

| Surge 键 | 语义 | 引擎要做什么 |
|---|---|---|
| `ipv6` | 查询 AAAA、启用完整 IPv6 | 拨号与 DNS 侧按开关决定是否发起 IPv6 |
| `ipv6-vif` | VIF 的 IPv6 模式（`disabled`/`auto`/`always`） | 隧道网络配置里设置 IPv6 地址 |
| `allow-hotspot-access` | 热点下也允许局域网访问 | 与 `allow-wifi-access` 同源判断 |
| `udp-priority` | 高负载时优先 UDP（游戏模式） | 包调度里的优先级 |
| `use-local-host-item-for-proxy` | 用本地 DNS 结果连目标 | 拨号时用本地解析的 IP |
| `always-real-ip` | 指定域名返回真实 IP 而非 fake-ip | fake-ip 池的旁路名单 |
| `wifi-assist` | Wi-Fi 差时用蜂窝 | 系统级网络切换，NE 内难以控制 |
| `all-hybrid` | Wi-Fi + 蜂窝同时用 | 同上 |
| `force-http-engine-hosts` | 强制按 HTTP 处理以便抓包/改写 | 协议嗅探的白名单 |
| `always-raw-tcp-hosts` | 跳过协议嗅探 | 协议嗅探的黑名单 |

### 1.3 未实现 ⬜

| Surge 键 | 说明 | 备注 |
|---|---|---|
| `http-api` / `http-api-tls` / `http-api-web-dashboard` | HTTP API 与 Web 面板 | 与本项目 P4 的外部控制面是两套东西，需要单独接 |
| `external-controller-access` | 外部控制器 `key@ip:port` | 同上 |
| `encrypted-dns-follow-outbound-mode` | 加密 DNS 是否跟随分流 | |
| `encrypted-dns-skip-cert-verification` | 跳过加密 DNS 证书校验 | |
| `allow-dns-svcb` | 允许 SVCB 记录查询 | |
| `disable-geoip-db-auto-update` | 关闭 GeoIP 自动更新 | 设置页已有开关，未与配置联动 |
| `tun-included-routes` | 额外的小路由 | |
| `icmp-forwarding` | 转发 ICMP | |
| `proxy-restricted-to-lan` / `gateway-restricted-to-lan` | 代理/网关仅限本网段 | |
| `proxy-test-udp` | UDP 测试参数 | |
| `always-raw-tcp-keywords` | 按关键词跳过嗅探 | |
| `block-quic` | 全局 QUIC 拦截 | 现在只有 MITM 的 `auto-quic-block` |
| `show-error-page` / `show-error-page-for-reject` | 错误页 | |
| `set-system-socks-proxy` | 同时设置系统 SOCKS 代理 | 待确认设置页是否已覆盖 |
| `subnet-exp-wifi-always-match` | 子网表达式匹配 | ➖ 本项目无子网设置 |

---

## 2. Clash / mihomo 顶层设置

Clash 的全局设置与 Surge 不是一一对应，导入时按下表映射。

### 2.1 已映射 ✅

| Clash 键 | 映射到 | 说明 |
|---|---|---|
| `port` / `mixed-port` | `general.httpListen` | `0.0.0.0:<port>` |
| `socks-port` | `general.socks5Listen` | 同上 |
| `allow-lan` | `general.allowWiFiAccess` | |
| `authentication` | `general.localProxyUser` / `localProxyPassword` | 只取第一条；Surge 侧只有密码位 |
| `proxies` | `[Proxy]` | |
| `proxy-groups` | `[Proxy Group]` | |
| `rules` | `[Rule]` | |
| `proxy-providers` | 组上的 `policy-path` | 见 §3 |
| `rule-providers` | `RULE-SET` 行里的 URL | 见 §3 |
| `sub-rules` | `[Sub-Rule <名>]` | |

### 2.2 未映射 ⬜

| Clash 键 | 说明 | 备注 |
|---|---|---|
| `dns.*` | fake-ip 模式、`fake-ip-range`、`fake-ip-filter`、`nameserver-policy` | 内部机制都有（fake-ip 池、分流 DNS），但配置入口只有 `dns-server` / `hijack-dns`，其余没有映射 |
| `tun.*` | `stack` / `mtu` / `device` / `auto-route` | 由 NE 与设置页管，不应由配置覆盖；`tun.exclude interface` 可映射到 `tun-excluded-routes` |
| `mode` | `Rule` / `Global` / `Direct` | 设置页有出站模式，未与配置联动 |
| `ipv6` | 同 Surge `ipv6` | 未映射 |
| `external-controller` / `secret` | 外部控制接口 | 与本项目 P4 实现的选择需确认 |
| `lgbm-*` | LightGBM 模型（mihomo 专有） | ➖ 无对应概念 |
| `profile.*` | 配置存储相关 | ➖ 由 App 自己管 |

---

## 3. 扩展（Addon）的合并语义

扩展是一份完整配置，叠在主配置之上（`addons/<id>.add`）。合并规则按内容
类型分三种，不要混为一谈。

### 3.1 按名字替换 / 追加

适用于**节点、策略组、proxy-providers、rule-providers、sub-rules**。

| 情况 | 结果 |
|---|---|
| 扩展里的名字在主配置里**有** | 整条**替换** |
| 扩展里的名字在主配置里**没有** | **追加** |

名字是唯一的身份（规则引用、组引用都按名字解析），所以同名只能有一个来源，
扩展优先。

**策略组是同名整组替换，不是成员合并。** 扩展里写

```
[Proxy Group]
HOME = select, 香港, 日本
```

得到的是「完整的 HOME 只含香港和日本」，主配置里 HOME 原有的成员**不会
保留**。想保留原成员，得把它们也写进扩展。

### 3.2 规则：追加 + 整行去重

规则没有名字，无法按名字替换，因此：

- 扩展的规则**整体排在最前面**。规则按顺序匹配，排前面即先生效。
- 主配置里与扩展**完全相同**的行去掉，其余接在后面。
- **同名不同策略的两条会同时存在**：

  ```
  # 主配置
  DOMAIN-SUFFIX,google.com,DIRECT
  # 扩展
  DOMAIN-SUFFIX,google.com,PROXY
  ```

  合并后两条都在，扩展那条在前、先生效。这是刻意的：规则表是用户能看见、
  能改的，替用户删掉主配置里那条会让「我的配置怎么少了东西」说不清。

### 3.3 Tailscale 的运行期选项

Tailscale 节点上的这几项**改完即时生效，不需要重新登录**——它们走的是
`local.Client.EditPrefs`（`ipn.MaskedPrefs`），官方客户端改设备名也是这条路。

| 配置字段 | 掩码 | 说明 |
|---|---|---|
| `hostname` | `HostnameSet` | 向控制面注册的设备名 |
| `accept-routes` | `RouteAllSet` | 接受子网路由 |
| `accept-dns` | `CorpDNSSet` | 使用 Tailscale DNS |
| `exit-node` | `ExitNodeIPSet` / `AutoExitNodeSet` | 使用别人的出口节点（从 tailnet 里选） |
| `advertise-exit-node` | `AdvertiseRoutesSet` | 本机作为出口节点（广告 0.0.0.0/0 与 ::/0） |
| `exit-node-allow-lan-access` | `ExitNodeAllowLANAccessSet` | 出口节点允许局域网 |

`MaskedPrefs` 里还有一批（`ShieldsUp` / `AdvertiseRoutes` / `RunSSH` /
`AdvertiseTags`…），那是**本机对外提供什么**的服务端行为，配置文件不表达，
桥接层也不暴露。

改动路径：App 保存节点 → `TSManager.applyHostnameLive` → NE 引擎 `prefs`
消息 → `tsbridge.DeviceConfigurePrefs` → `EditPrefs`。

**出口节点是两个相反的方向，别混：**

| 方向 | 字段 | 说明 |
|---|---|---|
| 使用别人的出口 | `exit-node` | 界面是从 tailnet 现有出口节点里**选**（下拉），不是手填。官方客户端的「Exit Nodes」菜单就是这个，只要 tailnet 里有可用出口就会自动出现 |
| 本机作为出口 | `advertise-exit-node` | 打开后广告 `0.0.0.0/0` + `::/0`，**还要去管理后台**该设备 → Edit route settings 勾选「Use as exit node」批准，其它设备才选得到本机 |

### 3.4 目前不参与合并 ⬜

| 段 | 状态 |
|---|---|
| `[General]` | 不合并，扩展里写了不生效 |
| `[MITM]` | 同上 |
| `[Host]` | 同上 |
| `[URL Rewrite]` / `[Header Rewrite]` | 同上 |

这些段在模型里只有一份，没有「按字段覆盖」的表示方式。要做需要先定义
「字段级覆盖」的语义（是整段替换，还是逐键覆盖），属于后续工作。

### 3.5 扩展的启用状态

- 关掉的扩展不参与合并，文件保留。
- 多个扩展按索引顺序依次叠加：后面的能覆盖前面的同名条目。

---

## 4. 订阅与规则集

| 项 | 状态 | 说明 |
|---|---|---|
| Surge `policy-path=` | ✅ | 组上挂订阅源，解析为 `proxyProviders` |
| Surge `include-other-group` | ✅ | 组引用其他组，保留引用关系，运行时展开 |
| Clash `proxy-providers` | ✅ | 转换时按「每源一个子组 + 主组 `include-other-group`」展开 |
| Clash `rule-providers` | ✅ | 转换时把 `RULE-SET,<名>` 换成 `RULE-SET,<URL>` |
| `#!SUBSCRIBED-CONFIG` | ✅ | 订阅标记：地址、`interval`、`strict`；导入时兼容 Surge 的 `#!MANAGED-CONFIG` |
| `strict` 的实际行为 | ⬜ | 目前只保存与往返，**尚未**实现「到期未成功更新则拒绝旧配置」 |

---

## 5. 其他段

| 段 | 状态 | 说明 |
|---|---|---|
| `[Proxy]` | ✅ | 各协议字段映射见 `NativeProxyTypes` |
| `[WireGuard <名>]` | ✅ | 参数齐全时拆段；无参数（值在 `ne-config.json`）只写一行引用，不生成空段 |
| `[Proxy Group]` | ✅ | 组类型、`filter`、`exclude-filter`、`url`、`interval`、`timeout`、`tolerance`、`policy-priority`、`prefer-asn`、`underlying-proxy`、`dialer-proxy` |
| `[Rule]` | ✅ | 含 `FINAL`/`MATCH`、`RULE-SET`、`AND/OR/NOT`；`FINAL` 的策略与后续参数（如 `dns-failed`）保留 |
| `[Sub-Rule <名>]` | ✅ | 无损往返 |
| `[Host]` | ✅ | |
| `[MITM]` | ✅ | `enable`、`h2`、`skip-server-cert-verify`、`auto-quic-block`、`hostname`、`hostname-disabled`、`tcp-connection`、`ca-passphrase`、`ca-p12` |
| `[URL Rewrite]` | ✅ | |
| `[Header Rewrite]` | ✅ | 解析、序列化均支持；动作与头名之后的整段算值 |
| `[Ponte]` | ⬜ | Surge 的 `client-proxy-name` 标记，模型无对应字段，导入时整段丢失 |

---

## 6. 已知的转换行为

导入外部配置时，App 会先展示**对比预览**（左原文、右转换结果），并列出会丢失的内容。判定只做到**段级**：整段消失会报出来，段内字段级差异不猜——猜错的提示比不提示更糟。

几点确定的行为：

- 导入只存转换后的文本，不保留原文副本；原文件仍在原位置，需要可重新导入。
- `[Ponte]` 这类整段丢失会在预览里列出。
- Clash 的 `lgbm-*`、`profile.*` 属于对方架构专有，静默忽略，不进丢失列表。
- 列表型字段（`always-real-ip`、`force-http-engine-hosts` 等）按逗号合并、去重。

---

## 7. 自检覆盖

`scripts/run-profile-surge-selftest.sh`（当前 61 项全过）覆盖：

- Surge 解析、序列化往返无损（节点、组、规则、`[General]`、`[MITM]`、`[Host]`）
- Clash YAML 自动探测与解析
- Header Rewrite、MITM 证书、`include-other-group`、`FINAL` 参数的保真回归
- `SUBSCRIBED-CONFIG` 的解析、往返、旧标记兼容与归一
- Clash 的订阅源 / 规则集展开、监听设置映射
- `[General]` 新增字段的往返

**补新字段时，先在这里加断言再改代码**：这些丢失都是实测发现的，不写断言下次还会退回去。
