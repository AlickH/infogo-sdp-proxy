# 参考 mihomo 实现的原则

> 姊妹文档：[ANYWHERE-REFERENCE.md](ANYWHERE-REFERENCE.md)（纯 Swift 实现，GPLv3，可读实现与取舍，不可抄代码/表达）。
> 两者都是「参考实现」而非依赖：mihomo 用来查协议/分流语义，Anywhere 用来查隧道与 MITM 的工程取舍。

## 源码位置

本机已拉取 mihomo 源码：

```text
~/go/pkg/mod/github.com/metacubex/mihomo@v1.19.34
```

遇到协议/分流/拨号/DNS 相关瓶颈时，先读这份源码，不要凭记忆猜实现。

常用文件：

```text
dns/dot.go                          DoT
dns/doh.go                          DoH
dns/dialer.go, tunnel/dns_dialer.go DNS 出站拨号
component/dialer/                   接口绑定、DialContext
component/proxydialer/              通过代理再拨号
adapter/outbound/gost_relay.go      gost relay outbound
transport/gost/relay.go             gost relay 帧格式
adapter/outboundgroup/fallback.go   有序 fallback 与 alive 判定
adapter/outboundgroup/urltest.go    url-test
adapter/outboundgroup/loadbalance.go load-balance
```

## 落地原则

1. **先读源码确认协议和边界条件**：帧格式、状态码、长度前缀、超时、连接复用、接口绑定方式。
2. **依赖小且协议清晰时，用 Swift 复刻**：
   - 只依赖 Foundation / Network / Darwin / 已有内部组件
   - 没有引入大型第三方库（QUIC 栈、完整 mihomo core、gost 全家桶）
   - 能在当前工程内直接测试
   典型例子：`GostRelayDialer`（按 `transport/gost/relay.go` 的帧格式实现）。
3. **依赖大或语义复杂时，不硬复刻**：
   - 需要 QUIC/HTTP3 全家桶、mihomo core、gost 完整栈、第三方 C/C++ 库
   - 复刻成本明显大于收益
   这种情况下记录“未实现/依赖外部模块”，不要用不完整实现冒充可用。
4. **实现后必须验证**：
   - 至少编译 + 当前主链路回归
   - 有真实服务端时做端到端；没有就明确写“未验证”，不能勾选完成
5. **文档同步**：
   - 新增协议/拨号器要更新本文件或 `ARCHITECTURE.md`
   - 未验证的限制写进 `REMEDIATION-CHECKLIST`

## 已按此原则落地的实现

- `GostRelayDialer`：按 `transport/gost/relay.go` 的 version/cmd/features/address/network 帧实现；TLS/mux 变体因复杂度先不接。
- DoT：按 `dns/dot.go` 的 TCP 853 + 长度前缀结构实现；连接池复用尚未做。
- DNS 上游热更新：修复 `buildSettings` 不同步已有 `DnsProxy` 的问题。

## 明确不复刻的部分

- mihomo core / adapter 全集
- QUIC / HTTP3 完整栈
- gost 全量协议与 mux
- 多级 relay 组：mihomo v1.19.34 的 outboundgroup 本身没有 relay 组，只有 gost-relay outbound

这些部分需要单独设计或引入依赖，不能在“参考实现”名义下用半成品代替。

## 当前验证状态（2026-11-17）

- `GostRelayDialer`：已编译并注册为 `gost-relay`；没有真实 gost relay 服务端，未做端到端验证。
- DoT：`askDoT` 已实现，`buildSettings` 也补了 `setUpstreams` 同步；临时把 `wg.dns` 改成 `tls://1.1.1.1` 时日志能看到上游变更，但主 App 的配置同步会覆盖手工改的 `ne-config`，因此还没在 UI 可控配置下验证。
- 要继续验证 DoT，需要在 App 里增加 DNS 上游配置入口，或让 NE 的配置不覆盖用户手写的 `wg.dns`。
