# 浏览器指纹（uTLS）状态

> 2026-11-23。Chrome 120 已完整支持；Firefox 120 的 ClientHello 构造器
> 已落地，但**尚未接到 dialer/测试**，不能当已支持。

## 已支持

- **Chrome 120**：`RealityTLS.mm` 的通用 `chromeProfile`，GREASE cipher/
  扩展、ALPS、compress_certificate、ECH GREASE、BoringSSL padding；
  与 uTLS 参考逐字段/JA3/逐字节对比 + 真实 Trojan/VLESS/AnyTLS E2E
  （`scripts/run-client-fingerprint-selftest.sh`）。

## 组件阶段

- **Firefox 120**（uTLS `HelloFirefox_120`）：
  - `build_firefox_client_hello`：17 个 cipher、无 GREASE、P256 第二
    key share、delegated_credentials、record_size_limit、ECH GREASE；
    扩展顺序按 uTLS 规格。
  - `RealityTLSStream` 的 `init(host:port:sni:alpn:skipVerify:profile:)`
    支持 `chrome` / `firefox-120`；旧 initializer 行为不变（仍走 Chrome）。
  - **已接线**：Trojan / VLESS / AnyTLS 的普通 TLS 链路接受
    `client-fingerprint: firefox-120`（REALITY 不能叠加，仍用 Chrome）。
  - **已验证**：
    - 与 uTLS `HelloFirefox_120` 的逐字段对比：cipher 列表、扩展顺序、
      13 个确定性扩展内容、key_share 组/长度、ECH GREASE 结构、JA3、
      无 GREASE——全部一致；随机字段归一化后**逐字节一致**
      （`Tools/firefox_fingerprint_compare.py`）；
    - 真实 mihomo TLS 1.3 inbound 的 Trojan/VLESS E2E（tcp/ws，
      64/1200/8192/65536B）全 PASS；
    - `firefox` 别名、未知指纹仍明确拒绝。
  - AnyTLS 的 `firefox-120` 也有独立 E2E：抓包 vs uTLS（结构 + 归一化
    逐字节）、真实 mihomo anytls TLS 1.3 的 TCP 64/1200/8192/65536B 与
    UOT 32/1200B，全部 PASS（`scripts/run-anytls-fingerprint-selftest.sh`）。
  - 修复了一个通用 bug：`plainMode` 收尾原先把非 `chromeProfile` 的
    指纹误切到 raw record 层；现在 chrome/firefox-120 都保留 TLS 记录层。

## Safari 16（已完成）

- `build_safari_client_hello`：uTLS `HelloSafari_16_0` 形态——GREASE
  cipher/扩展/groups/versions/key_share、AES256 在 AES128 前、11 项
  sigalgs（含重复 PSS384）、SCT、compress_certificate(zlib)、padding。
- 已接 Trojan / VLESS / AnyTLS 的普通 TLS 链路
  （`client-fingerprint: safari-16`）；REALITY 不能叠加。
- 已验证：与 uTLS `HelloSafari_16_0` 的 cipher（21）/扩展（16）/顺序，
  以及 GREASE/随机字段归一化后**逐字节一致**；真实 mihomo TLS 的
  Trojan/VLESS tcp/ws E2E 全 PASS（`scripts/run-client-fingerprint-selftest.sh`）。
- AnyTLS 的 `safari-16` 也有独立 E2E：抓包 vs uTLS（GREASE/随机字段
  归一后逐字节）、真实 mihomo anytls TLS 1.3 的 TCP 64/1200/8192/65536B
  与 UOT 32/1200B，全部 PASS（`scripts/run-anytls-fingerprint-selftest.sh`）。

## Chrome 133（PQ，已完成）

- `client-fingerprint: chrome-133`：Chrome 133 的完整 ClientHello（含
  X25519MLKEM768 混合 key share、ALPS 新 0x44cd、ECH GREASE）。
- 与 uTLS `HelloChrome_133` 的 cipher/扩展集合/key_share/归一化逐字节
  对比一致；真实 mihomo（Go 1.27）Trojan/VLESS tcp/ws E2E 全 PASS。
- Chrome 真实连接会随机打乱扩展顺序；本项目固定发一个合法排列，对比时
  按类型排序。

## Firefox 148（PQ，已完成）

- `client-fingerprint: firefox-148`：现代 Firefox 的完整 ClientHello，
  带 X25519MLKEM768（1216B）、X25519 32B、P256 65B 三个 key share、
  SCT、compress_cert zlib/brotli/zstd。
- 与 uTLS `HelloFirefox_148` 的 cipher/扩展顺序/key_share/随机字段
  归一化后逐字节一致；真实 mihomo（Go 1.27）Trojan/VLESS tcp/ws E2E
  全 PASS。

## Safari 26（PQ，已完成）

- `client-fingerprint: safari-26`：现代 Safari 的完整 ClientHello
  （GREASE、X25519MLKEM768 1216B + X25519、SCT、compress_cert）。
- 与 uTLS `HelloSafari_26_3` 的 cipher/扩展顺序/key_share/归一化
  逐字节一致；真实 mihomo Trojan/VLESS tcp/ws E2E 全 PASS。
- AnyTLS 对 chrome-133 / firefox-148 / safari-26 也有抓包对比 + 真实
  anytls TCP/UOT E2E（`scripts/run-anytls-fingerprint-selftest.sh`）。

## 参考

- uTLS `HelloFirefox_120` / `HelloChrome_120`（metacubex/utls
  v1.9.0-alpha.1）
- `ne/Proxy/Reality/RealityTLS.mm`
- `scripts/run-client-fingerprint-selftest.sh`
