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
  - `build_firefox_client_hello` 已实现：17 个 cipher、无 GREASE、
    P256 第二 key share、delegated_credentials、record_size_limit、
    ECH GREASE；扩展顺序按 uTLS 规格。
  - `RealityTLSStream` 增加
    `init(host:port:sni:alpn:skipVerify:profile:)`，`profile` 支持
    `chrome` / `firefox-120`；旧 initializer 行为不变（仍走 Chrome）。
  - **尚未接线**：AnyTLS/Trojan/VLESS 的 `client-fingerprint` 仍只接受
    `chrome`；还没有 Firefox 的 uTLS 对比测试与真实 E2E。
  - 下一步：dialer 接受 `firefox-120`、复用 `RealityTLSStream` profile
    初始化器；把 `ClientFingerprintReference` 扩展成 Firefox 参考并做
    字段对比；真实 Trojan/VLESS TLS E2E。

## 为什么不做现代 Firefox/Safari（PQ）

现代 Firefox（uTLS 148）/Safari 26 的 ClientHello 带
**X25519MLKEM768**。BoringSSL 已提供 ML-KEM 原语，但自建 TLS 1.3 引擎
需要：生成/封装 ML-KEM、把 32B ML-KEM ss 与 32B X25519 ss 拼成 64B
混合密钥、修改 key schedule；这是独立的多轮密码学工程，不是加一个
扩展就能完成。当前明确不提供 `firefox`/`safari` 别名，避免发出一个
与名字不符的指纹。

## 参考

- uTLS `HelloFirefox_120` / `HelloChrome_120`（metacubex/utls
  v1.9.0-alpha.1）
- `ne/Proxy/Reality/RealityTLS.mm`
- `scripts/run-client-fingerprint-selftest.sh`
